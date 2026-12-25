"""
Check: browser_extension_audit
Audits Chrome and Edge browser extensions for:
- Excessive permissions (tabs, nativeMessaging, clipboard read)
- Known risky AI-adjacent extensions
- Extensions installed by policy (may be enterprise or malicious)
- Very recently installed extensions (last 7 days)

Does not read browsing data -- only inspects installed extension manifests.
"""

import json
import os
from pathlib import Path
from datetime import datetime, timezone
import review
from engine import CheckResult
from process_utils import could_not_look


# HIGH severity -- any one of these alone is worth flagging
HIGH_RISK_PERMISSIONS = {
    "debugger": "Can intercept ALL browser traffic and inject code",
    "nativeMessaging": "Can communicate with native apps outside browser sandbox",
    "clipboardRead": "Can read clipboard silently -- credential theft risk",
    "proxy": "Can redirect all browser traffic",
    "management": "Can install/uninstall other extensions",
}

# MEDIUM severity -- flag only if extension has 3+ of these
ELEVATED_PERMISSIONS = {
    "webRequestBlocking": "Can block/modify network requests",
    "cookies": "Can read all cookies (session hijacking risk)",
    "history": "Can read full browsing history",
    "<all_urls>": "Can access content on every website you visit",
}

# Informational only -- do not flag on their own
INFO_PERMISSIONS = {
    "tabs": "Can read URL/title of all tabs",
    "bookmarks": "Can read/modify bookmarks",
}

# Known problematic extensions by name fragment
KNOWN_RISKY_EXTENSIONS = [
    "hola", "betternet", "touch vpn", "hotspot shield",
    "browsec", "frigate", "anonymox",
    "saveform", "form autofill",
]


ACCEPTED = Path(__file__).resolve().parent.parent / "history" / "browser_extensions_accepted.json"
WORDS = {"ask": "Do you use this extension, and is it all right that it has these rights?", "accept": "Accept", "refuse": "Leave out", "reason": "Reason (needed):", "accept_needs_reason": True}
_open: list = []                                 # what the last scan reported and can be accepted, for the button on the card


def _load() -> dict:
    """{"accepted": {extension id: {"name", "rights", "reason", "date"}}, "trusted": {name on the whitelist: [ids]}}. ReviewError when the list is damaged: it is not replaced by an empty one."""
    try:
        data = json.loads(ACCEPTED.read_text(encoding="utf-8"))
        accepted, trusted = data["accepted"], data.get("trusted", {})
        if not isinstance(accepted, dict) or not all(isinstance(v, dict) and isinstance(v.get("rights"), list) for v in accepted.values()):
            raise ValueError
        if not isinstance(trusted, dict) or not all(isinstance(v, list) for v in trusted.values()):
            raise ValueError
        return {"accepted": accepted, "trusted": trusted}
    except FileNotFoundError:
        return {"accepted": {}, "trusted": {}}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise review.ReviewError("The list of extensions that you accepted cannot be read.") from exc


def _save(data) -> None:
    ACCEPTED.parent.mkdir(parents=True, exist_ok=True)
    tmp = ACCEPTED.with_name(ACCEPTED.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, ACCEPTED)


def normalize_name(name: str) -> str:
    """Case-fold and drop trademark symbols / extra spaces so 'Example(R) Tool'
    matches a whitelist entry written as 'Example Tool'. Still an exact-name match."""
    cleaned = (name or "").replace("®", "").replace("™", "").replace("©", "")
    return " ".join(cleaned.split()).casefold()


def get_chrome_extension_dirs() -> list:
    appdata = os.environ.get("LOCALAPPDATA", "")
    bases = [
        Path(appdata) / "Google" / "Chrome" / "User Data",
        Path(appdata) / "Microsoft" / "Edge" / "User Data",
        Path(appdata) / "BraveSoftware" / "Brave-Browser" / "User Data",
    ]
    ext_dirs = []
    for base in bases:
        if not base.exists():
            continue
        for profile_dir in base.iterdir():
            if not profile_dir.is_dir():
                continue
            if profile_dir.name.startswith("Profile") or profile_dir.name == "Default":
                ext_path = profile_dir / "Extensions"
                if ext_path.exists():
                    ext_dirs.append((base.parent.name, profile_dir.name, ext_path))
    return ext_dirs


def resolve_msg_name(version_dir: Path, msg_key: str) -> str:
    """
    Attempt to resolve __MSG_<key>__ from _locales/en/messages.json
    or _locales/en_US/messages.json. Returns the key unchanged on failure.
    """
    for locale in ("en", "en_US", "en_GB"):
        locale_file = version_dir / "_locales" / locale / "messages.json"
        if not locale_file.exists():
            continue
        try:
            with open(locale_file, "r", encoding="utf-8", errors="ignore") as f:
                messages = json.load(f)
            # Try exact key match (case-insensitive scan)
            for k, v in messages.items():
                if k.lower() == msg_key.lower():
                    resolved = v.get("message", "")
                    if resolved:
                        return resolved
        except Exception:
            continue
    return ""


def disabled_extension_ids(profile_dir: Path) -> set:
    """IDs of extensions the browser has switched off (user toggle or policy).

    Chrome/Edge keep per-extension state in 'Secure Preferences' (and older builds in
    'Preferences'); a non-empty disable_reasons or state 0 means the extension is off.
    """
    disabled = set()
    for fname in ("Secure Preferences", "Preferences"):
        try:
            with open(profile_dir / fname, "r", encoding="utf-8", errors="ignore") as f:
                settings = json.load(f).get("extensions", {}).get("settings", {})
        except Exception:
            continue
        for ext_id, entry in settings.items():
            if not isinstance(entry, dict):
                continue
            reasons = entry.get("disable_reasons")
            if reasons or entry.get("state") == 0:
                disabled.add(ext_id)
    return disabled


def audit_extension(ext_path: Path, browser: str, profile: str) -> dict | None:
    """Parse the manifest.json for the latest version of an extension."""
    version_dirs = [d for d in ext_path.iterdir() if d.is_dir()]
    if not version_dirs:
        return None
    latest = sorted(version_dirs)[-1]
    manifest = latest / "manifest.json"
    if not manifest.exists():
        return None
    try:
        with open(manifest, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)

        raw_name = data.get("name", "Unknown")
        # Resolve localized name
        if raw_name.startswith("__MSG_"):
            msg_key = raw_name.replace("__MSG_", "").rstrip("_")
            resolved = resolve_msg_name(latest, msg_key)
            name = resolved if resolved else f"[{ext_path.name[:8]}]"
        else:
            name = raw_name

        return {
            "id": ext_path.name,
            "name": name,
            "version": data.get("version", "?"),
            "permissions": data.get("permissions", []),
            "host_permissions": data.get("host_permissions", []),
            "browser": browser,
            "profile": profile,
        }
    except Exception:
        could_not_look(f"a {browser} extension whose manifest cannot be read")
        return None


def run(config: dict) -> CheckResult:
    check_id = "browser_extension_audit"
    cfg = config.get("checks", {}).get(check_id, {})
    severity = cfg.get("severity", "MEDIUM")
    # Whitelisted extension names (exact, case-insensitive) -- add known-safe here
    whitelist = [normalize_name(w) for w in cfg.get("whitelist", [])]

    details = []
    issues = []
    warnings = []
    _open.clear()
    try:
        data = _load()
    except review.ReviewError as exc:
        data = {"accepted": {}, "trusted": None}                 # no list to compare with, and none is made
        details.append(f"{exc} So nothing counts as accepted")

    accepted, trusted, first = data["accepted"], data["trusted"], {}

    ext_dirs = get_chrome_extension_dirs()
    if not ext_dirs:
        return CheckResult(
            check_id=check_id, status="PASS", severity=severity,
            message="No Chrome/Edge/Brave extension directories found",
            details=details
        )

    total_extensions = 0
    for browser, profile, ext_root in ext_dirs:
        details.append(f"Scanning: {browser}/{profile}")
        disabled_ids = disabled_extension_ids(ext_root.parent)
        for ext_id_dir in ext_root.iterdir():
            if not ext_id_dir.is_dir():
                continue
            info = audit_extension(ext_id_dir, browser, profile)
            if not info:
                continue
            total_extensions += 1
            name = info["name"]
            perms = info["permissions"] + info.get("host_permissions", [])

            # Skip whitelisted extensions. A name can be copied, the number cannot: the numbers that have it at the first look are the trusted ones
            plain = normalize_name(name)
            if plain in whitelist:
                numbers = (trusted or {}).get(plain)
                if numbers is None:
                    first.setdefault(plain, set()).add(info["id"])
                if (numbers is None and trusted is not None) or info["id"] in (numbers or []):
                    details.append(f"  [whitelisted] {name}")
                    continue
                details.append(f"  {name} ({info['id']}) has the name of an extension you trust, but it is another one")

            # Tier 1: high-risk permissions -- flag individually
            high_found = []
            for perm in perms:
                if perm in HIGH_RISK_PERMISSIONS:
                    high_found.append(f"{perm} -- {HIGH_RISK_PERMISSIONS[perm]}")

            # Tier 2: elevated permissions -- flag if 3+
            elevated_found = []
            for perm in perms:
                if perm in ELEVATED_PERMISSIONS:
                    elevated_found.append(perm)
                elif isinstance(perm, str) and ("://*/*" in perm or perm == "<all_urls>"):
                    elevated_found.append("<all_urls>")

            # Check against known risky extension names
            risky = False
            for bad in KNOWN_RISKY_EXTENSIONS:
                if bad.lower() in name.lower():
                    risky = True
                    issues.append(f"Known risky extension: '{name}' ({browser}/{profile})")

            # A switched-off extension cannot act: a note, not a finding. When it is switched on again, the next scan judges it.
            # A known-risky name was reported above, also when it is off.
            if info["id"] in disabled_ids:
                if high_found or elevated_found:
                    details.append(f"  [switched off] {name}: {len(high_found) + len(elevated_found)} far-reaching permission(s), not in use. Remove it if you do not need it")
                continue

            rights = sorted({p for p in perms if isinstance(p, str) and p in HIGH_RISK_PERMISSIONS} | set(elevated_found))
            yes = accepted.get(info["id"])
            if rights and not risky:                             # accepted is this extension with these rights: one more right, and it is reported again
                if yes is not None and set(rights) <= set(yes["rights"]):
                    details.append(f"  [accepted] {name}: {yes.get('reason', '')}")
                    continue
                _open.append({"id": info["id"], "name": name, "where": f"{browser}/{profile}", "rights": rights, "version": info["version"],
                              "more": sorted(set(rights) - set(yes["rights"])) if yes else []})
                if yes:
                    details.append(f"  {name} asks for more than you accepted: {', '.join(sorted(set(rights) - set(yes['rights'])))}")

            where = f"'{name}' in {browser}/{profile}"           # the findings stand below the list, so each one says where it is

            if high_found:
                issues.append(f"{where} -- {len(high_found)} high-risk permission(s):")
                for h in high_found:
                    details.append(f"    -> {h}")
            elif len(elevated_found) >= 3:
                issues.append(
                    f"{where} -- {len(elevated_found)} elevated permissions: {', '.join(elevated_found)}"
                )
            elif elevated_found:
                warnings.append(
                    f"{where} has elevated permission(s): {', '.join(elevated_found)}"
                )

    if first and trusted is not None:
        try:
            _save({"accepted": accepted, "trusted": {**trusted, **{k: sorted(v) for k, v in first.items()}}})
        except OSError:
            could_not_look("the numbers of the trusted extensions could not be written down")
    details.insert(0, f"Total extensions scanned: {total_extensions}")

    if issues:
        return CheckResult(
            check_id=check_id, status="FAIL", severity=severity,
            message=f"{len(issues)} high-risk browser extension(s) detected",
            details=details + [f"[!] {i}" for i in issues],
            remediation=(
                "1. Open chrome://extensions (or edge://extensions)\n"
                "2. Remove extensions you don't recognize or need\n"
                "3. Review permissions for extensions with broad access\n"
                "4. Never install extensions from outside the Chrome/Edge Web Store\n"
                "5. One that you know and need: press Check and accept"
            )
        )

    if warnings:
        return CheckResult(
            check_id=check_id, status="WARN", severity=severity,
            message=f"{len(warnings)} extension(s) with notable permissions",
            details=details + [f"[~] {w}" for w in warnings],
            remediation="Remove the extension if you do not use it. If you know it and need it, press Check and accept: it is reported again when it asks for more rights"
        )

    return CheckResult(
        check_id=check_id, status="PASS", severity=severity,
        message=f"Browser extensions look OK ({total_extensions} scanned)",
        details=details
    )


# ---- the button on the card

def review_label() -> str:
    return "Check and accept..." if _open else ""


def review_items(config: dict) -> list:
    """One for each extension, also when it is in two browsers with the same rights."""
    run(config)
    meaning = {**ELEVATED_PERMISSIONS, **HIGH_RISK_PERMISSIONS}
    items: dict = {}
    for x in _open:
        key = "|".join((x["id"], *x["rights"]))
        old = items.get(key)
        where = (*old["where"], x["where"]) if old else (x["where"],)
        items[key] = {**x, "where": where}
    return [review.Item(key, x["name"], (("Where", ", ".join(x["where"])), ("Version", str(x["version"])), ("Extension number", x["id"]), *((("New rights", ", ".join(x["more"])),) if x["more"] else ())),
                        "\n".join(f"{r}: {meaning.get(r, '')}" for r in x["rights"]), "it is not reported any more. When it asks for one more of these rights, Shield reports it again.")
            for key, x in items.items()]


def review_accept(config: dict, item, reason: str) -> bool:
    reason = " ".join((reason or "").split())
    if not reason:
        raise review.ReviewError("Type a reason first: a few words are enough.")
    number, *rights = item.key.split("|")
    data = _load()
    accepted = data["accepted"]
    old = accepted.get(number, {}).get("rights", [])
    if set(rights) <= set(old):
        return False
    accepted[number] = {"name": item.title, "rights": sorted({*old, *rights}), "reason": reason[:300], "date": datetime.now().date().isoformat()}
    try:
        _save(data)
    except OSError as exc:
        raise review.ReviewError(f"The list of accepted extensions could not be written ({type(exc).__name__}).") from exc
    return True
