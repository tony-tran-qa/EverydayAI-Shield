"""Blocks AI services: programs and ports with Windows Firewall rules, web sites with the blocked-sites setting of Chrome and Edge. The list is ai_services.toml.

What the owner wants is a setting (config.json, checks, ai_service_block, block). This module compares it with the rules Windows really has and
works out what to add or remove. Nothing changes by itself: the Configure tab shows the exact rules first, the owner says yes, the yes goes in the
approvals log, and Windows asks for administrator rights. Only rules whose name starts with NAME are ever touched, and in the browsers' lists only
entries with a number of Shield's own (Page.number).

Reading needs no rights: Windows keeps the rules and the browsers' settings in the registry. Changing uses Windows' own netsh and reg.
"""
from __future__ import annotations

import glob
import hashlib
import os
import re
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path

import approvals
import elevate

CHECK_ID = "ai_service_block"
APP = "EverydayAI-Shield"
NAME = "EverydayAI-Shield block: "
SERVICES_FILE = Path(__file__).with_name("ai_services.toml")
DEFAULT_BLOCK = ["ollama"]
RULES_KEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
PACKAGES_KEY = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
ALL_NETWORKS = {"Domain", "Private", "Public"}
HARMLESS = {"Action", "Active", "Dir", "Protocol", "LPort", "App", "Name", "Desc", "EmbedCtxt", "Edge", "Defer", "Profile"}      # any other part narrows a rule
BROWSERS = {"Chrome": r"SOFTWARE\Policies\Google\Chrome\URLBlocklist", "Edge": r"SOFTWARE\Policies\Microsoft\Edge\URLBlocklist"}
NUMBERS = range(770000, 780000)                           # the browsers read entries with a number as name; Shield's own have one of these
SITE = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")
UNSAFE = re.compile(r'["%\x00-\x1f]')                     # would end the quotes or be filled in by the command line
MAX_COMMAND = 8000                                        # cmd.exe takes 8,191 characters
STATUS = {"off": "Not blocked",
          "absent": "Not installed here. It is blocked once it is installed and you press Apply",
          "blocked": "Blocked",
          "apply": "Set to be blocked, but the rules are not in place yet. Press Apply",
          "remove": "Not blocked any more, but its rules are still there. Press Apply"}


class BlockError(Exception):
    """Something to tell the owner; nothing was changed unless the text says so."""


@dataclass(frozen=True)
class Service:
    id: str
    name: str
    ports: tuple = ()
    programs: tuple = ()
    packages: tuple = ()
    package_programs: tuple = ()
    processes: tuple = ()
    sites: tuple = ()


@dataclass(frozen=True)
class Rule:
    name: str
    direction: str                                        # "in" or "out"
    program: str = ""
    port: int = 0

    def __str__(self):
        what = self.program or f"TCP port {self.port}"
        return f"{'incoming' if self.direction == 'in' else 'outgoing'}: {what}"


@dataclass(frozen=True)
class Page:
    """One web site in one browser's list of blocked sites."""
    browser: str
    site: str

    @property
    def number(self) -> str:
        return str(NUMBERS[int(hashlib.sha256(self.site.encode()).hexdigest(), 16) % len(NUMBERS)])

    def __str__(self):
        return f"web site in {self.browser}: {self.site}"


# ---- what the owner wants

def load_services(path=SERVICES_FILE) -> list:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    return [Service(**{k: tuple(v) if isinstance(v, list) else v for k, v in entry.items()}) for entry in data["service"]]


def wanted(config: dict) -> list:
    own = (config.get("checks") or {}).get(CHECK_ID)
    listed = own.get("block", DEFAULT_BLOCK) if isinstance(own, dict) else []
    return [str(i) for i in listed] if isinstance(listed, list) else []


def set_wanted(config: dict, service_id: str, on: bool) -> bool:
    """Put a service on the list or take it off. True when that changed something."""
    now = wanted(config)
    new = [i for i in now if i != service_id] + ([service_id] if on else [])
    if set(new) == set(now):
        return False
    config.setdefault("checks", {}).setdefault(CHECK_ID, {})["block"] = new
    return True


# ---- what is on this PC

def _expand(pattern: str, env) -> str:
    names = {k.upper(): v for k, v in env.items()}
    parts = re.split(r"%([^%]+)%", pattern)
    values = [names.get(n.upper(), "") for n in parts[1::2]]
    if not all(values):
        return ""
    return "".join(a.replace("\\", os.sep) + glob.escape(b) for a, b in zip(parts[::2], values + [""]))


def package_folders(starts) -> list:
    """Where Windows keeps the Store apps whose package name starts like this (this user's own list, read only)."""
    if not starts:
        return []
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PACKAGES_KEY) as key:
            names = [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
            out = []
            for name in names:
                if name.lower().startswith(tuple(s.lower() for s in starts)):
                    with winreg.OpenKey(key, name) as one:
                        out.append(winreg.QueryValueEx(one, "PackageRootFolder")[0])
            return out
    except (ImportError, OSError):
        return []


def programs_of(service: Service, env=None, folders=None) -> list:
    """The service's program files that exist, each once."""
    env = os.environ if env is None else env
    patterns = [_expand(p, env) for p in service.programs]
    for folder in package_folders(service.packages) if folders is None else folders:
        patterns += [os.path.join(glob.escape(folder), p.replace("\\", os.sep)) for p in service.package_programs]
    found = {os.path.normcase(f): f for p in patterns if p for f in sorted(glob.glob(p)) if os.path.isfile(f)}
    return list(found.values())


def rules_for(service: Service, programs) -> list:
    """Incoming on each port (whichever program listens there), and both directions for each program."""
    out = [Rule(f"{NAME}{service.id}, port {port} in", "in", port=port) for port in service.ports]
    for program in programs:
        mark = hashlib.sha256(os.path.normcase(program).encode("utf-8", "replace")).hexdigest()[:6]       # two files can share a name; a name must not move to another file
        out += [Rule(f"{NAME}{service.id}, {os.path.basename(program)} {mark} {way}", way, program=program) for way in ("in", "out")]
    return out


# ---- what Windows has

def parse_rule(text: str) -> dict:
    """'v2.33|Action=Block|Dir=In|...|' -> {"Action": ["Block"], ...}"""
    out = {}
    for part in str(text).split("|"):
        key, eq, value = part.partition("=")
        if eq:
            out.setdefault(key, []).append(value)
    return out


def read_rules() -> list:
    """Every firewall rule of this PC, as parse_rule gives it."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RULES_KEY) as key:
        return [parse_rule(winreg.EnumValue(key, i)[1]) for i in range(winreg.QueryInfoKey(key)[1])]


def pages_for(service: Service) -> list:
    return [Page(browser, site) for browser in BROWSERS for site in service.sites]


def read_pages() -> dict:
    """{(browser, number): site} for the entries that carry a number of Shield's own."""
    import winreg
    out = {}
    for browser, path in BROWSERS.items():
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    name, text, _kind = winreg.EnumValue(key, i)
                    if name.isdigit() and int(name) in NUMBERS:
                        out[browser, name] = str(text)
        except FileNotFoundError:                         # no list at all
            continue
    return out


def _same_file(a, b) -> bool:
    return os.path.normcase(os.path.expandvars(a)) == os.path.normcase(os.path.expandvars(b))


def does(rule: Rule, have: dict) -> bool:
    """True when a rule Windows has blocks what `rule` asks for, on every network and without a condition."""
    if have.get("Action") != ["Block"] or have.get("Active") != ["TRUE"] or have.get("Dir") != [rule.direction.capitalize()]:
        return False
    if set(have) - HARMLESS or ("Profile" in have and set(have["Profile"]) != ALL_NETWORKS):
        return False
    if rule.port:
        return have.get("LPort") == [str(rule.port)] and have.get("Protocol") == ["6"] and "App" not in have
    return "LPort" not in have and "Protocol" not in have and len(have.get("App", [])) == 1 and _same_file(have["App"][0], rule.program)


@dataclass(frozen=True)
class Look:
    """One service: what is wanted, what is there and what has to change."""
    service: Service
    wanted: bool
    programs: tuple
    add: tuple                                            # rules that are missing
    remove: tuple                                         # names of Shield's own rules that are too many
    pages_add: tuple = ()                                 # web sites that are missing in a browser's list
    pages_remove: tuple = ()                              # ... and that are to go

    @property
    def state(self) -> str:
        if self.add or self.pages_add:
            return "apply"
        if self.remove or self.pages_remove:
            return "remove" if not self.wanted else "apply"
        if not self.wanted:
            return "off"
        return "blocked" if self.programs or self.service.sites else "absent"

    @property
    def done(self) -> bool:
        return not (self.add or self.remove or self.pages_add or self.pages_remove)


def look(service: Service, is_wanted: bool, have, programs, pages=None) -> Look:
    ours = [r for r in have if r.get("Name", [""])[0].startswith(f"{NAME}{service.id}, ")]
    need = rules_for(service, programs) if is_wanted and programs else []
    missing = tuple(rule for rule in need if not any(does(rule, r) for r in ours))
    extra = tuple(sorted({r["Name"][0] for r in ours if not any(does(rule, r) for rule in need)}))
    pages, sites = pages or {}, pages_for(service)
    there = {p for p in sites if (p.browser, p.number) in pages}
    right = {p for p in there if pages[p.browser, p.number] == p.site}
    return Look(service, is_wanted, tuple(programs), missing, extra, tuple(p for p in sites if is_wanted and p not in right),
                tuple(p for p in sites if not is_wanted and p in there))


def look_all(config: dict, services=None, have=None, pages=None) -> list:
    pages = (read_pages() if have is None else {}) if pages is None else pages
    have = read_rules() if have is None else have
    want = wanted(config)
    return [look(s, s.id in want, have, programs_of(s), pages) for s in (load_services() if services is None else services)]


# ---- changing it

def preview(one: Look) -> str:
    """The question for the owner, with every rule."""
    lines = []
    if one.add:
        lines += [f"Windows Firewall will block {one.service.name} on all networks:", *[f"  {rule}" for rule in one.add]]
    names = {rule.name for rule in one.add}
    gone = [n for n in one.remove if n not in names]
    if gone:
        lines += [f"These Shield rules will be removed ({one.service.name}):", *[f"  {name}" for name in gone]]
    if one.pages_add:
        lines += ["These sites will not open any more, for every user of this PC:", *[f"  {p.browser}: {p.site}" for p in one.pages_add],
                  "While a site is blocked, the browser says that it is managed by your organization. Other browsers are not changed."]
    if one.pages_remove:
        lines += ["These sites will open again:", *[f"  {p.browser}: {p.site}" for p in one.pages_remove]]
    lines += ["", "Windows will ask for administrator rights. No other rule or setting is touched.",
              "While it is blocked, the program cannot update itself or download anything." if one.add else "",
              "Undo: untick Block, then Yes." if one.add or one.pages_add else ""]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).rstrip()


def command(one: Look, netsh: str, reg: str = "reg.exe") -> str:
    """The parameters for cmd.exe. Names are deleted before they are added, so doing it twice leaves one rule."""
    for text in [*one.remove, *(r.name for r in one.add), *(r.program for r in one.add), netsh, reg]:
        if UNSAFE.search(text):
            raise BlockError("A name or path holds a character that is not allowed in a command. Nothing was changed.")
    start = f'"{netsh}" advfirewall firewall'
    parts = [f'{start} delete rule name="{name}"' for name in sorted({*one.remove, *(r.name for r in one.add)})]
    for r in one.add:
        what = f'program="{r.program}"' if r.program else f"protocol=TCP localport={r.port}"
        parts.append(f'{start} add rule name="{r.name}" dir={r.direction} action=block {what} profile=any enable=yes')
    if any(not SITE.fullmatch(p.site) for p in one.pages_add):
        raise BlockError("A web site is not written as a plain name, such as example.com. Nothing was changed.")
    parts += [f'"{reg}" add "HKLM\\{BROWSERS[p.browser]}" /v {p.number} /t REG_SZ /d "{p.site}" /f' for p in one.pages_add]
    parts += [f'"{reg}" delete "HKLM\\{BROWSERS[p.browser]}" /v {p.number} /f' for p in one.pages_remove]
    text = f'/d /s /c "{" & ".join(parts)}"'
    if len(text) > MAX_COMMAND:
        raise BlockError("There are too many programs for one step. Nothing was changed.")
    return text


def record_approval(one: Look, log=None):
    """The owner's yes, before anything is changed. No record, no change."""
    log = log or approvals.ApprovalLog()
    try:
        log.record(APP, f"block_ai_service:{one.service.id}", "approved" if one.wanted else "revoked", source="Configure tab",
                   scope=f"{one.service.name}: Windows Firewall rules, {len(one.add)} to add, {len(one.remove)} to remove; "
                         f"web sites in the browsers' lists, {len(one.pages_add)} to add, {len(one.pages_remove)} to remove")
    except (OSError, RuntimeError, ValueError) as exc:
        raise BlockError(f"Your approval could not be written down ({type(exc).__name__}). Nothing was changed.") from None


def apply(one: Look, run=elevate.run, again=None, wait=time.sleep) -> Look:
    """Make the rules match the setting, then read them again. Raises BlockError when they do not match afterwards."""
    folder = elevate.system_folder()
    try:
        run(os.path.join(folder, "cmd.exe"), command(one, os.path.join(folder, "netsh.exe"), os.path.join(folder, "reg.exe")))
    except elevate.Declined:
        raise BlockError("You did not give administrator rights. Nothing was changed.") from None
    except OSError as exc:
        raise BlockError(f"Windows could not start the change ({type(exc).__name__}).") from None
    again = again or (lambda: look(one.service, one.wanted, read_rules(), one.programs, read_pages()))
    for _ in range(6):
        now = again()
        if now.done:
            return now
        wait(0.5)
    raise BlockError("Windows did not take over every rule or site. Look at the card ai_service_block for what is missing.")
