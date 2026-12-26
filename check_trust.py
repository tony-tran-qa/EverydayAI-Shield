"""Which check files may run. A check is code that runs with the owner's rights, so a file in checks/ is loaded only when it is

    own        one of Shield's own files, unchanged: its SHA-256 is in checks/MANIFEST.sha256
    approved   added or changed by the owner, who approved exactly this content (approve_check.py, kept in the approvals log)

Any other file is not loaded: "changed" (a known name with other content) or "unknown". The Dashboard shows it, with the way to approve it.
The bytes that were checked are the bytes that run: the registry compiles them itself and does not use a cached copy.

    python check_trust.py verify     compare the folder with the manifest
    python check_trust.py write      after a reviewed change to Shield's own checks (a test fails until this is done)
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

import approvals
from ai_sanity import manifest

APP = "EverydayAI-Shield"
PATTERN = "check_*.py"
OWN, APPROVED, CHANGED, UNKNOWN, MISSING = "own", "approved", "changed", "unknown", "missing"
MAY_RUN = (OWN, APPROVED)


@dataclass
class Checked:
    name: str
    state: str
    digest: str = ""
    raw: bytes = b""

    @property
    def check_id(self) -> str:
        return self.name.removeprefix("check_").removesuffix(".py")


def action_for(name: str, digest: str) -> str:
    """The permission is for one content of one file: another content needs another approval."""
    return f"run_check_file {name.lower()} {digest}"


class CheckTrust:
    def __init__(self, folder, log=None):
        self.folder = Path(folder)
        self._log = log or approvals.ApprovalLog()

    def look(self, path, listed: dict) -> Checked:
        """Read a file once and say whether it may run. A file that cannot be read may not. `listed` is the manifest: name -> hash."""
        path = Path(path)
        try:
            raw = path.read_bytes()
        except OSError:
            return Checked(path.name, UNKNOWN)
        digest = manifest.sha256_bytes(raw)
        if listed.get(path.name) == digest:
            return Checked(path.name, OWN, digest, raw)
        if self._log.allows(APP, action_for(path.name, digest)):
            return Checked(path.name, APPROVED, digest, raw)
        return Checked(path.name, CHANGED if path.name in listed or self._had_approval(path.name) else UNKNOWN, digest, raw)

    def _had_approval(self, name) -> bool:
        start = action_for(name, "")
        return any(str(r.get("action", "")).startswith(start) for r in self._log.rows())

    def scan(self) -> list:
        """Every check file in the folder, and Shield's own files that are gone."""
        listed = manifest.read(self.folder) or {}
        found = [self.look(p, listed) for p in sorted(self.folder.glob(PATTERN))]
        return found + [Checked(name, MISSING) for name in sorted(set(listed) - {c.name for c in found})]


def explain(item: Checked) -> tuple:
    """-> (status, message, details, remediation) of the Dashboard card for a file that was not loaded."""
    how = f"Look at checks\\{item.name}. If it is yours: python approve_check.py {item.name}, then Reload All Checks (Configure tab). If it is not, "
    if item.state == MISSING:
        return ("WARN", "This check is not running: its file is gone", [f"[~] {item.name} is one of Shield's own checks and is no longer in the checks folder"],
                "Get the file back from the repository or your backup, then Reload All Checks (Configure tab).")
    if item.state == CHANGED:
        return ("FAIL", "This check was not loaded: its file was changed and the change is not approved", [f"[!] {item.name} was changed", f"sha256 {item.digest}"],
                how + "restore the file from the repository and look for what else was changed.")
    return ("WARN", "A new check file was not loaded: it is not approved", [f"[~] {item.name} is not one of Shield's own checks", f"sha256 {item.digest}"], how + "move it out of the folder.")


def build(folder) -> str:
    return "".join(f"{manifest.sha256_of(p)}  {p.name}\n" for p in sorted(Path(folder).glob(PATTERN)))


def write(folder) -> Path:
    path = Path(folder) / manifest.MANIFEST_NAME
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(build(folder), encoding="utf-8", newline="\n")
    tmp.replace(path)
    return path


def main(argv, folder=Path(__file__).with_name("checks")) -> int:
    if argv == ["write"]:
        print(f"wrote {write(folder)}")
        return 0
    if argv != ["verify"]:
        print("usage: python check_trust.py verify | write")
        return 2
    odd = [c for c in CheckTrust(folder).scan() if c.state != OWN]
    print("\n".join(f"{c.state:9} {c.name}" for c in odd) or "all files are Shield's own, unchanged")
    return 1 if odd else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
