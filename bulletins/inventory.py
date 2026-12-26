"""What is on this PC: Windows, installed programs, Python and npm packages. Read-only, and it stays here: nothing of it is ever sent.

Each part is read only when it is asked for, so a scan pays only for what its checks need. A part that cannot be read raises OSError.
"""
from __future__ import annotations

import json
import os
import platform
import re
from functools import cached_property
from pathlib import Path
from typing import NamedTuple

UNINSTALL = (("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
             ("HKEY_LOCAL_MACHINE", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
             ("HKEY_CURRENT_USER", r"Software\Microsoft\Windows\CurrentVersion\Uninstall"))


ROOTS = {"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER"}


class Program(NamedTuple):
    name: str
    version: str
    publisher: str = ""


def python_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def windows_name(build: int, display: str, machine: str) -> str:
    """The name Microsoft's bulletins use, for example 'Windows 11 Version 25H2 for x64-based Systems'."""
    cpu = {"AMD64": "x64-based", "ARM64": "ARM64-based", "X86": "32-bit"}.get(machine.upper(), machine)
    return f"Windows {'11' if build >= 22000 else '10'} Version {display} for {cpu} Systems"


class Inventory:
    def __init__(self, lockfiles=(), env=None):
        self._lockfiles, self._env = tuple(lockfiles), os.environ if env is None else env

    @cached_property
    def windows(self) -> Program:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            build, patch, display = (winreg.QueryValueEx(k, n)[0] for n in ("CurrentBuildNumber", "UBR", "DisplayVersion"))
        return Program(windows_name(int(build), str(display), platform.machine()), f"10.0.{build}.{patch}", "Microsoft")

    @cached_property
    def programs(self) -> list:
        """The list Windows shows under Installed apps, without Store apps."""
        import winreg
        found = set()
        for root, path in UNINSTALL:
            try:
                with winreg.OpenKey(getattr(winreg, root), path) as folder:
                    for i in range(winreg.QueryInfoKey(folder)[0]):
                        found.add(self._program(winreg, folder, winreg.EnumKey(folder, i)))
            except FileNotFoundError:
                continue
        return sorted(p for p in found if p.name and p.version)

    def setting(self, name: str):
        """A Windows setting, 'HKLM\\path\\of\\the\\key|value', as text; None when it is not set."""
        import winreg
        key, _, value = name.partition("|")
        root, _, path = key.partition("\\")
        try:
            with winreg.OpenKey(getattr(winreg, ROOTS[root]), path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                return str(winreg.QueryValueEx(k, value)[0])
        except FileNotFoundError:
            return None

    @staticmethod
    def _program(winreg, folder, sub) -> Program:
        values = []
        try:
            with winreg.OpenKey(folder, sub) as k:
                for name in Program._fields:
                    try:
                        values.append(str(winreg.QueryValueEx(k, {"name": "DisplayName", "version": "DisplayVersion", "publisher": "Publisher"}[name])[0]).strip())
                    except OSError:
                        values.append("")
        except OSError:                              # one entry that is gone or closed to this user is not a reason to lose the list
            return Program("", "")
        return Program(*values)

    @cached_property
    def python(self) -> dict:
        """{name: version} for the Python that runs Shield."""
        from importlib import metadata
        return {python_name(d.metadata["Name"]): d.version for d in metadata.distributions() if d.metadata["Name"]}

    @cached_property
    def python_uses(self) -> dict:
        """{package: [(who needs it, its version, what it accepts)]}"""
        from .upgrade import uses
        return uses()

    @cached_property
    def npm(self) -> dict:
        """{name: {versions}}: packages installed for all projects, and those in the lock files of the MCP projects."""
        out: dict = {}
        base = Path(self._env.get("APPDATA") or "") / "npm" / "node_modules"
        for file in [*base.glob("*/package.json"), *base.glob("@*/*/package.json")] if self._env.get("APPDATA") else []:
            data = json.loads(file.read_text(encoding="utf-8-sig"))
            out.setdefault(str(data.get("name")), set()).add(str(data.get("version")))
        for file in self._lockfiles:
            for where, entry in (json.loads(Path(file).read_text(encoding="utf-8-sig")).get("packages") or {}).items():
                if where and isinstance(entry, dict) and entry.get("version"):
                    out.setdefault(entry.get("name") or where.rsplit("node_modules/", 1)[-1], set()).add(str(entry["version"]))
        return out
