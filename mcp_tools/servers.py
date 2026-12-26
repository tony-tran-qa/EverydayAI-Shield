"""Which local MCP servers are set up on this PC, and the command each AI tool would start them with. Read-only; it starts nothing.

Settings often hold keys in "env". They are handed to the server when it is started, as its own AI tool does, and are never shown, logged or stored.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

SWITCHED_OFF = "it is switched off"
ONLINE = "it runs on the internet and needs a sign-in; Shield asks only servers on this PC"
NEEDS = "it needs a setting that Shield does not read"
VAR = re.compile(r"\$\{([^}]*)\}")
SECRET_NAME = re.compile(r"key|token|secret|passw|credential|auth", re.I)
LONG_KEY = re.compile(r"(?=.*\d)[A-Za-z0-9_\-+]{24,}={0,2}")


@dataclass(frozen=True)
class Server:
    key: str                                   # "<where it is set up>: <name>"
    name: str
    command: str = ""
    args: tuple = ()
    env: dict = field(default_factory=dict, repr=False)
    cwd: str = ""
    problem: str = ""                          # why Shield cannot ask it

    @property
    def never(self) -> bool:
        """Shield has no way to ask it, now or later."""
        return self.problem == ONLINE or self.problem.startswith(NEEDS)

    @property
    def mark(self) -> str:
        """Changes when another program would be started. The keys in env are left out: only their names count."""
        return hashlib.sha256(json.dumps([self.command, list(self.args), sorted(self.env)]).encode("utf-8", "replace")).hexdigest()[:16]


    @property
    def shown(self) -> str:
        """The command for the owner to read. What looks like a key is left out."""
        out, hide = [self.command], False
        for arg in self.args:
            word, eq, value = arg.partition("=")
            secret = bool(SECRET_NAME.search(word)) and word.startswith("-")
            out.append("***" if hide or LONG_KEY.fullmatch(arg) else f"{word}=***" if eq and (secret or SECRET_NAME.search(word) or LONG_KEY.fullmatch(value)) else arg)
            hide = secret and not eq
        return " ".join(out)


def _read(path):
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("not an object")
    return data


def _fill(text, names, env):
    """(text with ${...} filled in, the names that are not known)"""
    missing = []

    def one(match):
        name, _colon, default = match[1].partition(":-")
        if name in names and not isinstance(names[name], list):
            return str(names[name])
        if name in env:
            return env[name]
        if _colon:
            return default
        missing.append(name)
        return ""
    return VAR.sub(one, str(text)), missing


def make(where, name, cfg, env, names=None, cwd="") -> Server:
    key = f"{where}: {name}"
    if not isinstance(cfg, dict):
        return Server(key, name, problem="its settings are not readable")
    if cfg.get("url") or cfg.get("type") in ("http", "sse", "streamable-http", "ws"):
        return Server(key, name, problem=ONLINE)
    if not cfg.get("command"):
        return Server(key, name, problem="it has no command")
    lost, values, args = [], [], []
    for arg in cfg.get("args") or []:                                         # an option that holds a list, for example folders, gives one argument for each value
        whole = VAR.fullmatch(str(arg))
        many = (names or {}).get(whole[1]) if whole else None
        args += many if isinstance(many, list) else [arg]
    given = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    for text in (cfg["command"], *args, *given.values()):
        filled, missing = _fill(text, names or {}, env)
        values.append(filled)
        lost += missing
    if lost:
        return Server(key, name, problem=f"{NEEDS} ({', '.join(dict.fromkeys(lost))})")
    split = len(values) - len(given)
    return Server(key, name, values[0], tuple(values[1:split]), dict(zip(map(str, given), values[split:])), str(cfg.get("cwd") or cwd))


def _extensions(folder: Path, env) -> list:
    out = []
    home = Path(env.get("USERPROFILE") or env.get("HOME") or ".")
    for file in sorted(folder.glob("*/manifest.json")):
        ident, off = file.parent.name, folder.parent / "Claude Extensions Settings" / f"{file.parent.name}.json"
        try:
            manifest = _read(file)
            name = str(manifest.get("display_name") or manifest.get("name") or ident)
            cfg = dict((manifest.get("server") or {}).get("mcp_config") or {})
            cfg.update(((cfg.pop("platform_overrides", None) or {}).get("win32") or {}))
            names = {"__dirname": file.parent, "HOME": home, "DESKTOP": home / "Desktop", "DOCUMENTS": home / "Documents", "DOWNLOADS": home / "Downloads", "/": os.sep, "pathSeparator": os.sep}
            for option, spec in (manifest.get("user_config") or {}).items():
                if isinstance(spec, dict) and isinstance(spec.get("default"), (str, int, float, bool, list)):
                    names[f"user_config.{option}"] = spec["default"]
                elif isinstance(spec, dict) and not spec.get("required"):      # it may be left empty, and a list of tools does not depend on it
                    names[f"user_config.{option}"] = [] if spec.get("multiple") else ""
            server = make("Claude extension", name, cfg, {}, names, str(file.parent))
            switched_off = off.is_file() and _read(off).get("isEnabled") is False     # only this one value is used; the file can hold keys
            out.append(replace(server, problem=SWITCHED_OFF) if switched_off else server)
        except (OSError, ValueError, AttributeError, TypeError):
            out.append(Server(f"Claude extension: {ident}", ident, problem="its settings are not readable"))
    return out


def expand(text: str, env=None) -> Path:
    """A path of the settings with %NAME% filled in."""
    upper = {k.upper(): v for k, v in (os.environ if env is None else env).items()}
    return Path(re.sub(r"%([^%]+)%", lambda m: upper.get(m[1].upper(), m[0]), text).replace("\\", os.sep))


def find(config: dict, env=None) -> list:
    """Every server once, in a steady order. A settings file that cannot be read gives one entry that says so."""
    env = dict(os.environ if env is None else env)
    upper = {k.upper(): v for k, v in env.items()}
    path = lambda text: expand(text, env)                                     # noqa: E731
    out = []

    def add(file, where, pick=lambda d: d.get("mcpServers"), cwd=""):
        try:
            out.extend(make(where, str(name), cfg, env, cwd=cwd) for name, cfg in (pick(_read(file)) or {}).items())
        except (OSError, ValueError, AttributeError, TypeError):
            out.append(Server(f"{where}: {file.name}", file.name, problem="this settings file cannot be read"))

    for text in config.get("mcp_paths", []):
        if path(text).is_file():
            add(path(text), "Cursor" if ".cursor" in text else "Claude Desktop")
    for text in config.get("mcp_project_roots", []):
        if path(text).is_dir():
            for folder in sorted(path(text).iterdir()):
                if folder.is_dir() and (folder / ".mcp.json").is_file():
                    add(folder / ".mcp.json", f"project {folder.name}", cwd=str(folder))
    code = path(r"%USERPROFILE%\.claude.json")
    if code.is_file():
        add(code, "Claude Code")
        try:
            for folder, project in (_read(code).get("projects") or {}).items():
                off = project.get("disabledMcpServers") or []
                for name, cfg in (project.get("mcpServers") or {}).items():
                    if name not in off:
                        out.append(make(f"Claude Code in {Path(folder.replace(chr(92), '/')).name}", str(name), cfg, env, cwd=folder))
        except (OSError, ValueError, AttributeError, TypeError):
            pass                                                              # said by the line above
    local = Path(upper.get("LOCALAPPDATA") or "none")
    for folder in dict.fromkeys([path(r"%APPDATA%\Claude\Claude Extensions"), *sorted(local.glob("Packages/Claude_*/LocalCache/Roaming/Claude/Claude Extensions"))]):
        if folder.is_dir():
            out += _extensions(folder, env)
    return list({s.key: s for s in reversed(out)}.values())[::-1]
