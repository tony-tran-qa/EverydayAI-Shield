"""Question 1: which AI tools, models and MCP servers are here? Read from settings files and folder names; no program is started.

Only names, versions and package names are kept. A server's arguments and environment can hold keys, so they are never copied.
"""
from __future__ import annotations

import json
import ntpath
import os
import re
import shutil
from pathlib import Path

from checks.check_mcp_baseline_drift import is_pinned, launched_spec

from .model import NOT_SHOWN, PARTLY, SHOWN, Answer

QUESTION = "Which AI tools, models and MCP servers are here?"
PROGRAMS = (("claude.exe", "Claude Code"), ("ollama.exe", "Ollama"), ("codex.exe", "Codex"), ("gemini.exe", "Gemini CLI"), ("aider.exe", "Aider"))
PROGRAM_DIRS = ("%USERPROFILE%\\.local\\bin", "%LOCALAPPDATA%\\Programs\\Ollama")
SETTINGS_DIRS = (("%APPDATA%\\Claude", "Claude desktop app"), ("%APPDATA%\\Cursor", "Cursor"), ("%APPDATA%\\Windsurf", "Windsurf"))
EDITOR_DIRS = ("%USERPROFILE%\\.vscode\\extensions", "%USERPROFILE%\\.cursor\\extensions")
EDITOR_EXTENSIONS = {"anthropic.claude-code": "Claude Code extension", "github.copilot": "GitHub Copilot", "github.copilot-chat": "GitHub Copilot Chat",
                     "openai.chatgpt": "Codex extension", "continue.continue": "Continue", "saoudrizwan.claude-dev": "Cline",
                     "google.geminicodeassist": "Gemini Code Assist"}
_EXTENSION = re.compile(r"^(?P<id>[\w.-]+?)-(?P<version>\d+\.\d+\.\d+)(?:-.*)?$")


def file_version(path) -> str:
    """The version Windows shows for a program file, or ''."""
    try:
        import ctypes
        lib = ctypes.WinDLL("version")
        size = lib.GetFileVersionInfoSizeW(str(path), None)
        if not size:
            return ""
        data = ctypes.create_string_buffer(size)
        value, length = ctypes.c_void_p(), ctypes.c_uint()
        if not lib.GetFileVersionInfoW(str(path), 0, size, data) or not lib.VerQueryValueW(data, "\\", ctypes.byref(value), ctypes.byref(length)):
            return ""
        words = (ctypes.c_uint16 * 12).from_address(value.value)          # VS_FIXEDFILEINFO: the file version is words 4 to 7, low word first
        return ".".join(str(words[i]) for i in (5, 4, 7, 6))
    except Exception:
        return ""


class Inventory:
    def __init__(self, project, mcp_paths=(), expand=os.path.expandvars, which=shutil.which, version=file_version):
        self.project, self.mcp_paths = project, mcp_paths
        self._expand, self._which, self._version = expand, which, version
        self.problems: list = []

    def _json(self, path):
        """The object in a settings file, or {} when there is none. A file that is there and cannot be read is a problem, not an empty list."""
        path = Path(path)
        if not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            data = None
        if not isinstance(data, dict):
            self.problems.append(f"{path.name} could not be read")
            return {}
        return data

    def _folders(self, path) -> list:
        path = Path(path)
        try:
            return sorted(p for p in path.iterdir() if p.is_dir()) if path.is_dir() else []
        except OSError:
            self.problems.append(f"the folder {path.name} could not be read")
            return []

    def tools(self) -> list:
        rows = []
        for exe, label in PROGRAMS:
            found = [self._which(exe), *(str(Path(self._expand(d)) / exe) for d in PROGRAM_DIRS)]
            path = next((p for p in found if p and os.path.isfile(p) and os.path.getsize(p)), None)       # an empty file is a Store alias, not a program
            if path:
                rows.append((label, self._version(path) or "not stated", "program"))
        rows += [(label, "not read", "desktop app (settings folder found)") for folder, label in SETTINGS_DIRS if Path(self._expand(folder)).is_dir()]
        for folder in EDITOR_DIRS:
            newest = {}
            for child in self._folders(self._expand(folder)):
                m = _EXTENSION.match(child.name.lower())
                if m and m["id"] in EDITOR_EXTENSIONS:
                    newest[m["id"]] = max(newest.get(m["id"], (0,)), tuple(int(n) for n in m["version"].split(".")))
            rows += [(EDITOR_EXTENSIONS[i], ".".join(map(str, v)), "editor extension") for i, v in sorted(newest.items())]
        return rows

    def _servers_in(self, servers, where, off=()) -> list:
        rows = []
        for name, cfg in sorted((servers if isinstance(servers, dict) else {}).items()):
            cfg = cfg if isinstance(cfg, dict) else {}
            args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
            command = str(cfg.get("command") or "")
            spec = launched_spec(command, args)
            if spec and "://" in spec:                     # an address can carry a key
                runs, version = "package from a web address", "NOT FIXED"
            elif spec:
                runs, version = spec, "fixed" if is_pinned(spec) else "NOT FIXED"
            elif command:
                runs, version = ntpath.basename(command), "local program"
            else:
                runs, version = "web address" if cfg.get("url") else "not stated", "remote" if cfg.get("url") else "not stated"
            rows.append((str(name), where, runs, version, "off" if name in off else "on"))
        return rows

    def servers(self) -> list:
        rows = []
        for template in self.mcp_paths:
            path = Path(self._expand(template))
            rows += self._servers_in(self._json(path).get("mcpServers"), f"{path.parent.name}\\{path.name}")
        rows += self._servers_in(self._json(Path(self.project.folder) / ".mcp.json").get("mcpServers"), "this project")
        state = self._json(self._expand("%USERPROFILE%\\.claude.json"))
        rows += self._servers_in(state.get("mcpServers"), "Claude Code, all projects")
        projects = state.get("projects") if isinstance(state.get("projects"), dict) else {}
        for folder, own in projects.items():
            if self.project.is_folder(folder) and isinstance(own, dict):
                off = own.get("disabledMcpServers")
                rows += self._servers_in(own.get("mcpServers"), "Claude Code, this project", off if isinstance(off, list) else ())
        folder = Path(self._expand("%APPDATA%\\Claude\\Claude Extensions Settings"))
        for path in sorted(folder.glob("*.json")) if folder.is_dir() else ():
            rows.append((path.stem, "Claude desktop extension", "extension", "not read", "on" if self._json(path).get("isEnabled") else "off"))
        return rows

    def models(self) -> list:
        """Ollama keeps one manifest file per model: manifests/<registry>/<owner>/<model>/<tag>. Only the names are read."""
        root = Path(self._expand("%OLLAMA_MODELS%"))
        if "%" in str(root):
            root = Path(self._expand("%USERPROFILE%\\.ollama\\models"))
        root = root / "manifests"
        try:
            found = sorted(p.relative_to(root).parts for p in root.glob("*/*/*/*") if p.is_file())
        except OSError:
            self.problems.append("the Ollama model folder could not be read")
            return []
        return [((model if owner == "library" else f"{owner}/{model}"), tag, "Ollama, on this PC") for _registry, owner, model, tag in found]

    def answer(self) -> Answer:
        tools, servers, models = self.tools(), self.servers(), self.models()
        loose = sum(1 for s in servers if s[3] == "NOT FIXED")
        limits = ["AI used in a browser, browser extensions, AI libraries inside the project's own code and models that run in a vendor's cloud are not listed.",
                  "This is what is here today, not what was here during the whole period.", *(p[0].upper() + p[1:] + "." for p in self.problems)]
        if not (tools or servers or models):
            return Answer(1, QUESTION, NOT_SHOWN, "None of the AI tools this report knows was found.", limits=limits)
        tables = [{"title": t, "columns": list(c), "rows": r} for t, c, r in (
            ("AI tools", ("Tool", "Version", "Kind"), tools),
            ("MCP servers (what gives an AI tool access to other things)", ("Name", "Set up in", "Runs", "Version", "State"), servers),
            ("Models on this PC", ("Model", "Tag", "Where"), models)) if r]
        return Answer(1, QUESTION, PARTLY if self.problems else SHOWN, f"{len(tools)} AI tool(s), {len(servers)} MCP server(s) and {len(models)} local model(s).",
                      [("MCP servers without a fixed version", loose)] if servers else [], tables, limits)
