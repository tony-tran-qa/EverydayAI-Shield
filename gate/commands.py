"""What packages would this command fetch and run? Pure text work: nothing is started, expanded or looked up."""
from __future__ import annotations

import re
from dataclasses import dataclass

MAX_TEXT = 20000
_SPLIT = re.compile(r"""("(?:[^"]*)"|'(?:[^']*)')|(\|\||&&|[;|\n&])""")
_WORD = re.compile(r"""(?:"[^"]*"|'[^']*'|[^\s"'])+""")
_NPM = re.compile(r"^(?:@[a-z0-9~][\w.~-]*/)?[a-z0-9~][\w.~-]*$", re.I)
_PYPI = re.compile(r"^[a-z0-9](?:[\w.-]*[a-z0-9])?$", re.I)
_NPM_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][\w.-]+)*$", re.I)          # npm reads "1" or "1.2" as a range
_EXACT = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+.]?[0-9a-z.]+)*$", re.I)

RUNNERS = {"npx": "npm", "bunx": "npm", "uvx": "pypi"}                                 # program: registry; the first plain word is the package
SUBCOMMANDS = {("npm", "exec"): "npm", ("npm", "x"): "npm", ("pnpm", "dlx"): "npm", ("yarn", "dlx"): "npm", ("bun", "x"): "npm",
               ("pipx", "run"): "pypi", ("uv", "tool", "run"): "pypi"}
INSTALLS = {("npm", "install"): "npm", ("npm", "i"): "npm", ("npm", "add"): "npm", ("pnpm", "add"): "npm", ("yarn", "add"): "npm",
            ("bun", "add"): "npm", ("pip", "install"): "pypi", ("pip3", "install"): "pypi", ("pipx", "install"): "pypi",
            ("uv", "pip", "install"): "pypi", ("uv", "add"): "pypi", ("uv", "tool", "install"): "pypi"}
VALUE_FLAGS = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t", "--target", "--prefix", "--registry",
               "--python", "--cwd", "-C", "--dir", "--call", "--cache", "--with-requirements", "--root", "--find-links", "-f"}
PACKAGE_FLAGS = {"-p", "--package", "--from", "--with", "--spec"}


@dataclass(frozen=True)
class Package:
    registry: str           # "npm", "pypi" or "url" (a git or web address: no registry to ask)
    name: str
    version: str = ""       # as written; "" when none was given
    exact: bool = False     # one fixed version, not a range or a tag such as latest
    runs: bool = False      # fetched and started in one step


def _unquote(word: str) -> str:
    return re.sub(r"""["']""", "", word)


def pieces(command: str) -> list:
    """The command cut at ; & | && || and new lines, leaving quoted text whole."""
    out, start = [], 0
    for m in _SPLIT.finditer(command):
        if m.group(2):
            out.append(command[start:m.start()])
            start = m.end()
    return [p.strip() for p in [*out, command[start:]] if p.strip()]


def _program(word: str) -> str:
    name = re.split(r"[\\/]", _unquote(word))[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", name)


def parse_spec(spec: str, registry: str, runs: bool):
    """'@scope/name@1.2.3' or 'name==1.2.3' as a Package; None for a local path or something that is not a package name."""
    if re.match(r"^(?:git\+|https?://|git@|github:)", spec, re.I) or " @ " in spec:
        return Package("url", spec[:200], runs=runs)
    if registry == "npm":
        if "@npm:" in spec:                                 # an alias: the real package is behind it
            return parse_spec(spec.split("@npm:", 1)[1], registry, runs)
        at = spec.rfind("@")
        name, version = (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")
        return Package("npm", name.lower(), version, bool(_NPM_EXACT.match(version)), runs) if _NPM.match(name) and not name.startswith(".") else None
    m = re.match(r"^([^\[=<>!~@;\s]+)(?:\[[^\]]*\])?\s*(===?|@|[<>!~]=?)?\s*([^;\s]*)", spec)
    if not m or not _PYPI.match(m.group(1)) or re.search(r"\.(?:whl|zip|txt|py|toml)$|\.gz$", spec, re.I):
        return None
    sign, version = m.group(2) or "", m.group(3)
    return Package("pypi", re.sub(r"[-_.]+", "-", m.group(1)).lower(), version, sign in ("==", "===", "@") and bool(_EXACT.match(version)), runs)


def packages_in(command: str, depth: int = 0) -> list:
    found = []
    for piece in pieces(str(command)[:MAX_TEXT]):
        words = _WORD.findall(piece)
        while words and (re.match(r"^\w+=", words[0]) or _program(words[0]) in ("sudo", "env", "start", "call", "time")):
            words.pop(0)
        if not words:
            continue
        program, rest = _program(words[0]), words[1:]
        if program in ("cmd", "powershell", "pwsh", "bash", "sh") and depth < 3:
            at = next((i for i, w in enumerate(rest) if w.lower() in ("/c", "/k", "-c", "-command", "-lc")), None)
            if at is not None:
                inner = rest[at + 1:]
                text = inner[0][1:-1] if len(inner) == 1 and inner[0][:1] in "\"'" else " ".join(inner)
                found += packages_in(text, depth + 1)
            continue
        plain = [_unquote(w) for w in rest]
        if program in ("python", "python3", "py") and "-m" in plain:
            at = plain.index("-m")
            program, plain = (plain[at + 1], plain[at + 2:]) if len(plain) > at + 1 else ("", [])
        found += _of(program, plain)
    return list(dict.fromkeys(found))


def _of(program: str, words: list) -> list:
    registry, runs, args = RUNNERS.get(program), True, words
    if registry is None:
        for table, starts in ((SUBCOMMANDS, True), (INSTALLS, False)):
            for key, where in table.items():
                if program == key[0] and tuple(w.lower() for w in words[:len(key) - 1]) == key[1:]:
                    registry, runs, args = where, starts, words[len(key) - 1:]
    if registry is None:
        return []
    named, plain, skip = [], [], ""
    for w in args:
        if skip:
            if skip == "package":
                named.append(w)
            skip = ""
        elif w == "--" and runs:
            continue
        elif w.startswith("-"):
            flag, eq, value = w.partition("=")
            if flag in PACKAGE_FLAGS and (runs or flag not in ("-p", "--package")):
                named += [value] if eq else []
                skip = "" if eq else "package"
            elif flag in VALUE_FLAGS and not eq:
                skip = "value"
        else:
            plain.append(w)
            if runs:
                break                                       # everything after the package belongs to the program it starts
    specs = named or plain if runs else named + plain
    return [p for p in (parse_spec(s, registry, runs) for s in specs) if p]
