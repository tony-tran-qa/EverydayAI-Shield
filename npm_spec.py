"""The package that a command fetches from a registry when it starts (npx, uvx and the like), and whether its version is fixed."""
import ntpath
import re

NPM, PYPI = "npm", "pypi"
RUNNERS = {("npx",): NPM, ("bunx",): NPM, ("pnpm", "dlx"): NPM, ("yarn", "dlx"): NPM, ("npm", "exec"): NPM, ("npm", "x"): NPM, ("uvx",): PYPI, ("uv", "tool", "run"): PYPI, ("pipx", "run"): PYPI}
SHELLS = ("cmd", "powershell", "pwsh", "sh", "bash")                                    # the command stands in their parameters: cmd /c npx -y name
NAMES_IT = ("-p", "--package", "--from", "--spec")                                       # the package can stand behind their "="; else it is the next word
TAKES_A_WORD = ("--registry", "--cache", "--python", "--with", "--index", "--index-url", "--extra-index-url")
EXACT = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?")
EXACT_PYPI = re.compile(r"\d[0-9A-Za-z.!+]*")


def parse(spec) -> tuple:
    """'@scope/name@1.2.3' -> ('@scope/name', '1.2.3'); 'name' -> ('name', None). uvx also writes name==1.2.3."""
    spec = (spec or "").strip().strip("'\"").lower()
    name, equal, version = spec.partition("==")
    if not equal:
        at = spec.rfind("@")
        name, version = (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")
    return name, version or None


def is_pinned(spec) -> bool:
    """True only for one exact version. @latest, other tags, a range (^1, ~1.2, >=1, 1.x) and a part of a version (@1) can bring another release tomorrow."""
    version = parse(spec)[1] or ""
    return bool((EXACT_PYPI if "==" in (spec or "") else EXACT).fullmatch(version))


def _program(word) -> str:
    name = re.sub(r"\.(cmd|exe|bat|ps1)$", "", ntpath.basename(str(word).strip("'\"")).lower())
    return "npx" if name == "npx-cli.js" else name


def launched(command, args, registry=None):
    """The package that this command fetches, as it is written there; None for a local program (or for another registry than the asked one)."""
    words = [str(command), *(str(a) for a in args or [])]
    if _program(command) in SHELLS:
        words = " ".join(words[1:]).split()
        while words and not any(_program(words[0]) == r[0] for r in RUNNERS):
            words = words[1:]
    elif _program(command) == "node":                                                    # node ...\\npx-cli.js -y name
        words = words[1:]
    for runner, source in RUNNERS.items():
        if tuple(_program(w) for w in words[:len(runner)]) == runner:
            return _package(words[len(runner):]) if registry in (None, source) else None
    return None


def _package(words):
    skip = False
    for word in words:
        option, equal, value = word.partition("=")
        if skip:
            skip = False
        elif option in NAMES_IT and equal:
            return value.strip("'\"")
        elif option in TAKES_A_WORD:
            skip = not equal
        elif not word.startswith("-"):
            return word.strip("'\"")
    return None
