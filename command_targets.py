"""What exactly does a command delete or stop? Read from its text, nothing is run. When it cannot be told for certain, it is not told.

    without_deletes(command, folders)     the command without each delete whose every target is inside one of these folders
    without_stops(command, programs)      the command without each stop of a process that is one of these programs, or that the command started itself

What is left can be judged as before (ai_evidence/linking.py): a delete that is still there is one that went somewhere else, or one that nobody can follow.
PowerShell is read here, and Python in a here-string. A value counts only when it is given once, as plain text, or put together from such values.
"""
from __future__ import annotations

import ast
import ntpath
import os
import re

KEPT = {".git", "_backup", "history", "approvals", "signatures"}        # inside a folder of yours, these are never taken as covered
ENV = ("TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA")
_DELETE = re.compile(r"(?i)(?<![\w.$-])(?:remove-item|rm|ri|rd|rmdir|del|erase)(?=\s)")
_COPY = re.compile(r"(?i)(?<![\w.$-])robocopy(?:\.exe)?(?=\s)")
_AWAY = re.compile(r"\s(?:\d|\*)?>>?\s*(?:&1|\$null)(?=\s|$)")                        # what it says goes somewhere else
_STOP = re.compile(r"(?i)(?<![\w.$-])(?:stop-process|taskkill(?:\.exe)?)(?=\s|$)")
_SET = re.compile(r"(?m)\$(?:(?:script|global|local|private):)?(\w+)\s*(\+|-|\*|/|\?\?)?=(?![=])\s*")
_EACH = re.compile(r"(?i)\bforeach\s*\(\s*\$(\w+)\s+in\s+")
_CD = re.compile(r"(?i)(?<![\w.$-])(?:set-location|push-location|pop-location|cd|chdir|sl|pushd|popd)(?=[\s;]|$)")
_LIST = re.compile(r"(?i)(?<![\w.$-])(?:get-childitem|gci|dir|ls)(?=\s)")
_HERE = re.compile(r"@'\r?\n(.*?)\r?\n'@", re.S)
_ANY_HERE = re.compile(r"@(['\"])\r?\n.*?\r?\n\1@|<#.*?(?:#>|\Z)", re.S)            # a here-string, or a comment over several lines
_ENV_SET = re.compile(r"(?i)\$\{?env:(\w+)\}?\s*=(?!=)|\benviron\[\s*['\"](\w+)['\"]\s*\]\s*=(?!=)")
_OTHER_WAYS = re.compile(r"(?i)\b(?:set|new|clear|remove)-variable\b|-(?:out|pipeline|error|warning|information)variable\b|\s-(?:ov|pv|ev)\b|\[ref\]|\bsv\s")   # to give a variable a value
_OTHER_ENV = re.compile(r"(?i)setenvironmentvariable|\bputenv\b|\benviron\.(?:update|setdefault|pop|clear)\b|\benv:\\|\bset-item\s+['\"]?env:")
_WITH_VALUE = {"-erroraction", "-ea", "-exclude", "-include", "-filter", "-depth", "-errorvariable", "-warningaction", "-stream", "-credential"}
_NAMES_IT = {"-path", "-literalpath", "-lp", "-pspath"}
_FINDS = re.compile(r"(?i)^\s*\(?\s*@?\(?\s*(?:get-ciminstance|get-wmiobject|get-process|gcim|gwmi|gps|ps)\b")
_STARTS = re.compile(r"(?i)^\s*\(?\s*(?:start-process|saps)\b[^;\n]*-passthru\b|^\s*\[(?:system\.)?diagnostics\.process\]::start\(")


# ---- the parts of a line of PowerShell

def _end(text: str, start: int, stops: str = ";|\n") -> int:
    """Where a statement that begins at `start` ends: outside quotes and brackets."""
    depth, quote, i = 0, "", start
    while i < len(text):
        c = text[i]
        if quote:
            if c == "`" and quote == '"':
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "`":
            i += 1                                                       # a line that goes on, or a letter that means itself
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if not depth:
                return i
            depth -= 1
        elif c in stops and not depth:
            return i
        elif c == "#" and not depth and (i == start or text[i - 1].isspace()):
            return i
        i += 1
    return i


def _words(text: str) -> list:
    """The words of a statement, quotes and brackets kept: -Path "a b",'c'  ->  ['-Path', '"a b"', ',', "'c'"]"""
    out, i = [], 0
    while i < len(text):
        if text[i].isspace():
            i += 1
        elif text[i] == "`" and text[i + 1:i + 2] in ("\n", "\r"):         # the line goes on
            i += 2
        elif text[i] == ",":
            out.append(",")
            i += 1
        else:
            j = _end(text, i, " \t\r\n,")
            j = max(j, i + 1)
            out.append(text[i:j])
            i = j
    return out


def _map(text: str) -> tuple:
    """(for each character: is it only text, that is in quotes, a here-string or a comment; for each character: the open blocks { it stands in)"""
    plain, blocks, here, i, open_ = [False] * (len(text) + 1), [()] * (len(text) + 1), {m.start(): m.end() for m in _ANY_HERE.finditer(text)}, 0, ()
    while i < len(text):
        c, end = text[i], i + 1
        if i in here:
            end = here[i]
        elif c in "'\"":
            end = i + 1
            while end < len(text) and text[end] != c:
                end += 2 if c == '"' and text[end] == "`" else 1
            end = min(end + 1, len(text))
        elif c == "#" and (i == 0 or text[i - 1].isspace() or text[i - 1] in ";{("):
            end = text.find("\n", i) if "\n" in text[i:] else len(text)
        elif c == "`":
            end = min(i + 2, len(text))
        elif c == "{":
            open_ += (i,)
        elif c == "}":
            open_ = open_[:-1]
        for n in range(i, end):
            plain[n], blocks[n] = end > i + 1 and c != "`", open_
        i = end
    blocks[len(text)] = open_
    return plain, blocks


class _Shell:
    """The values in one command, as they are at the place `at`."""

    def __init__(self, text: str, env: dict):
        self.text, self.at, self.given = text, len(text), {}
        self.env = {} if _OTHER_ENV.search(text) else {k.upper(): v for k, v in env.items() if k.upper() in ENV}
        for m in _ENV_SET.finditer(text):
            self.env.pop((m[1] or m[2]).upper(), None)
        self.masked, self.blocks = _map(text)
        if _OTHER_WAYS.search(text):
            return
        for m in _SET.finditer(text):
            if not self.masked[m.start()]:
                self.given.setdefault(m[1].lower(), []).append((m.start(), "" if m[2] else text[m.end():_end(text, m.end(), ";\n")]))
        for m in _EACH.finditer(text):
            if not self.masked[m.start()]:
                self.given.setdefault(m[1].lower(), []).append((m.start(), text[m.end():_end(text, m.end(), ";\n")]))

    def certain(self, place: int) -> bool:
        """Has what stands there run when the command comes to `at`? Not when it stands later, or in a block that may be skipped."""
        there, here = self.blocks[place], self.blocks[min(self.at, len(self.text))]
        return place < self.at and here[:len(there)] == there

    def once(self, name: str) -> str:
        """What a variable is set to, when it is set exactly once, and before."""
        values = self.given.get(name.lower(), [])
        return values[0][1].strip() if len(values) == 1 and self.certain(values[0][0]) else ""

    def value(self, word: str, depth: int = 0):
        """The text that a word stands for, or None."""
        word = word.strip()
        if depth > 6 or not word:
            return None
        if word.startswith("(") and word.endswith(")") and _end(word, 1) == len(word) - 1:
            return self.value(word[1:-1], depth + 1)
        if re.match(r"(?i)join-path\s", word):
            parts = [w for w in _words(word)[1:] if w.lower() not in ("-path", "-childpath")]
            both = [self.value(w, depth + 1) for w in parts]
            return ntpath.join(*both) if len(both) == 2 and all(both) else None
        if re.fullmatch(r"(?i)\[(?:system\.)?io\.path\]::gettemppath\(\)", word):
            return self.env.get("TEMP")
        if word[0] == "'" and word[-1] == "'" and len(word) > 1:
            inner = word[1:-1]
            return inner.replace("''", "'") if "'" not in inner.replace("''", "") else None
        if word[0] == '"' and word[-1] == '"' and len(word) > 1:
            word = word[1:-1]
            if '"' in word:
                return None
        elif re.search(r"[\s'\"(){}\[\]@+;|&<>]", word):
            return None
        return self._fill(word, depth)

    def _fill(self, text: str, depth: int):
        """Put in the variables of a "text" or a bare path."""
        if "`" in text or "$(" in text:
            return None
        lost = False

        def one(m):
            nonlocal lost
            name = m[1] or m[2]
            got = self.env.get(name[4:].upper()) if name.lower().startswith("env:") else self.value(self.once(name), depth + 1)
            lost = lost or not got or bool(re.match(r"\.\w|\[", text[m.end():m.end() + 2]))      # $a.FullName is something else than $a
            return got or ""
        out = re.sub(r"\$(?:\{([\w:]+)\}|((?:env:)?\w+))", one, text)
        return None if lost or "$" in out or not out else out

    def folder(self, at: int):
        """The working folder at this place in the text, or None when it is not certain."""
        here = None
        for m in _CD.finditer(self.text, 0, at):
            if self.masked[m.start()]:
                continue
            if not self.certain(m.start()):
                return None
            words = [w for w in _words(self.text[m.end():_end(self.text, m.end())]) if w.lower() not in ("-path", "-literalpath")]
            to = self.value(words[0]) if len(words) == 1 and not m[0].lower().startswith("pop") else None
            here = _full(to, here)
        return here


def _full(path, folder):
    """The path from its drive on, without . and .. ; None when that cannot be told."""
    if not path:
        return None
    path = path.replace("/", "\\")
    if not re.match(r"[A-Za-z]:\\", path):
        if not folder or re.match(r"[A-Za-z]:|\\|~|-", path):
            return None
        path = ntpath.join(folder, path)
    return ntpath.normpath(path)


def inside(path, folders) -> bool:
    """Is this path in one of the folders (not the folder itself), and not one of the things that are never covered?"""
    if not path:
        return False
    parts = ntpath.normpath(path).lower().split("\\")
    for folder in folders:
        home = ntpath.normpath(folder.replace("/", "\\")).lower().rstrip("\\").split("\\")
        rest = parts[len(home):]
        if len(home) > 1 and parts[:len(home)] == home and rest and rest[0].strip("*?.") and not KEPT & set(rest):
            return True
    return False


# ---- deletes

def without_deletes(command: str, folders, env=None) -> str:
    shell = _Shell(command, os.environ if env is None else env)
    gone = []
    for m in _DELETE.finditer(command):
        end, shell.at = _end(command, m.end()), m.start()
        if not shell.masked[m.start()] and all(inside(t, folders) for t in _targets(shell, m, end) or [None]):
            gone.append((m.start(), end))
    for m in _COPY.finditer(command):
        end, shell.at = _end(command, m.end()), m.start()
        if not shell.masked[m.start()] and all(inside(t, folders) for t in _emptied(shell, m, end) or [None]):
            gone.append((m.start(), end))
    for m in _HERE.finditer(command):
        gone += [(m.start(1) + a, m.start(1) + b) for a, b in _python_deletes(m[1], folders, shell.env)]
    return _cut(command, gone)


def _cut(text: str, spans) -> str:
    for a, b in sorted(spans, reverse=True):
        text = text[:a] + " " + text[b:]
    return text


def _targets(shell: _Shell, m, end: int):
    """The full path of everything that this statement deletes; [] or a None in it when that cannot be told."""
    words, out, skip = _words(shell.text[m.end():end]), [], False
    for word in words:
        low = word.lower()
        if skip:
            skip = False
        elif low in _WITH_VALUE:
            skip = True
        elif low in _NAMES_IT or word == "," or re.fullmatch(r"-[a-z]+(:\$(true|false))?|/[a-z]", low):
            continue
        elif low.startswith("-"):
            return []                                                    # a switch that is not known may take a word
        else:
            out.append(word)
    here = shell.folder(m.start())
    if not out or any(re.match(r"\$_(?!\w)|\$psitem\b", w, re.I) for w in out):
        return [_listed(shell, m.start(), here)] if all(re.fullmatch(r"(?i)\$(?:_|psitem)(?:\.(?:fullname|pspath))?", w) for w in out) else []
    return [_full(shell.value(w), here) for w in out]


def _emptied(shell: _Shell, m, end: int) -> list:
    """robocopy <from> <to> [files] [/options]: where it can delete. That is <to>, and with /MOV and /MOVE also <from>. [] or a None in it when that cannot be told."""
    words = [shell.value(w) for w in _words(_AWAY.sub(" ", shell.text[m.end():end]))]
    if None in words[2:] or len(words) < 2 or any((w or "").startswith("/") for w in words[:2]) or any(w.lower().startswith("/job") for w in words[2:]):       # a job file holds options that do not stand here
        return []
    here = shell.folder(m.start())
    return [_full(w, here) for w in (words[:2] if any(w.lower() in ("/mov", "/move") for w in words[2:]) else words[1:2])]


def _listed(shell: _Shell, at: int, here):
    """Get-ChildItem <folder> | ... Remove-Item: something in that folder, or None."""
    line = max(shell.text.rfind("\n", 0, at), shell.text.rfind(";", 0, at)) + 1
    found = list(_LIST.finditer(shell.text, line, at))
    if len(found) != 1 or shell.text[line:found[0].start()].strip() or "|" not in shell.text[found[0].end():at]:
        return None
    words = [w for w in _words(shell.text[found[0].end():_end(shell.text, found[0].end())])]
    plain = [w for i, w in enumerate(words) if not w.startswith("-") and (i == 0 or words[i - 1].lower() not in _WITH_VALUE)]
    folder = _full(shell.value(plain[0]), here) if len(plain) == 1 else None
    return ntpath.join(folder, "something") if folder and not re.search(r"[*?]", folder) else None


# ---- the same in Python

def _python_deletes(code: str, folders, env) -> list:
    """[(start, end)] of each shutil.rmtree( whose folder is inside."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return []
    given: dict = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            _note(given, node.targets[0], node.value)
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.For, ast.comprehension, ast.NamedExpr)):
            for target in getattr(node, "targets", None) or [node.target]:
                _note(given, target, None)
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            _note(given, node.optional_vars, node.context_expr)
        elif isinstance(node, ast.arg):
            given.setdefault(node.arg, []).append(None)
    lines = [0]
    for line in code.splitlines(keepends=True):
        lines.append(lines[-1] + len(line))
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "shutil.rmtree" and node.args and node.end_lineno == node.lineno and code.isascii():
            if inside(_full(_python(node.args[0], given, env), None), folders):
                start = lines[node.lineno - 1] + node.col_offset
                out.append((start, start + len("shutil.rmtree(")))
    return out


def _note(given: dict, target, value):
    if isinstance(target, (ast.Tuple, ast.List)):
        pairs = zip(target.elts, value.elts) if isinstance(value, ast.Tuple) and len(value.elts) == len(target.elts) else ((t, None) for t in target.elts)
        for t, v in pairs:
            _note(given, t, v)
    elif isinstance(target, ast.Name):
        given.setdefault(target.id, []).append(value)


def _python(node, given: dict, env: dict, depth: int = 0):
    """The path that an expression stands for, or None."""
    if depth > 8 or node is None:
        return None
    more = lambda one: _python(one, given, env, depth + 1)                # noqa: E731
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) and node.value else None
    if isinstance(node, ast.Name):
        values = given.get(node.id, [])
        return more(values[0]) if len(values) == 1 else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        a, b = more(node.left), more(node.right)
        return ntpath.join(a, b) if a and b else None
    if isinstance(node, ast.JoinedStr):
        parts = [v.value if isinstance(v, ast.Constant) else more(v.value) if isinstance(v, ast.FormattedValue) and v.format_spec is None and v.conversion == -1 else None for v in node.values]
        return "".join(parts) if parts and all(isinstance(p, str) for p in parts) else None
    if isinstance(node, ast.Subscript) and ast.unparse(node.value) == "os.environ" and isinstance(node.slice, ast.Constant):
        return env.get(str(node.slice.value).upper())
    if isinstance(node, ast.Call):
        name, args = ast.unparse(node.func), node.args
        if name in ("Path", "pathlib.Path", "str", "os.path.join") and args and not node.keywords:
            parts = [more(a) for a in args]
            return ntpath.join(*parts) if all(parts) else None
        if name in ("os.environ.get", "os.getenv") and args and isinstance(args[0], ast.Constant):
            return env.get(str(args[0].value).upper())
        if name in ("tempfile.mkdtemp", "tempfile.TemporaryDirectory") and not any(k.arg == "dir" for k in node.keywords) and not args:
            return ntpath.join(env["TEMP"], "tmp") if env.get("TEMP") else None
        if name == "tempfile.gettempdir":
            return env.get("TEMP")
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("resolve", "absolute") and not args:
            return more(node.func.value)
    return None


# ---- stopping a program

def without_stops(command: str, programs) -> str:
    shell, names = _Shell(command, {}), [p.lower() for p in programs]
    gone = []
    for m in _STOP.finditer(command):
        end, shell.at = _end(command, m.end()), m.start()
        if not shell.masked[m.start()] and _known_stop(shell, m, end, names):
            gone.append((m.start(), end))
    return _cut(command, gone)


def _names(text: str, programs) -> bool:
    """Does this look for one of the programs? Not when it leaves that one out."""
    low = text.lower()
    return any(re.search(rf"(?<![\w-]){re.escape(p)}", low) for p in programs) and not any(re.search(rf"-(?:c|i)?not(?:match|like)\s+['\"][^'\"]*{re.escape(p)}", low) for p in programs)


def _known_stop(shell: _Shell, m, end: int, programs) -> bool:
    said = shell.text[m.end():end]
    low = said.lower()
    if m[0].lower().startswith("taskkill"):
        image = re.findall(r"(?i)/im\s+(\S+)", said)
        return bool(image) and not re.search(r"(?i)/(?:fi|pid)\b", said) and all(_names(i, programs) for i in image) and not shell.text[end:end + 1] == "|"
    roots = {n.lower() for n in re.findall(r"\$\{?(\w+)", said)} - {"true", "false", "null"}
    if not roots:
        name = re.search(r"-(?:name|processname)\s+(.+)", low)
        if name:
            return all(w == "," or w.startswith("-") or _names(w, programs) for w in _words(re.split(r"\s-\w", name[1])[0]))
        roots = {"_"} if not re.search(r"-id\b|\d", low) else set()
        if not roots:
            return False
    if roots & {"_", "psitem"}:
        start = max(shell.text.rfind("\n", 0, m.start()), shell.text.rfind(";", 0, m.start())) + 1
        line = shell.text[start:m.start()]
        first = re.match(r"\s*@?\(?\$(\w+)\)?\s*\|", line)
        if first is None:
            return roots <= {"_", "psitem"} and "|" in line and bool(_FINDS.match(line)) and _names(line, programs)
        roots = (roots - {"_", "psitem"}) | {first[1].lower()}
    return bool(roots) and all(_theirs(shell, name, programs) for name in roots)


def _theirs(shell: _Shell, name: str, programs, depth: int = 0) -> bool:
    """Is this variable a process of one of the programs, or one that the command started itself?"""
    given = shell.once(name)
    if not given or depth > 3:
        return False
    if _STARTS.match(given):
        return True
    if _FINDS.match(given):
        return _names(given, programs)
    other = re.match(r"@?\(?\$(\w+)(?:\.\w+)*\)*\s*(?:\)|$|\|)", given)
    return bool(other) and other[1].lower() != name and _theirs(shell, other[1].lower(), programs, depth + 1)
