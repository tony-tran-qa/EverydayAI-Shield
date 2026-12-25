"""The log of the setup, and the one file that can be sent to whoever helps. Both stay on this PC, outside the Shield folder, so they are there also when nothing could be written in that folder.

Names of the user and of the PC, and the user's folder, are replaced before a line is written.
"""
import json
import os
import re
import tempfile
import time
import traceback

KEEP = 10


def home():
    """%LOCALAPPDATA%\\EverydayAI-Shield\\setup, or the temporary folder when that cannot be made."""
    for base in (os.environ.get("LOCALAPPDATA"), tempfile.gettempdir()):
        if base:
            path = os.path.join(base, "EverydayAI-Shield", "setup")
            try:
                os.makedirs(path, exist_ok=True)
                return path
            except OSError:
                continue
    return tempfile.gettempdir()


def clean(text, environ=os.environ):
    """Without the names of this user and this PC."""
    text = str(text)
    for name, shown in (("USERPROFILE", "%USERPROFILE%"), ("HOME", "%USERPROFILE%"), ("USERNAME", "<user>"), ("COMPUTERNAME", "<this PC>"), ("USERDOMAIN", "<domain>")):
        value = environ.get(name) or ""
        if len(value) > 2:
            for form in {value, value.replace("\\", "\\\\"), value.replace("\\", "/")}:
                text = re.sub(r"(?<!\w)" + re.escape(form) + r"(?!\w)", lambda _m: shown, text, flags=re.I)
    return text


class Report:
    def __init__(self, folder=None, now=None, say=print):
        self.folder, self._say = folder or home(), say
        self.stamp = time.strftime("%Y-%m-%d_%H%M%S", now or time.localtime())
        self.log, self.file = (os.path.join(self.folder, "setup_" + self.stamp + end) for end in (".log", ".json"))
        self.data = {"started": self.stamp, "steps": []}

    def line(self, text, show=True):
        text = clean(text)
        if show:
            self._say(text)
        try:
            with open(self.log, "a", encoding="utf-8") as fh:
                fh.write(time.strftime("%H:%M:%S ") + text + "\n")
        except OSError:
            pass                                          # the screen has it; a log that cannot be written stops nothing

    def step(self, name, work, needed=True):
        """Do one step, and write down how it went and how long it took. -> what it gave, or None when it failed. A step that is not needed only leaves a note."""
        started = time.time()
        try:
            result, ok, why = work(), True, ""
        except Exception as exc:
            result, ok, why = None, False, type(exc).__name__ + ": " + str(exc)[:600]
            self.line(traceback.format_exc(), show=False)
        self.data["steps"].append({"step": name, "ok": ok, "needed": needed, "seconds": round(time.time() - started, 1), "problem": clean(why)})
        if not ok:
            self.line(why, show=False)
        short = " ".join(why.split())
        self.line(("  OK    " if ok else "  FAILED " if needed else "  NOTE  ") + name + ("" if ok else ": did not work. " + short[:160] + ("... (more in the log)" if len(short) > 160 else "")))
        return result

    def save(self, **more):
        """After every step, so a setup that ends in the middle leaves what was known until then."""
        self.data.update(more)
        try:
            with open(self.file, "w", encoding="utf-8") as fh:
                fh.write(clean(json.dumps(self.data, indent=1, ensure_ascii=False)))
            self.tidy()
        except OSError:
            pass

    def tidy(self):
        """Only the files of setup itself; the last ten times are kept."""
        times = sorted({n[6:23] for n in os.listdir(self.folder) if re.fullmatch(r"setup_\d{4}-\d\d-\d\d_\d{6}\.(log|json)", n)})
        for old in times[:-KEEP]:
            for end in (".log", ".json"):
                path = os.path.join(self.folder, "setup_" + old + end)
                if os.path.exists(path):
                    os.remove(path)
