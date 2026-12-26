"""Shield starts without a console, so an error before its window is there would be seen by nobody. Then a box says it, and logs\\start_error.log has the whole text.

    start_errors.watch(folder)      the first thing the program does
    start_errors.done()             the window is there: from now on Shield's own log and window tell what is wrong
"""
import os
import sys
import time
import traceback

LIMIT = 200 * 1024
_state = {"folder": "", "before": None}


def watch(folder):
    _state.update(folder=str(folder), before=sys.excepthook)
    sys.excepthook = tell


def done():
    if _state["before"]:
        sys.excepthook, _state["before"] = _state["before"], None


def tell(kind, error, trace, box=None):
    text = "".join(traceback.format_exception(kind, error, trace))
    path = write(text)
    hint = "Python " + ".".join(map(str, sys.version_info[:3])) + (" is too old: 3.11 or newer is needed. " if sys.version_info < (3, 11) else ". ")
    (box or show)("EverydayAI-Shield could not start.\n\n" + kind.__name__ + ": " + str(error)[:300] + "\n\n" + hint + "Start setup.bat again: it says what is in the way." + ("\n\nThe whole text: " + path if path else ""))
    if sys.stderr is not None:
        sys.stderr.write(text)


def write(text):
    """-> where it stands, or "" when it could not be written."""
    for folder in (os.path.join(_state["folder"], "logs"), os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "EverydayAI-Shield", "setup")):
        path = os.path.join(folder, "start_error.log")
        try:
            os.makedirs(folder, exist_ok=True)
            full = os.path.exists(path) and os.path.getsize(path) > LIMIT
            with open(path, "w" if full else "a", encoding="utf-8") as fh:
                fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + "Python " + sys.version.split()[0] + "\n" + text + "\n")
            return path
        except OSError:
            continue
    return ""


def show(text):
    if os.name == "nt" and not (sys.stderr and sys.stderr.isatty()):
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, text, "EverydayAI-Shield", 0x10)
