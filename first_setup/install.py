"""What is put on the PC: a Python folder inside Shield's own folder with the few packages it uses, and a shortcut. Nothing else on the PC is changed, and no administrator rights are used.

To take it away again: delete the shortcut and the folder.
"""
import os
import re
import subprocess
import sys

from process_utils import popen_hidden, run_hidden

from . import facts

PACKAGES = ("pystray", "Pillow", "pywin32")                # the least versions stand in requirements.txt
SHORTCUT = """$s = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath('Desktop')) 'EverydayAI-Shield.lnk'))
$s.TargetPath = $env:ES_PROGRAM; $s.Arguments = '"' + $env:ES_SCRIPT + '"'; $s.WorkingDirectory = $env:ES_FOLDER; $s.IconLocation = $env:ES_ICON
$s.Description = 'EverydayAI-Shield - AI Security Monitor Tool'; $s.Save(); if (-not (Test-Path $s.FullName)) { exit 3 }"""


def python_of(root=facts.ROOT, window=False):
    """The Python in Shield's own folder."""
    return os.path.join(root, ".venv", *(("Scripts", "pythonw.exe" if window else "python.exe") if os.name == "nt" else ("bin", "python")))


def wanted(root=facts.ROOT):
    """The packages with their least versions, as requirements.txt has them (without the ones for tests)."""
    with open(os.path.join(root, "requirements.txt"), encoding="utf-8") as fh:
        lines = [x.strip() for x in fh]
    return [x for x in lines if re.split(r"[<>=~! ]", x)[0] in PACKAGES]


def run(command, seconds, env=None):
    """RuntimeError with the end of what it said, when it did not work."""
    done = run_hidden(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=seconds, env=env)
    said = done.stdout.decode("utf-8", "replace").strip()
    if done.returncode:
        raise RuntimeError("exit code " + str(done.returncode) + ": " + said[-500:])
    return said


def own_python(root=facts.ROOT, run=run):
    """Made only when it is not there, or does not start any more (its Python was taken away or replaced)."""
    try:
        run([python_of(root), "-c", "import sys, pip; sys.exit(sys.version_info < (3, 11))"], 60)
        return "it was there already"
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        return run([sys.executable, "-m", "venv", "--clear", os.path.join(root, ".venv")], 300)


def packages(root=facts.ROOT, run=run):
    """Only ready-made packages: building one needs tools that nobody has on a normal PC. One by one, so that one that cannot be had does not cost the others."""
    failed = []
    for package in wanted(root):
        try:
            run([python_of(root), "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "--only-binary", ":all:", "--timeout", "20", "--retries", "2", package], 300)
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            failed.append(package + " (" + str(exc)[-250:] + ")")
    if failed:
        raise RuntimeError("; ".join(failed))


def shortcut(root=facts.ROOT, run=run):
    """The names go in as variables, so a folder with a blank, an apostrophe or an é in it is no problem."""
    env = dict(os.environ, ES_PROGRAM=python_of(root, True), ES_SCRIPT=os.path.join(root, "everydayai-shield.py"), ES_FOLDER=root, ES_ICON=os.path.join(root, "icon_img", "EverydayAI-Shield.ico"))
    run(["powershell", "-NoProfile", "-NonInteractive", "-Command", SHORTCUT], 60, env)


def start(root=facts.ROOT, popen=popen_hidden):
    popen([python_of(root, True), os.path.join(root, "everydayai-shield.py")], cwd=root)


def window(root=facts.ROOT, run=run):
    """Does everything load that the window needs? A program without a console says nothing when it does not start, so it is tried here."""
    run([python_of(root), "-c", "import tkinter; tkinter.Tcl(); import engine, history, sign_window, review_window, evidence_tab, dashboard_view"], 60, dict(os.environ, PYTHONPATH=root))
