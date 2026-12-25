"""What is true on this PC, before anything is installed. It only looks: nothing is written, changed or started that stays.

Every fact is taken by itself, so one that cannot be told costs no other one: it stands there as {"problem": "..."} . An old Python must be able to run this file, to say that it is too old.
"""
import importlib.util
import os
import platform
import shutil
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = ("powershell", "schtasks", "netstat", "tasklist", "netsh", "wevtutil", "git", "npm", "nmap")
HOSTS = ("pypi.org", "files.pythonhosted.org")


def ask(command, seconds=20):
    """(exit code, text) of a Windows tool."""
    sys.path.insert(0, ROOT)
    from process_utils import run_hidden
    done = run_hidden(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=seconds)
    return done.returncode, done.stdout.decode("utf-8", "replace").strip()


def registry(path, name):
    """A number or text under HKEY_LOCAL_MACHINE. None when it is not there."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


def windows():
    v = sys.getwindowsversion()
    return {"build": v.build, "release": platform.release(), "edition": registry(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID"),
            "shown_version": registry(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion"), "machine": platform.machine()}


def language():
    import ctypes
    import locale
    kernel = ctypes.windll.kernel32
    return {"id": kernel.GetUserDefaultUILanguage(), "english": kernel.GetUserDefaultUILanguage() & 0xFF == 9, "ansi": locale.getpreferredencoding(False), "oem": kernel.GetOEMCP()}


def python():
    return {"version": list(sys.version_info[:3]), "bits": 64 if sys.maxsize > 2 ** 32 else 32, "store": "WindowsApps" in sys.base_prefix, "platform": sysconfig.get_platform(),
            "window": importlib.util.find_spec("tkinter") is not None and importlib.util.find_spec("_tkinter") is not None,
            "venv": importlib.util.find_spec("venv") is not None and importlib.util.find_spec("ensurepip") is not None}


def folder(root=ROOT):
    low = root.lower()
    probe = os.path.join(root, ".setup-write-test")
    started = time.time()
    try:
        with open(probe, "w") as fh:
            fh.write("x")
        os.remove(probe)
        problem = ""
    except OSError as exc:
        problem = type(exc).__name__ + " " + str(exc.errno)
    longest = max((len(os.path.join(at, f)) for at, dirs, files in os.walk(root) if ".git" not in at and ".venv" not in at for f in files), default=0)
    temp = tempfile.gettempdir().lower()
    return {"writes": not problem, "problem": problem, "write_ms": round((time.time() - started) * 1000), "free_mb": shutil.disk_usage(root).free // 2 ** 20, "in_temp": low.startswith(temp + os.sep),
            "cloud": next((n for n in ("onedrive", "dropbox", "google drive", "icloud") if n in low), ""), "network": root.startswith("\\\\"), "programs": "\\program files" in low, "longest_path": longest,
            "marked_from_web": marked(os.path.join(root, "setup.bat"))}


def marked(path):
    """Does the file still have the mark that it came from the internet?"""
    try:
        with open(path + ":Zone.Identifier") as fh:
            return "ZoneId=3" in fh.read()
    except OSError:
        return False


def files(root=ROOT):
    """Is the download whole, and are the checks the published ones?"""
    sys.path.insert(0, root)
    import check_trust
    odd = [(i.name, i.state) for i in check_trust.CheckTrust(__import__("pathlib").Path(root) / "checks").scan() if i.state not in check_trust.MAY_RUN]
    missing = [n for n in ("everydayai-shield.py", "engine.py", "config.json", "requirements.txt", "card_help.toml", os.path.join("icon_img", "EverydayAI-Shield.ico")) if not os.path.exists(os.path.join(root, n))]
    return {"missing": missing, "not_as_published": odd}


def protection():
    """What Windows may hold back. Smart App Control: 0 off, 1 on, 2 it only looks."""
    guard = r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access"
    return {"smart_app_control": registry(r"SYSTEM\CurrentControlSet\Control\CI\Policy", "VerifiedAndReputablePolicyState"),
            "controlled_folders": registry(guard, "EnableControlledFolderAccess"), "long_paths": registry(r"SYSTEM\CurrentControlSet\Control\FileSystem", "LongPathsEnabled")}


def powershell():
    code, said = ask(["powershell", "-NoProfile", "-NonInteractive", "-Command", "$ExecutionContext.SessionState.LanguageMode.ToString() + ' ' + $PSVersionTable.PSVersion.ToString()"])
    mode, _blank, version = said.splitlines()[-1].partition(" ") if said else ("", "", "")
    return {"works": code == 0, "mode": mode, "version": version}


def tools():
    return {name: shutil.which(name) is not None for name in TOOLS}


def network():
    out = {"proxy": bool(os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"))}
    for host in HOSTS:
        try:
            socket.create_connection((host, 443), 6).close()
            out[host] = True
        except OSError:
            out[host] = False
    return out


def user():
    import ctypes
    return {"administrator": bool(ctypes.windll.shell32.IsUserAnAdmin())}


def shield(root=ROOT):
    sys.path.insert(0, root)
    import single_instance
    return {"runs": single_instance.running(), "set_up_before": os.path.isdir(os.path.join(root, ".venv")), "own_settings": os.path.exists(os.path.join(root, "config.local.json"))}


ALL = (windows, language, python, folder, files, protection, powershell, tools, network, user, shield)


def gather(sources=ALL):
    """{name: fact}, each with the milliseconds it took."""
    out = {}
    for look in sources:
        started = time.time()
        try:
            fact = look()
        except Exception as exc:                      # whatever it is: it is told, and the next one is looked at
            fact = {"problem": type(exc).__name__ + ": " + str(exc)[:200]}
        fact["ms"] = round((time.time() - started) * 1000)
        out[look.__name__] = fact
    return out
