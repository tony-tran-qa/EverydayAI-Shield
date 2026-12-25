"""What the facts mean for the installation. A STOP would end in a program that does not start; a NOTE says what will be different, and what to do about it. Pure: facts in, answers out."""
from collections import namedtuple

STOP, NOTE = "STOP", "NOTE"
Answer = namedtuple("Answer", "level id what fix")
OLDEST_PYTHON, OLDEST_WINDOWS, SPACE_MB, LONGEST = (3, 11), 17763, 400, 250
PYTHON = "Install Python 3.11 or newer: open a command window, type  winget install 9NQ7512CXL7T  and press Enter, then  py install default . Or get it at python.org/downloads. Then start setup.bat again."


def judge(facts):
    f = Facts(facts)
    found = []

    def say(level, id_, when, what, fix):
        if when:
            found.append(Answer(level, id_, what, fix))

    version = tuple(f("python", "version") or OLDEST_PYTHON)
    say(STOP, "python_old", version[:2] < OLDEST_PYTHON, "Python " + ".".join(map(str, version)) + " is too old", PYTHON)
    say(STOP, "python_window", f("python", "window") is False, "This Python has no tkinter, so it cannot open a window", "Install Python again from python.org/downloads, with \"tcl/tk and IDLE\" ticked.")
    say(STOP, "python_venv", f("python", "venv") is False, "This Python cannot make a folder of its own for the packages (venv or pip is missing)", "Install Python again from python.org/downloads, with \"pip\" ticked.")
    say(NOTE, "python_32", f("python", "bits") == 32, "This is a 32-bit Python: the icon next to the clock may be missing", "Install the 64-bit Python.")
    say(STOP, "windows_old", (f("windows", "build") or OLDEST_WINDOWS) < OLDEST_WINDOWS, "This Windows is older than Windows 10 version 1809", "Update Windows first.")
    say(STOP, "in_temp", f("folder", "in_temp") is True, "Shield is in the temporary folder, probably still inside the ZIP file", "Right-click the ZIP file, Extract All, to a folder of your own such as C:\\EverydayAI-Shield, and start setup.bat there.")
    say(STOP, "folder_locked", f("folder", "writes") is False, "Nothing can be written in this folder (" + str(f("folder", "problem")) + ")", "Move the folder to a place of your own, for example C:\\EverydayAI-Shield. If Windows asked about \"Controlled folder access\", allow Python there.")
    say(STOP, "no_space", (f("folder", "free_mb") or SPACE_MB) < SPACE_MB, "Less than " + str(SPACE_MB) + " MB are free on this drive", "Make room, and start setup.bat again.")
    say(STOP, "files_missing", bool(f("files", "missing")), "Files are missing: " + ", ".join(f("files", "missing") or ()), "Download the ZIP file again and extract all of it.")
    say(STOP, "files_changed", bool(f("files", "not_as_published")), "Check files are not the published ones: " + ", ".join(n for n, _s in f("files", "not_as_published") or ()), "Download the ZIP file again. Shield does not run a check that was changed.")
    say(STOP, "runs", f("shield", "runs") is True, "EverydayAI-Shield is running", "Right-click its icon next to the clock, Quit EverydayAI-Shield, and start setup.bat again.")

    say(NOTE, "network_folder", f("folder", "network") is True, "Shield is in a network folder", "Better copy it to this PC: it scans every few minutes, also when the network is away.")
    say(NOTE, "cloud_folder", bool(f("folder", "cloud")), "The folder is synchronised to the cloud, so the logs of this PC would go there too", "Better move it to a folder that is not synchronised.")
    say(NOTE, "long_paths", (f("folder", "longest_path") or 0) > LONGEST and f("protection", "long_paths") != 1, "Some file names are very long with this folder", "Move it closer to the start of the drive, for example C:\\EverydayAI-Shield.")
    say(NOTE, "marked", f("folder", "marked_from_web") is True, "Windows still marks these files as downloaded, so it may ask before it opens them", "Next time: right-click the ZIP file, Properties, Unblock, and only then extract it.")
    say(NOTE, "smart_app_control", f("protection", "smart_app_control") == 1, "Smart App Control is on: Windows may hold back Python packages that are not signed", "When the icon next to the clock is missing afterwards, this is the likely reason. Everything else works without it.")
    say(NOTE, "controlled_folders", f("protection", "controlled_folders") == 1, "Controlled folder access is on: Windows may keep Python from writing on the desktop", "When the shortcut is missing afterwards, start Shield with start_shield.bat.")
    say(NOTE, "powershell", f("powershell", "works") is False or f("powershell", "problem") is not None, "PowerShell does not answer", "Some cards will say \"Not fully checked\".")
    say(NOTE, "powershell_limited", (f("powershell", "mode") or "FullLanguage") != "FullLanguage", "PowerShell is limited on this PC (" + str(f("powershell", "mode")) + "), probably by your company", "Some cards will say \"Not fully checked\".")
    missing = [t for t in ("schtasks", "netstat", "tasklist", "netsh", "wevtutil") if f("tools", t) is False]
    say(NOTE, "tools", bool(missing), "Windows tools are missing or not on the path: " + ", ".join(missing), "Some cards will say \"Not fully checked\".")
    say(NOTE, "offline", f("network", "pypi.org") is False or f("network", "files.pythonhosted.org") is False, "The Python packages cannot be reached" + (" directly; a proxy is set" if f("network", "proxy") else ""), "Shield works without them, but without the icon next to the clock. Start setup.bat again when the PC is online.")
    say(NOTE, "administrator", f("user", "administrator") is True, "Setup runs as administrator, and Shield does not need that", "Start setup.bat with a double click, not with \"Run as administrator\".")
    say(NOTE, "language", f("language", "english") is False, "Windows is not in English", "Shield reads the answers of Windows by their form and not by their words. When a card says \"Not fully checked\", please send the report.")
    return sorted(found, key=lambda a: a.level != STOP)


class Facts:
    """facts("folder", "writes"), or None when that could not be told: what is not known is never a reason to stop."""

    def __init__(self, facts):
        self._facts = facts

    def __call__(self, group, name):
        group = self._facts.get(group)
        return group.get(name) if isinstance(group, dict) else None
