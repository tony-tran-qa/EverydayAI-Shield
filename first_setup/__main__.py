"""Set up EverydayAI-Shield. setup.bat starts this.

    setup.bat check      only look: what is on this PC, and what would be in the way. Nothing is changed.
    setup.bat            look, install, and do a first scan
    setup.bat start      the same, and start Shield at the end
"""
import json
import logging
import os
import sys

if __package__ in (None, ""):
    sys.path[0] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from first_setup import facts, first_scan, install, judge          # noqa: E402
from first_setup.report import Report                              # noqa: E402


def look(report, gather=facts.gather):
    """-> may it go on?"""
    report.line("Looking at this PC first. Nothing is changed.")
    found = gather()
    answers = judge.judge(found)
    report.save(facts=found, answers=[a._asdict() for a in answers])
    for name, fact in found.items():
        report.line("  " + name + ": " + json.dumps(fact), show=False)
    for a in answers:
        report.line(("  STOP  " if a.level == judge.STOP else "  NOTE  ") + a.what + ".\n        " + a.fix)
    if not answers:
        report.line("  OK    Nothing is in the way.")
    return not any(a.level == judge.STOP for a in answers)


def scan(run=install.run):
    said = run([install.python_of(), "-B", "-m", "first_setup.first_scan"], 900, dict(os.environ, PYTHONPATH=facts.ROOT, PYTHONIOENCODING="utf-8"))
    return json.loads(said.splitlines()[-1])


def put_in(report, start=False, steps=install, scan=scan):
    """-> is it installed?"""
    report.line("\nInstalling")
    for name, work, needed in (("Python folder of its own (.venv)", steps.own_python, True), ("Packages for the icon next to the clock and the service", steps.packages, False),
                               ("Everything loads that the window needs", steps.window, True), ("Shortcut on the desktop", steps.shortcut, False)):
        report.step(name, work, needed)
        report.save()
        if needed and not report.data["steps"][-1]["ok"]:
            return False
    report.line("\nFirst scan. This can take a minute or two.")
    found = report.step("First scan", scan, False)
    if found:
        report.line("        " + first_scan.in_words(found))
        for row in found["checks"]:
            if "problem" in row or "not_seen" in row:
                report.line("        " + row["check"] + ": " + row.get("problem", row.get("not_seen", "")), show="problem" in row)
    report.save(first_scan=found)
    if start:
        report.step("Start Shield", steps.start, False)
        report.save()
    return True


def main(argv, report=None, look=look, put_in=put_in):
    if set(argv) - {"check", "start"}:
        print(__doc__)
        return 2
    logging.getLogger().addHandler(logging.NullHandler())            # what the parts of Shield say goes into the report, not over the screen
    report = report or Report()
    good = look(report)
    if not good:
        report.line("\nNot installed: please do what stands behind STOP, then start setup.bat again.")
    elif "check" in argv:
        report.line("\nThis PC is ready. Start setup.bat to install.")
    else:
        good = put_in(report, "start" in argv)
        report.line("\nReady. Start Shield with the shortcut on the desktop, or with start_shield.bat." if good else "\nNot installed. The step that failed stands above.")
    report.save(done=good)
    report.line("Report, without your name: " + os.path.join(report.folder, "setup_" + report.stamp + ".json") + "\nNothing was sent anywhere. When you need help, send that file.")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
