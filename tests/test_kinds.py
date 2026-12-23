"""Labels: what kind of operation a request is, and whether it touches security or privacy."""
import json
import sys
from collections import Counter
from datetime import date, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import approvals                                                       # noqa: E402
from ai_evidence import __main__ as cli                                # noqa: E402
from ai_evidence import activity, linking, prompts, trust              # noqa: E402
from ai_evidence.inventory import Inventory                            # noqa: E402
from ai_evidence.model import Period, Project                          # noqa: E402
from gate import answers, chained, hook, kinds                                  # noqa: E402

RULES = kinds.load()
HOME = "C:\\Work\\Demo-Project"


def of(tool, exists=lambda p: False, **given):
    return kinds.kinds_of(tool, given, RULES, exists)


@pytest.mark.parametrize("command, expected", [
    ("ls", ["run"]), ("python -B build.py", ["run", "script"]), ("C:\\Python314\\python.exe -m pytest", ["run", "script"]), ('python3 -c "x"', ["run", "script"]), ("cat <<EOF", ["run", "script", "read", "cloud"]),
    ("./deploy.sh", ["run", "script"]), ("python --version", ["run"]), ("iex $x", ["run", "script"]),
    ("Get-Content a.txt", ["run", "read", "cloud"]), ("grep x a", ["run", "read", "cloud"]), ("cd x; type a", ["run", "read", "cloud"]), ("echo grep", ["run"]),
    ("New-Item a", ["run", "create"]), ("mkdir a", ["run", "create"]), ("Set-Content a b", ["run", "write"]), ("echo a > b.txt", ["run", "write"]), ("echo a >> b", ["run", "write"]), ("x 2>&1", ["run"]), ("a -> b", ["run"]), ("if (a >= b) {}", ["run"]),
    ("sed -i s/a/b/ f", ["run", "edit"]), ("Copy-Item a b", ["run", "copy"]), ("mv a b", ["run", "copy"]), ("Remove-Item a", ["run", "delete"]), ("rm -rf a", ["run", "delete"]),
    ("curl https://h", ["run", "download"]), ("git clone h", ["run", "download"]), ("git push", ["run", "upload"]), ("git -C a push", ["run", "upload"]), ("scp a h:", ["run", "upload"]),
    ("Invoke-RestMethod h -Method Post -Body $b", ["run", "download", "upload"]), ("curl h -d @f", ["run", "download", "upload"]),
    ("pip install x", ["run", "install", "security"]), ("npx x", ["run", "install", "security"]), ("npm test", ["run"]),
    ("git config a b", ["run", "settings", "security"]), ("setx A 1", ["run", "settings", "security"]), ("Set-ItemProperty HKCU:\\x", ["run", "settings", "security"]),
    ("Set-MpPreference -x 1", ["run", "security"]), ("netsh advfirewall", ["run", "security"]), ("echo $env:API_KEY", ["run", "security"]), ("ls .env", ["run", "security"]), ("ls .environment", ["run"]), ("icacls a", ["run", "security"]),
    ("schtasks /query", ["run", "security"]), ("Start-Process x -Verb RunAs", ["run", "security"]), ("ls C:\\Users\\me\\.ssh", ["run", "security"]), ("ls gate\\hook.py", ["run", "security"]), ("cat approve_check.py", ["run", "read", "cloud", "security"]),
    ("ls C:\\Users\\me\\Documents", ["run", "privacy"]), ("ls documents.md", ["run"]), ("ls my-resume.docx", ["run", "privacy"]), ("ls ai-activity", ["run", "privacy"]), ("echo tony@example.com", ["run", "privacy"]),
    ("git -c user.email=\"a@example.com\" commit", ["run"]), ("git -c user.email=a@example.com commit", ["run"]), ("echo @x/pkg@1.2.3", ["run"]), ("Get-Clipboard", ["run", "privacy"])])
def test_commands(command, expected):
    assert of("Bash", command=command) == expected


@pytest.mark.parametrize("tool, given, expected", [
    ("Read", {"file_path": "a.py"}, ["read", "cloud"]), ("Edit", {"file_path": "a.py"}, ["edit"]), ("Write", {"file_path": "a.py"}, ["create"]), ("WebFetch", {"url": "https://h"}, ["download", "cloud"]),
    ("WebSearch", {"query": "x"}, ["cloud"]), ("Agent", {}, ["agent"]), ("Write", {"file_path": "C:\\u\\.claude\\settings.json"}, ["create", "settings", "security"]),
    ("Write", {"file_path": "C:\\x\\gate\\answers.py"}, ["create", "security"]), ("Read", {"file_path": "C:\\Users\\me\\Downloads\\a.pdf"}, ["read", "cloud", "privacy"]),
    ("Edit", {"file_path": "a.py", "new_string": "password = 1; git push"}, ["edit"]),
    ("mcp__files__read_file", {"path": "a"}, ["read", "cloud"]), ("mcp__x__target", {}, []), ("mcp__mail__send_message", {}, ["upload"]), ("mcp__my-app__create-item", {}, ["create"]), ("mcp__x__delete_y", {}, ["delete"]),
    ("Odd", None, []), (None, {"command": 5}, []), ("Odd", {"command": ["netsh"]}, [])])
def test_tools(tool, given, expected):
    assert kinds.kinds_of(tool, given, RULES, lambda p: False) == expected


def test_a_file_that_is_there_is_written_not_created():
    assert of("Write", exists=lambda p: p == "a.py", file_path="a.py") == ["write"]


def test_every_label_is_complete():
    ids = [r.id for r in RULES]
    assert len(set(ids)) == len(ids) and all(r.title and set(r.also) <= set(ids) for r in RULES)
    assert [r.id for r in RULES if r.topic] == list(linking.TOPICS)


def test_the_owners_own_patterns(tmp_path):
    local = tmp_path / kinds.LOCAL_NAME
    see = lambda: kinds.kinds_of("Bash", {"command": "ls C:\\A01_Private"}, kinds.load(local=local))
    assert see() == ["run"]
    local.write_text("privacy = ['A01_Private']\nunknown = ['x']\n", encoding="utf-8")
    assert see() == ["run", "privacy"]
    for bad in ("broken", "privacy = 5", "privacy = ['(']", "privacy = [5]"):
        local.write_text(bad, encoding="utf-8")
        assert see() == ["run"]


# ---- in the logs

NOW = datetime(2026, 3, 10, 12, 0, 0, 500000).astimezone()


def event(name, command="git push", number=None, tool="Bash", **more):
    return json.dumps({"hook_event_name": name, "session_id": "s", "tool_name": tool, "tool_input": {"command": command}, "tool_use_id": number, "cwd": HOME, **more})


def test_the_question_is_labelled_and_the_run_is_not(tmp_path, monkeypatch):
    (tmp_path / kinds.LOCAL_NAME).write_text("privacy = ['push']", encoding="utf-8")
    assert answers.row_of(event("PermissionRequest"), NOW, tmp_path)["kinds"] == ["run", "upload", "privacy"]
    assert answers.row_of(event("PermissionRequest"), NOW)["kinds"] == ["run", "upload"] and "kinds" not in answers.row_of(event("PostToolUse"), NOW)
    assert hook.facts(json.loads(event("PreToolUse")), tmp_path)["kinds"] == ["run", "upload", "privacy"] and hook.facts(json.loads(event("PreToolUse")))["kinds"] == ["run", "upload"]
    monkeypatch.setattr(kinds, "load", lambda **kw: 1 / 0)
    assert answers.row_of(event("PermissionRequest"), NOW)["kinds"] == ["unlabelled"]


def test_the_real_program_uses_the_owners_patterns(tmp_path):
    import os
    import subprocess
    folder = tmp_path / "EverydayAI" / "gate"
    folder.mkdir(parents=True)
    (folder / kinds.LOCAL_NAME).write_text("privacy = ['push']", encoding="utf-8")
    env = {**os.environ, "USERPROFILE": str(tmp_path), "HOME": str(tmp_path)}
    for program, name in (("hook.py", "PreToolUse"), ("answers.py", "PermissionRequest")):
        subprocess.run([sys.executable, "-B", str(ROOT / "gate" / program)], input=event(name).encode(), env=env, timeout=30, check=True)
    rows = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(folder.glob("*.jsonl"))]
    assert [r["kinds"] for r in rows] == [["run", "upload", "privacy"]] * 2


# ---- in the report

@pytest.fixture
def world(tmp_path):
    log, folder = approvals.ApprovalLog(tmp_path / "a"), tmp_path / "gate"

    def one(number, second, command, asked=True, ran=True):
        at = NOW.replace(second=second)
        hook.run(event("PreToolUse", command, number), folder=folder, log=log, now=at)
        for wanted, name, n in ((asked, "PermissionRequest", None), (ran, "PostToolUse", number)):
            if wanted:
                chained.append(folder, "answers", answers.row_of(event(name, command, n), at), at)
    one("1", 0, "Get-Content a")
    one("2", 5, "Get-Content b", ran=False)
    one("3", 10, "Get-Content c", asked=False)
    one("4", 15, "pip install x")
    one("5", 20, "ls C:\\Users\\me\\Documents", asked=False, ran=False)
    return log, folder


PERIOD = Period(date(2026, 3, 10), date(2026, 3, 10))


def test_requests_are_counted_by_kind(world):
    log, folder = world
    p = prompts.read(folder, Project(HOME), PERIOD)
    assert p.kinds["read"] == Counter(requests=3, asked=2, yes=1, no=1, setting=1) and p.kinds["privacy"] == Counter(requests=1) and p.kinds["security"]["yes"] == 1
    assert len(p.actions) == 1 and len(p.labelled) == 5 and p.labelled[0] == ("2026-03-10", ["run", "read", "cloud"])
    a = trust.approvals_answer(log, PERIOD, linking.Collector(), NOW, p)
    table = next(t for t in a.tables if t["title"].startswith("Claude Code requests"))
    assert table["rows"][0] == ("Run a command", 5, 3, 2, 1, 1) and ("Read", 3, 2, 1, 1, 1) in table["rows"] and [r[0] for r in table["rows"]][-2:] == ["Security", "Privacy"]


def test_an_unknown_label_is_still_shown(world):
    log, folder = world
    p = prompts.Prompts(kinds={"odd": Counter(requests=1), "run": Counter(requests=2)})
    rows = trust.approvals_answer(log, PERIOD, linking.Collector(), NOW, p).tables[0]["rows"]
    assert [r[0] for r in rows] == ["Run a command", "odd"]


def test_without_answers_nothing_is_called_a_yes_or_a_setting(tmp_path):
    hook.run(event("PreToolUse", "ls", "1"), folder=tmp_path, log=approvals.ApprovalLog(tmp_path / "a"), now=NOW)
    assert prompts.read(tmp_path, Project(HOME), PERIOD).kinds == {"run": Counter(requests=1)}


def test_old_and_odd_rows_have_no_labels(tmp_path):
    rows = [{"ts": NOW.isoformat(), "id": str(i), "session": "s", "cwd": HOME, "action": "x", "needs": [], "tool": "Bash", **more} for i, more in enumerate(({}, {"kinds": None}, {"kinds": [["run"], "read"]}))]
    (tmp_path / "gate-2026-03-10.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    assert prompts.read(tmp_path, Project(HOME), PERIOD).labelled == [("2026-03-10", []), ("2026-03-10", []), ("2026-03-10", ["read"])]


def test_desktop_actions_and_requests_reach_the_trend(world, tmp_path):
    log, folder = world
    act = tmp_path / "act"
    act.mkdir()
    rows = [{"record_id": str(i), "ts": NOW.replace(second=i * 20).isoformat(), "source": "ps7", "tool_type": "PowerShell 7", "actor": "claude dsk", "command": f"cd {HOME}\n{c}", "command_sha1": str(i)}
            for i, c in enumerate(("netsh x", "git push"))]
    (act / "ai-activity-2026-03-10.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    project = Project(HOME)
    t = activity.tally(act, project, PERIOD)
    table = next(x for x in activity.answer(t, Counter()).tables if x["title"].startswith("By kind"))
    assert table["rows"] == [("Run a command", 2), ("Upload or send out", 1), ("Security", 1)]
    nothing = Inventory(project, expand=lambda x: str(tmp_path / "none"), which=lambda n: None)
    _a, _p, measures, days = cli.build(project, PERIOD, folder=act, gate=folder, log=log, inventory=nothing, now=NOW)
    assert (measures["security"], measures["privacy"]) == (2, 1) and days["2026-03-10"]["security"] == 2 and days["2026-03-10"]["privacy"] == 1
