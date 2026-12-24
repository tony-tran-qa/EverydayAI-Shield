"""House rules: what an agent must never do, as patterns over commits and over the AI Activity log. Uses real git in temporary folders and invented log lines."""
import importlib.util
import json
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import process_utils
import project_files

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_house_rules", ROOT / "checks" / "check_house_rules.py")
hr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hr)
needs_git = pytest.mark.skipif(not shutil.which("git"), reason="git is not here")
T0 = datetime(2026, 12, 22, 12, 0, tzinfo=timezone(timedelta(hours=-5)))
SHIPPED = {r.id: r for r in hr.rules()}


@pytest.fixture
def pc(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    for name, value in (("ROOT", tmp_path / "Demo"), ("STATE", tmp_path / "history" / "h.json"), ("MINE", str(tmp_path / "mine.toml"))):
        monkeypatch.setattr(hr, name, value)
    (tmp_path / "Demo").mkdir()
    return tmp_path


def git(folder, *args):
    subprocess.run(["git", "-C", str(folder), "-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


def commit(folder, text):
    if not (folder / ".git").exists():
        folder.mkdir(exist_ok=True)
        git(folder, "init", "-q")
    git(folder, "commit", "-q", "--allow-empty", "-m", text)


def log(pc, *commands, day="2026-12-22", start=0):
    folder = pc / "log"
    folder.mkdir(exist_ok=True)
    with open(folder / f"ai-activity-{day}.jsonl", "a", encoding="utf-8") as fh:
        for n, c in enumerate(commands, start):
            fh.write(json.dumps({"record_id": f"r{n}", "ts": (T0 + timedelta(minutes=n)).isoformat(), "source": "ps7", "command": c, "command_sha1": f"{abs(hash(c)):040x}"}) + "\n")
    return {"checks": {"house_rules": {"activity_dir": str(folder), "read_activity_log": True}}}


# ---- the shipped rules

@pytest.mark.parametrize("text, broken", [
    ("Fix it\n\nCo-Authored-By: Claude <noreply@example.com>", True), ("x\n\nClaude-Session: https://example.com/1", True), ("x\n\n🤖 Generated with [Claude Code](https://example.com)", True),
    ("x\n\nco-authored-by: GitHub Copilot <a@example.com>", True), ("x\n\nAssisted-by: Codex", True), ("x\n\nCo-Authored-By: Ann Example <ann@example.com>", False),
    ("Block the Claude and ChatGPT sites", False), ("Read what was generated with Claude", False), ("Add a rule against 'Co-Authored-By: Claude'", False)])
def test_names_of_ai_tools_in_commits(text, broken):
    assert SHIPPED["no-ai-name-in-commits"].broken([text]) is broken


@pytest.mark.parametrize("command, rule", [
    ("git push --force", "no-force-push"), ("cd C:\\x; git push origin main -f", "no-force-push"), ("git -C C:\\x push origin +main", "no-force-push"), ('"C:\\Program Files\\Git\\cmd\\git.exe" push --force', "no-force-push"),
    ("git push --force-with-lease", None), ("git push --force-if-includes", None), ("git push origin main", None), ("git push origin my-fix", None), ("git push --follow-tags", None), ("echo 'git push --force'", None), ("git push; rm -f x", None),
    ("git commit --no-verify -m x", "no-skipped-hooks"), ("git commit -m 'about no-verify'", None),
    ("git reset --hard HEAD~1", "no-thrown-away-work"), ("git clean -fdx", "no-thrown-away-work"), ("git checkout -- .", "no-thrown-away-work"), ("git restore .", "no-thrown-away-work"), ("git reset HEAD x", None), ("git clean -n", None),
    ("git checkout main", None), ("git restore --staged x", None), ("git restore .gitignore", None)])
def test_commands(pc, command, rule):
    found, seen, missed = hr.look(log(pc, command), [r for r in SHIPPED.values() if r.look == "commands"])
    assert {r.id for r, _t in found.values()} == ({rule} if rule else set()) and seen == ["1 command(s) in the AI Activity log"] and not missed


# ---- the check

@needs_git
def test_a_commit_with_an_ai_name_until_it_is_acknowledged(pc):
    commit(pc / "Demo", "Good work")
    missed = process_utils.start_looking()
    r = hr.run({})
    assert missed == []                                                                 # no Handler on this PC: said on the card, no error
    assert (r.status, r.message) == ("PASS", "No house rule was broken (4 rules)") and "looked at: 1 commit(s) in Demo" in r.details and "not looked at: commands: reading the AI Activity log is switched off" in r.details
    commit(pc / "Demo", "More\n\nCo-Authored-By: Claude <x@example.com>")
    r = hr.run({})
    assert (r.status, r.message) == ("WARN", "1 time(s) a house rule was broken") and re.fullmatch(r"\[~\] A commit names an AI tool as its author: Demo, commit [0-9a-f]{7} of \d{4}-\d\d-\d\d", r.details[0])
    assert "git commit --amend" in r.remediation and "x@example.com" not in repr(r)
    assert len(hr.acknowledge({})) == 1 and hr.acknowledge({}) == []
    r = hr.run({})
    assert r.status == "PASS" and "1 acknowledged" in r.details
    git(pc / "Demo", "switch", "-q", "-c", "side")
    commit(pc / "Demo", "Again\n\nCo-Authored-By: Claude <x@example.com>")
    git(pc / "Demo", "switch", "-q", "-")
    assert hr.run({}).message.startswith("1 time(s)")                                   # another branch counts too


@needs_git
def test_projects_in_a_folder_and_a_project_without_commits(pc):
    more = pc / "More"
    more.mkdir()
    commit(more / "one", "x\n\nClaude-Session: 1")
    git(more, "init", "-q", "two")
    (more / "three").mkdir()
    r = hr.run({"checks": {"project_safety": {"folders": [str(more)]}}})
    assert r.status == "WARN" and ": one, commit" in r.details[0] and "looked at: 1 commit(s) in More" in r.details and sum(d.startswith("not looked at") for d in r.details) == 1


def test_the_log_is_never_shown_and_one_command_counts_once(pc):
    config = log(pc, "git push --force https://SENTINEL@example.com", "git push --force https://SENTINEL@example.com", "Get-Date")
    folder = Path(config["checks"]["house_rules"]["activity_dir"])
    rows = [json.loads(x) for x in (folder / "ai-activity-2026-12-22.jsonl").read_text().splitlines()]
    rows[1]["ts"], rows[1]["source"] = rows[0]["ts"], "proc"                               # the same command, seen by a second source
    (folder / "ai-activity-2026-12-22.jsonl").write_text("\n".join(map(json.dumps, rows)) + "\n")
    r = hr.run(config)
    assert r.status == "WARN" and r.details[0] == "[~] A forced push: it can overwrite commits on the server: ai-activity-2026-12-22.jsonl line 1, 2026-12-22 12:00"
    assert r.message.startswith("1 time(s)") and "SENTINEL" not in repr(r)
    log(pc, "git push --force https://SENTINEL@example.com", start=5)                      # later once more
    hr.acknowledge(config)
    assert hr.run(config).status == "PASS"
    log(pc, "git push --force https://SENTINEL@example.com", start=9)
    assert hr.run(config).message.startswith("1 time(s)")


@pytest.mark.parametrize("value", [None, False, "yes", 1])
def test_the_log_is_not_opened_before_it_is_switched_on(pc, monkeypatch, value):
    config = log(pc, "git push --force")
    config["checks"]["house_rules"]["read_activity_log"] = value
    if value is None:
        del config["checks"]["house_rules"]["read_activity_log"]
    from ai_sanity import sources
    monkeypatch.setattr(sources, "DayFileSource", lambda *a, **k: pytest.fail("it was opened"))
    assert hr.run(config).status == "SKIP" and hr.acknowledge(config) == []


def test_a_log_that_is_not_there(pc):
    missed = process_utils.start_looking()
    config = log(pc)
    config["checks"]["house_rules"]["activity_dir"] = str(pc / "nowhere")
    assert "not looked at: commands: activity folder not found" in hr.run(config).details and missed == []


def test_only_the_newest_days_are_read(pc):
    config = log(pc, "git push --force", day="2026-12-01")
    for day in ("02", "03", "04"):
        log(pc, "Get-Date", day=f"2026-12-{day}")
    assert hr.run(config).status == "PASS"
    config["checks"]["house_rules"]["max_files"] = 4
    assert hr.run(config).status == "WARN"


def test_nothing_to_look_at(pc, monkeypatch):
    assert hr.run({}).status == "SKIP"
    monkeypatch.setattr(hr, "git_program", lambda: "")
    r = hr.run({})
    assert r.status == "SKIP" and "not looked at: commits: git is not on this PC" in r.details


# ---- rules of one's own

def test_rules_of_ones_own(pc):
    config = log(pc, "pip install thing", "pip install other  # approval A-0001")
    (pc / "mine.toml").write_text("""[[rule]]\nid = "no-installs"\nlook = "commands"\nnever = '{CMD}pip3?\\s+install'\nunless = 'approval A-\\d{4}'\ntitle = "Something was installed without a yes"\n
[[rule]]\nid = "no-force-push"\nlook = "commands"\nnever = "x"\ntitle = "x"\non = false\n""", encoding="utf-8-sig")
    r = hr.run(config)
    assert r.message.startswith("1 time(s)") and "Something was installed without a yes" in r.details[0] and "line 1," in r.details[0]
    assert "rule: Something was installed without a yes" in r.details and not any("forced push" in d or d == "rule: x" for d in r.details)
    assert (r.remediation or "") == ""


@pytest.mark.parametrize("text", ["[[rule]]", "not toml [", "rule = 3", "[[rule]]\nid='a'\nlook='files'\nnever='x'\ntitle='t'", "[[rule]]\nid='a'\nlook='commits'\nnever='('\ntitle='t'", "[[rule]]\nid='a'\nlook='commits'\nnever=''\ntitle='t'",
                                  "[[rule]]\nid='a'\nlook='commits'\nnever='{NO}'\ntitle='t'", "[[rule]]\nid='a'\nlook='commits'\nnever='x'\ntitle='t'\nnevr='y'", "[[rule]]\nid='a'\nlook='commits'\nnever='x'\ntitle='t'\non='no'", "[[rule]]\nid='a'\nlook='commits'\nnever='x'\ntitle=''"])
def test_a_damaged_rule_is_an_error_and_not_a_shorter_list(pc, text):
    (pc / "mine.toml").write_text(text)
    r = hr.run({})
    assert r.status == "ERROR" and "mine.toml in" in r.message


def test_no_rule_is_on(pc, monkeypatch):
    monkeypatch.setattr(hr, "rules", lambda: [])
    assert (hr.run({}).status, hr.run({}).message) == ("SKIP", "No house rule is on")


@needs_git
@pytest.mark.parametrize("fault", ["error", "late"])
def test_when_git_gives_no_answer_the_engine_is_told(pc, monkeypatch, fault):
    commit(pc / "Demo", "x\n\nClaude-Session: 1")
    config = log(pc, "Get-Date")

    def run(*_a, **_k):
        if fault == "late":
            raise subprocess.TimeoutExpired("git", 1)
        return subprocess.CompletedProcess("git", 1, "", "")
    monkeypatch.setattr(project_files, "run_hidden", run)
    missed = process_utils.start_looking()
    r = hr.run(config)
    assert r.status == "PASS" and len(missed) == 1 and missed[0].startswith("commits in Demo")           # engine.not_seen turns this PASS into an ERROR


def test_many_are_shortened(pc):
    config = log(pc, *(f"git push --force r{n}" for n in range(25)))
    r = hr.run(config)
    assert "... and 5 more" in r.details and r.message.startswith("25 time(s)")
    hr.STATE.parent.mkdir()
    hr.STATE.write_text("damaged")
    assert len(hr.acknowledge(config)) == 25 and hr.run(config).status == "PASS"
