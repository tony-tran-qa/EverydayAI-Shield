"""AI Evidence Report: made-up logs, approvals and settings in a temporary folder. Nothing here reads this PC's own records."""
import hashlib
import json
import os
import re
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

import approvals
import logchain
from ai_evidence import __main__ as cli
from ai_evidence import activity, give, inventory, linking, model, moves, origin, prompts, report, trend, trust
from ai_evidence.model import NOT_SHOWN, PARTLY, SHOWN, Period, Project
from ai_evidence.reach import POWERFUL, Reach
from ai_evidence.storage import Storage, project_folder, readable

HOME = "C:\\Work\\Demo-Project"
D1, D2, D3 = date(2026, 3, 10), date(2026, 3, 11), date(2026, 3, 12)
PERIOD = Period(D1, D3)
NOW = datetime(2026, 3, 12, 12).astimezone()
_n = iter(range(10**6))


def row(command="echo", day=D1, actor="claude dsk", source="ps7", tool="PowerShell 7", hour=12, **more):
    ts = datetime(day.year, day.month, day.day, hour).astimezone().isoformat()
    return {"record_id": f"r{next(_n)}", "ts": ts, "source": source, "tool_type": tool, "actor": actor, "parent": "", "command": command,
            "command_sha1": hashlib.sha1(command.encode()).hexdigest(), "truncated": 0, "pid": 1, **more}


def write_day(folder, day, rows, chained=True, head=True):
    folder.mkdir(parents=True, exist_ok=True)
    path, prev = folder / f"ai-activity-{day}.jsonl", ""
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            r = dict(r)
            if chained:
                prev = r["chain"] = logchain.chain_value(prev, r)
            fh.write(json.dumps(r) + "\n")
    if chained and head:
        heads = logchain.load_heads(folder)
        logchain.record_head(heads, path.name, logchain.chains_of(r for r, _a, _b in logchain.read_lines(path)))
        logchain.save_heads(folder, heads)
    return path


@pytest.fixture
def project():
    return Project(HOME)


@pytest.fixture
def log(tmp_path):
    return approvals.ApprovalLog(tmp_path / "approvals", clock=lambda: datetime(2026, 3, 11, 9).astimezone())


def text_of(a):
    return json.dumps(vars(a))


# ---- project and period

@pytest.mark.parametrize("text, found", [
    ("cd C:\\Work\\Demo-Project", "path"), ("cd c:/work/demo-project/src", "path"), ('{"p":"C:\\\\Work\\\\Demo-Project\\\\a.py"}', "path"),
    ("git clone demo-project", "name"), ("cd D:\\other\\DEMO-PROJECT", "name"),
    ("cd C:\\Work\\Demo-Project2", ""), ("cd C:\\Work\\Demo-Project-old", ""), ("my-demo-project", ""), ("009_Demo-Project", ""), ("demo", ""), ("", "")])
def test_match(project, text, found):
    assert project.match(text) == found


def test_short_name_needs_the_full_path():
    p = Project("C:\\Work\\tests")
    assert p.name == "tests" and p.match("run tests") == "" and p.match("C:\\Work\\tests\\a") == "path"
    assert Project("C:\\Work\\tested").match("run tested") == "name"


def test_project_edges():
    assert Project("C:/Work/Demo-Project/").name == "Demo-Project"
    assert Project(HOME).is_folder("c:/work/demo-project/") and not Project(HOME).is_folder("c:/work/demo-project/src")
    for bad in ("", "\\", "/"):
        with pytest.raises(ValueError):
            Project(bad)


def test_period():
    assert PERIOD.days() == [D1, D2, D3] and D1 in PERIOD and D3 in PERIOD
    assert D1 - timedelta(1) not in PERIOD and D3 + timedelta(1) not in PERIOD
    assert Period(D1, D1).days() == [D1]
    with pytest.raises(ValueError):
        Period(D2, D1)


# ---- question 2

def test_counts(tmp_path, project):
    here = f"cd {HOME}"
    write_day(tmp_path, D1, [row(here), row(here, source="proc", tool="cmd.exe"), row("run demo-project", actor="claude-cld", source="reported", tool="Git"),
                             row("elsewhere"), row(here, actor="unknown"), row(here, actor=""), row(here, source="mcpstate"), row("x", parent=here)])
    write_day(tmp_path, D2, [row("second " + here, day=D2)])
    t = activity.tally(tmp_path, project, PERIOD)
    assert t.ai == Counter(path=4, name=1) and t.in_project == 5
    assert (t.ai_all, t.unknown, t.started, t.self_reported, t.unreadable, t.cut_short, t.problem) == (6, 0, 2, 1, 0, 0, "")
    assert t.actors == Counter({"claude dsk": 4, "claude-cld": 1}) and t.tools["cmd.exe"] == 1
    assert t.days == {"2026-03-10": Counter(ai=4, started=2), "2026-03-11": Counter(ai=1)} and len(t.commands) == 4
    assert t.files == ["ai-activity-2026-03-10.jsonl", "ai-activity-2026-03-11.jsonl"]


def test_day_is_the_local_day_and_commands_without_a_hash_still_differ(tmp_path, project):
    early = datetime(2026, 3, 10, 0, 30).astimezone().astimezone(timezone(timedelta(hours=-12)))       # still the 9th over there
    write_day(tmp_path, D1, [row(HOME, ts=early.isoformat(), command_sha1=""), row(HOME + " b", command_sha1="")])
    t = activity.tally(tmp_path, project, PERIOD)
    assert t.days == {"2026-03-10": Counter(ai=2)} and len(t.commands) == 2


def test_old_actor_names_count_as_ai(tmp_path, project):
    write_day(tmp_path, D1, [row(HOME, actor="ai-tool")])
    assert activity.tally(tmp_path, project, PERIOD).actors == Counter({"claude dsk": 1})


def test_rows_outside_the_period_are_left_out_and_late_rows_are_kept(tmp_path, project):
    write_day(tmp_path, D1 - timedelta(2), [row(HOME, day=D1)])                         # more than a day before the period: not opened
    write_day(tmp_path, D1 - timedelta(1), [row(HOME, day=D1 - timedelta(1)), row(HOME, day=D1)])
    write_day(tmp_path, D3 + timedelta(5), [row(HOME, day=D3), row(HOME, day=D3 + timedelta(5))])      # collected late
    t = activity.tally(tmp_path, project, PERIOD)
    assert t.in_project == 2 and len(t.files) == 2


def test_bad_lines_are_counted_not_fatal(tmp_path, project):
    p = write_day(tmp_path, D1, [row(HOME)])
    with open(p, "a", encoding="utf-8") as fh:
        fh.write("not json\n\n[1]\n" + json.dumps({"ts": "x", "source": "ps7", "command": HOME}) + "\n")
    t = activity.tally(tmp_path, project, PERIOD)
    assert t.unreadable == 3 and t.in_project == 1
    assert "3 log line(s)" in text_of(activity.answer(t, Counter()))


def test_cut_commands(tmp_path, project):
    write_day(tmp_path, D1, [row("long", truncated=1), row(HOME, truncated=1), row("long", truncated=1, actor="unknown")])
    t = activity.tally(tmp_path, project, PERIOD)
    a = activity.answer(t, Counter())
    assert t.cut_short == 1 and a.result == PARTLY and "cut short" in text_of(a)


def test_unreadable_file_is_reported(tmp_path, project, monkeypatch):
    write_day(tmp_path, D1, [row(HOME)])
    write_day(tmp_path, D2, [row(HOME, day=D2)])
    real = open

    def opener(path, *a, **k):
        if str(path).endswith("2026-03-11.jsonl"):
            raise PermissionError("no")
        return real(path, *a, **k)
    monkeypatch.setattr("builtins.open", opener)
    a = activity.answer(activity.tally(tmp_path, project, PERIOD), Counter())
    assert a.result == PARTLY and "ai-activity-2026-03-11.jsonl could not be read (PermissionError)." in a.limits


def test_answer_results(tmp_path, project):
    missing = activity.answer(activity.tally(tmp_path / "none", project, PERIOD), Counter())
    assert missing.result == NOT_SHOWN and "not found" in missing.summary and not missing.facts
    write_day(tmp_path, D1, [row("elsewhere")])
    none = activity.answer(activity.tally(tmp_path, project, PERIOD), Counter())
    assert none.result == NOT_SHOWN and dict(none.facts)["Log records by AI tools on this whole PC"] == 1
    write_day(tmp_path, D1, [row(HOME)])
    good = activity.answer(activity.tally(tmp_path, project, PERIOD), Counter(allow=3, ask=2, deny=1))
    assert good.result == SHOWN and "1 log record(s) in this project on 1 day(s)" in good.summary
    assert ("Agent gate, whole PC: fine / would ask / would refuse", "3 / 2 / 1") in good.facts
    write_day(tmp_path, D1, [row(HOME), row(HOME, actor="other-ai")])
    named = activity.answer(activity.tally(tmp_path, project, PERIOD), Counter())
    assert named.tables[0]["rows"] == [(activity.LABELS["claude dsk"], 1), ("other-ai", 1)]
    write_day(tmp_path, D1, [row(HOME), row(HOME, actor="unknown", pid=9)])
    part = activity.answer(activity.tally(tmp_path, project, PERIOD), Counter())
    assert part.result == PARTLY and part.limits[0].startswith("1 record(s) name the project, but nothing says") and not any("gate" in f[0] for f in part.facts)


def test_command_text_never_reaches_the_answer(tmp_path, project):
    write_day(tmp_path, D1, [row(f"{HOME} token=SECRETVALUE", command_sha1="", parent="PRIVATEPARENT"), row(f"{HOME} token=SECRETVALUE", actor="unknown")])
    out = text_of(activity.answer(activity.tally(tmp_path, project, PERIOD), Counter()))
    assert "SECRETVALUE" not in out and "PRIVATEPARENT" not in out


def test_gate_counts(tmp_path):
    lines = [{"decision": "allow"}, {"decision": "deny"}, {"decision": "odd"}, [1]]
    (tmp_path / "gate-2026-03-10.jsonl").write_text("\n".join(map(json.dumps, lines)) + "\nbroken\n", encoding="utf-8")
    (tmp_path / "gate-2026-03-13.jsonl").write_text('{"decision": "ask"}\n', encoding="utf-8")
    (tmp_path / "gate-2026-03-09.jsonl").write_text('{"decision": "ask"}\n', encoding="utf-8")
    (tmp_path / "gate-2026-03-11.jsonl").mkdir()
    assert activity.gate_counts(tmp_path, PERIOD) == Counter(allow=1, deny=1)
    assert activity.gate_counts(tmp_path / "none", PERIOD) == Counter()


def test_file_day():
    assert activity.file_day("x/ai-activity-2026-03-10.jsonl") == D1 and activity.file_day("ai-activity-old.jsonl") is None


# ---- question 3

def record(log, action="look", decision="approved", when=None, **more):
    if when:
        log._clock = lambda: when
    return log.record("App", action, decision, scope=f"scope of {action}", **more)


def test_no_approvals_and_damaged_approvals(log):
    assert trust.approvals_answer(log, PERIOD, linking.Collector(), NOW).result == NOT_SHOWN
    record(log)
    good = trust.approvals_answer(log, PERIOD, linking.Collector(), NOW)
    assert good.result == PARTLY and "No action in these records needed" in good.summary and good.facts[0] == ("Actions that needed an approval", 0)
    log.path.write_text(log.path.read_text(encoding="utf-8").replace("approved", "denied"), encoding="utf-8")
    bad = trust.approvals_answer(log, PERIOD, linking.Collector(), NOW)
    assert bad.result == NOT_SHOWN and "cannot be relied on" in bad.summary and not bad.tables


def test_approval_states(log):
    def at(day, hour=9):
        return datetime(2026, 3, day, hour).astimezone()
    record(log, "old-standing", when=at(1))
    record(log, "old-replaced", when=at(2))
    record(log, "old-session", lasts="session", when=at(3))
    record(log, "old-expired", expires=at(5).isoformat(), when=at(4))
    record(log, "old-replaced", when=at(5))
    record(log, "changed", when=at(10))
    record(log, "session", lasts="session", when=at(10))
    record(log, "changed", decision="denied", when=at(11))
    record(log, "ends", expires=at(12, 11).isoformat(), when=at(11))
    record(log, "runs", expires=at(12, 13).isoformat(), when=at(11))
    record(log, "future", when=at(13))
    rows = [(r[0][-2:], r[2], r[3], r[4]) for r in trust.approval_rows(log.rows(), PERIOD, NOW)]
    assert rows == [("11", "runs", "approved", "standing"), ("11", "ends", "approved", "expired"), ("11", "changed", "denied", "standing"),
                    ("10", "session", "approved", "one session only"), ("10", "changed", "approved", "replaced"),
                    ("05", "old-replaced", "approved", "standing"), ("01", "old-standing", "approved", "standing")]


def test_a_session_row_does_not_replace_a_standing_one(log):
    record(log, "x")
    record(log, "x", lasts="session")
    assert [r[4] for r in trust.approval_rows(log.rows(), PERIOD, NOW)] == ["one session only", "standing"]


def test_odd_approval_rows():
    base = {"app": "A", "action": "b", "decision": "approved", "lasts": "standing", "scope": "s"}
    assert trust.approval_rows([{**base, "ts": "bad"}, {**base, "ts": None}], PERIOD, NOW) == []
    assert trust.approval_rows([{**base, "ts": NOW.isoformat(), "expires": "bad"}], PERIOD, NOW)[0][4] == "expired"
    assert trust.approval_rows([{**base, "ts": (NOW - timedelta(1)).isoformat(), "expires": NOW.isoformat()}], PERIOD, NOW)[0][4] == "expired"


def test_reasons_given_with_an_approval_stay_out(log):
    record(log, asked="PRIVATE QUESTION", source="PRIVATE SOURCE")
    assert "PRIVATE" not in text_of(trust.approvals_answer(log, PERIOD, linking.Collector(), NOW))


# ---- question 7

def three_days(folder):
    for d in (D1, D2, D3):
        write_day(folder, d, [row(day=d), row("two", day=d)])


def test_intact(tmp_path, log):
    three_days(tmp_path / "a")
    write_day(tmp_path / "a", D1 - timedelta(9), [row(day=D1 - timedelta(9))])
    a, extra = trust.trust_answer(tmp_path / "a", log, PERIOD, D3)
    prints = extra["prints"]
    assert extra["days"] == {"2026-03-10": (2, 0), "2026-03-11": (2, 0), "2026-03-12": (2, 0)} and extra["missing"] == 0
    assert a.result == SHOWN and a.summary == "No sign of editing in 6 record(s) over 3 day(s)."
    assert dict(a.facts) == {"Days in the period / days with records": "3 / 3", "Oldest record kept": "2026-03-01 (11 days ago)",
                             "Records that follow the tamper chain": 6, "Breaks in the chain: open / accepted by the owner": "0 / 0", "Approvals log": "intact"}
    stored = [json.loads(x)["chain"] for x in (tmp_path / "a" / f"ai-activity-{D2}.jsonl").read_text(encoding="utf-8").splitlines()]
    assert prints[1] == (f"ai-activity-{D2}.jsonl", 2, stored[-1]) and len(prints) == 3


def test_one_changed_record_is_found(tmp_path, log):
    three_days(tmp_path / "a")
    p = tmp_path / "a" / f"ai-activity-{D2}.jsonl"
    p.write_text(p.read_text(encoding="utf-8").replace("two", "too", 1), encoding="utf-8")
    a, _ = trust.trust_answer(tmp_path / "a", log, PERIOD, D3)
    assert a.result == NOT_SHOWN and a.summary == "The log was changed after it was written: 1 open break(s)."
    assert dict(a.facts)["Breaks in the chain: open / accepted by the owner"] == "1 / 0"
    logchain.accept(tmp_path / "a", [p])
    a, _ = trust.trust_answer(tmp_path / "a", log, PERIOD, D3)
    assert a.result == PARTLY and "1 break(s) were accepted by the owner." in a.limits


def test_deleted_day(tmp_path, log):
    three_days(tmp_path / "a")
    write_day(tmp_path / "a", D1 - timedelta(5), [row(day=D1 - timedelta(5))])
    (tmp_path / "a" / f"ai-activity-{D1 - timedelta(5)}.jsonl").unlink()
    assert trust.trust_answer(tmp_path / "a", log, PERIOD, D3)[0].result == SHOWN            # outside the period: not this report's business
    (tmp_path / "a" / f"ai-activity-{D2}.jsonl").unlink()
    a, _ = trust.trust_answer(tmp_path / "a", log, PERIOD, D3)
    assert a.result == NOT_SHOWN and a.summary.endswith("1 deleted day file(s).") and a.limits[0].startswith("No records for 1 day(s): 2026-03-11.")
    assert dict(a.facts)["Breaks in the chain: open / accepted by the owner"] == "1 / 0"


def test_a_broken_line_is_a_break(tmp_path, log):
    three_days(tmp_path)
    p = tmp_path / f"ai-activity-{D1}.jsonl"
    p.write_text("broken\n" + p.read_text(encoding="utf-8"), encoding="utf-8")
    a, extra = trust.trust_answer(tmp_path, log, PERIOD, D3)
    assert a.result == NOT_SHOWN and len(extra["prints"]) == 3 and extra["prints"][0][2]


def test_gaps_make_it_partly(tmp_path, log):
    write_day(tmp_path / "b", D1, [row()])
    a, _ = trust.trust_answer(tmp_path / "b", log, PERIOD, D2)
    assert a.result == PARTLY and "1 day(s): 2026-03-11." in a.limits[0]                     # the 12th is still to come
    assert trust.trust_answer(tmp_path / "b", log, PERIOD, D3)[1]["missing"] == 2
    write_day(tmp_path / "e", D3, [row(day=D3)])
    a, extra = trust.trust_answer(tmp_path / "e", log, PERIOD, D3)
    assert a.result == PARTLY and extra["missing"] == 0 and "PC may have been off" not in text_of(a)
    assert a.limits[0] == "The first 2 day(s) of the period are before the first record kept (2026-03-12). Nothing can be shown for them."
    three_days(tmp_path / "c")
    write_day(tmp_path / "c", D1, [row()], chained=False)
    heads = logchain.load_heads(tmp_path / "c")
    logchain.forget(heads, [f"ai-activity-{D1}.jsonl"])
    logchain.save_heads(tmp_path / "c", heads)
    a, extra = trust.trust_answer(tmp_path / "c", log, PERIOD, D3)
    prints = extra["prints"]
    assert extra["days"]["2026-03-10"] == (0, 1)
    assert a.result == PARTLY and "1 record(s) are from before the tamper chain started." in a.limits and prints[0][2] == ""
    three_days(tmp_path / "d")
    (tmp_path / "d" / logchain.HEADS_NAME).write_text("broken", encoding="utf-8")
    a, _ = trust.trust_answer(tmp_path / "d", log, PERIOD, D3)
    assert a.result == PARTLY and "check file is damaged" in a.limits[0]


def test_damaged_approvals_lower_the_trust_answer(tmp_path, log):
    three_days(tmp_path / "a")
    record(log)
    log.path.write_text("{}\n", encoding="utf-8")
    a, _ = trust.trust_answer(tmp_path / "a", log, PERIOD, D3)
    assert a.result == PARTLY and a.limits[0].startswith("Approvals: ") and dict(a.facts)["Approvals log"] != "intact"


def test_nothing_to_check(tmp_path, log):
    for folder in (tmp_path / "none", tmp_path):
        a, extra = trust.trust_answer(folder, log, PERIOD, D3)
        assert a.result == NOT_SHOWN and extra == {"prints": [], "days": {}, "missing": 0}
    write_day(tmp_path, D3 + timedelta(1), [row()])
    assert trust.trust_answer(tmp_path, log, PERIOD, D3)[0].result == NOT_SHOWN


def test_check_that_cannot_read(tmp_path, log, monkeypatch):
    three_days(tmp_path)

    def no(*a, **k):
        raise PermissionError
    monkeypatch.setattr(logchain, "check_folder", no)
    a, extra = trust.trust_answer(tmp_path, log, PERIOD, D3)
    assert a.result == NOT_SHOWN and "PermissionError" in a.summary and extra == {"prints": [], "days": {}, "missing": 0}


def test_day_list():
    days = Period(D1, D1 + timedelta(11)).days()
    assert model.day_list(days[:10]).endswith("2026-03-19") and model.day_list(days).endswith("2026-03-19 and 2 more")


# ---- question 1

@pytest.fixture
def pc(tmp_path):
    env = {"USERPROFILE": "u", "APPDATA": "r", "LOCALAPPDATA": "l"}
    for v in env.values():
        (tmp_path / v).mkdir()

    def expand(text):
        for k, v in env.items():
            text = text.replace(f"%{k}%", str(tmp_path / v))
        return text if text.startswith("%") else text.replace("\\", os.sep)
    work = tmp_path / "Demo-Project"
    work.mkdir()
    (tmp_path / "pj").mkdir()

    def make(**kw):
        return inventory.Inventory(Project(work), **{"expand": expand, "which": lambda n: None, "version": lambda p: "1.2.3", **kw})
    make.root, make.work, make.expand = tmp_path, work, expand
    return make


def put(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")


def test_nothing_found(pc):
    a = pc().answer()
    assert a.result == NOT_SHOWN and not a.tables and not a.facts


def test_tools(pc):
    put(pc.root / "u/.local/bin/claude.exe", "x")
    put(pc.root / "bin/ollama.exe", "")                                                    # an empty file is a Store alias
    put(pc.root / "bin/codex.exe", "x")
    (pc.root / "r/Claude").mkdir()
    for name in ("anthropic.claude-code-2.1.9-win32-x64", "anthropic.claude-code-2.1.10", "github.copilot-1.0.0", "github.copilot-chat-0.9.1", "other.thing-1.0.0", "junk"):
        (pc.root / "u/.vscode/extensions" / name).mkdir(parents=True)
    (pc.root / "u/.vscode/extensions/extensions.json").write_text("[]")
    inv = pc(which=lambda n: str(pc.root / "bin" / n), version=lambda p: "" if "codex" in p else "9.9")
    assert inv.tools() == [("Claude Code", "9.9", "program"), ("Codex", "not stated", "program"), ("Claude desktop app", "not read", "desktop app (settings folder found)"),
                           ("Claude Code extension", "2.1.10", "editor extension"), ("GitHub Copilot", "1.0.0", "editor extension"),
                           ("GitHub Copilot Chat", "0.9.1", "editor extension")]
    assert inv.answer().result == SHOWN


def test_servers_and_no_secrets(pc):
    put(pc.root / "r/Claude/desk.json", {"mcpServers": {"files": {"command": "npx", "args": ["-y", "@x/files@1.2.3", "SECRETARG"], "env": {"K": "SECRETENV"}},
                                                       "loose": {"command": "cmd", "args": ["/c", "npx", "loose"]}, "addr": {"command": "npx", "args": ["git+https://SECRETKEY@h/x"]},
                                                       "odd": 5, "web": {"url": "https://h/?k=SECRETURL"}}})
    put(pc.work / ".mcp.json", {"mcpServers": {"own": {"command": "C:\\Tools\\srv.exe", "args": "SECRETARG"}}})
    put(pc.root / "u/.claude.json", {"mcpServers": {"all": {"command": "uvx"}}, "projects": {
        str(pc.work): {"mcpServers": {"a": {"command": "node"}, "b": {"command": "node"}}, "disabledMcpServers": ["b"]}, "C:\\Other": {"mcpServers": {"not-mine": {"command": "node"}}}}})
    put(pc.root / "r/Claude/Claude Extensions Settings/ext.one.json", {"isEnabled": True})
    put(pc.root / "r/Claude/Claude Extensions Settings/ext.two.json", {"isEnabled": False})
    inv = pc(mcp_paths=["%APPDATA%\\Claude\\desk.json", "%APPDATA%\\none.json"])
    rows = inv.servers()
    assert [(r[0], *r[2:]) for r in rows] == [
        ("addr", "package from a web address", "NOT FIXED", "on"), ("files", "@x/files@1.2.3", "fixed", "on"), ("loose", "loose", "NOT FIXED", "on"), ("odd", "not stated", "not stated", "on"),
        ("web", "web address", "remote", "on"), ("own", "srv.exe", "local program", "on"), ("all", "uvx", "local program", "on"), ("a", "node", "local program", "on"),
        ("b", "node", "local program", "off"), ("ext.one", "extension", "not read", "on"), ("ext.two", "extension", "not read", "off")]
    assert rows[0][1] == "Claude\\desk.json" and rows[5][1] == "this project" and rows[7][1] == "Claude Code, this project"
    a = inv.answer()
    assert a.facts == [("MCP servers without a fixed version", 2)] and "SECRET" not in text_of(a) and "not-mine" not in text_of(a)


def test_odd_settings(pc):
    put(pc.root / "u/.claude.json", {"mcpServers": [], "projects": {str(pc.work): {"mcpServers": {"a": {"command": "node"}}, "disabledMcpServers": "a"}, "x": 1}})
    assert [r[4] for r in pc().servers()] == ["on"]
    for content in ({"projects": [1], "mcpServers": [1]}, {"projects": {str(pc.work): 5}}):
        put(pc.root / "u/.claude.json", content)
        assert pc().servers() == []
    put(pc.root / "u/.claude.json", {"mcpServers": {"n": {"command": "npx", "args": 5}}})
    assert pc().servers()[0][2] == "npx"


def test_unreadable_settings_make_it_partly(pc):
    (pc.root / "r/Claude").mkdir()
    for content in ("{broken", "[1]"):
        put(pc.root / "u/.claude.json", content)
        a = pc().answer()
        assert a.result == PARTLY and a.limits[-1] == ".claude.json could not be read."


def test_models(pc):
    root = pc.root / "u/.ollama/models/manifests/registry.ollama.ai"
    put(root / "library/llama3/8b", "{}")
    put(root / "someone/tiny/latest", "{}")
    assert pc().models() == [("llama3", "8b", "Ollama, on this PC"), ("someone/tiny", "latest", "Ollama, on this PC")]
    put(pc.root / "m/manifests/r/library/other/1b", "{}")
    moved = pc(expand=lambda t: str(pc.root / "m") if t == "%OLLAMA_MODELS%" else pc.expand(t))
    assert [m[0] for m in moved.models()] == ["other"]
    a = pc().answer()
    assert a.summary == "0 AI tool(s), 0 MCP server(s) and 2 local model(s)." and a.facts == [] and [t["title"] for t in a.tables] == ["Models on this PC"]


def test_folder_that_cannot_be_listed(pc, monkeypatch):
    (pc.root / "u/.vscode/extensions").mkdir(parents=True)

    def no(self):
        raise PermissionError
    monkeypatch.setattr(Path, "iterdir", no)
    inv = pc()
    assert inv.tools() == [] and inv.problems == ["the folder extensions could not be read"]


@pytest.mark.real_windows
@pytest.mark.skipif(os.name != "nt", reason="reads a Windows program file")
def test_file_version_on_windows():
    assert re.fullmatch(r"\d+\.\d+\.\d+\.\d+", inventory.file_version(os.path.expandvars("%WINDIR%\\System32\\notepad.exe")))
    assert inventory.file_version(__file__) == ""


def test_file_version_never_raises():
    assert inventory.file_version("Z:\\no\\such.exe") == ""


# ---- the report and the command

def sample():
    bad = "<script>alert(1)</script>"
    return [model.Answer(2, "Q & A?", PARTLY, bad, [("a", bad)], [{"title": bad, "columns": [bad], "rows": [(bad,)]}], [bad]),
            model.Answer(3, "Q3", NOT_SHOWN, "s"), model.Answer(7, "Q7", SHOWN, "s")]


def test_page_is_escaped_and_self_contained():
    html = report.page(Project("C:\\Work\\A&B-long"), PERIOD, sample(), "now")
    assert "<script" not in html and html.count("&lt;script&gt;") == 7 and "A&amp;B-long" in html
    assert "http" not in html and "src=" not in html and "@import" not in html
    assert [html.count(f'class="card {c}"') for c in ("partly", "not", "shown")] == [1, 1, 1]
    assert report.NOTE in html and "Not covered yet" not in html
    assert html.count("<details>") == 1 and html.count("What this does not show") == 1
    assert "@media print" in html and "</" not in html[html.index("<style>") + 7:html.index("</style>")]
    assert "2. Q &amp; A?</h2>" in html and html.count("<th>Measure</th>") == 1


def test_save_replaces_the_earlier_run(tmp_path, project):
    odd = Project("C:\\Work\\My App (v2)")
    path = report.save(tmp_path / "o", odd, PERIOD, "one", {"a": 1})
    assert path.name == "ai-evidence_My-App-v2-_2026-03-10_2026-03-12.html"
    report.save(tmp_path / "o", odd, PERIOD, "two", {"a": "é"})
    assert path.read_text(encoding="utf-8") == "two" and json.loads(path.with_suffix(".json").read_text(encoding="utf-8")) == {"a": "é"}
    assert "é" in path.with_suffix(".json").read_text(encoding="utf-8") and len(list((tmp_path / "o").iterdir())) == 2


def test_data_is_plain_json(project):
    d = json.loads(json.dumps(report.data(project, PERIOD, sample(), [("f", 2, "abc")], "now")))
    assert d["fingerprints"] == [{"file": "f", "rows": 2, "last_chain_value": "abc"}] and d["period"] == ["2026-03-10", "2026-03-12"]
    assert d["project"] == "Demo-Project" and [a["number"] for a in d["answers"]] == [2, 3, 7] and HOME not in json.dumps(d)


def test_build_puts_the_eight_answers_together(tmp_path, pc, log):
    write_day(tmp_path / "act", D1, [row(HOME), row("elsewhere")])
    record(log)
    answers, prints, measures, days = cli.build(Project(HOME), PERIOD, folder=tmp_path / "act", gate=tmp_path / "g", log=log, inventory=pc(), now=NOW)
    assert [a.number for a in answers] == [1, 2, 3, 4, 5, 6, 7, 8]
    assert [a.result for a in answers] == [NOT_SHOWN, SHOWN, PARTLY, PARTLY, NOT_SHOWN, SHOWN, PARTLY, NOT_SHOWN]
    assert dict(answers[2].facts)["Actions that needed an approval"] == 0 and len(prints) == 1
    assert days == {"2026-03-10": {"ai": 1, "chained": 2, "unchained": 0}}
    assert measures == {"explained": 100.0, "linked": None, "chained": 100.0, "silent": 0, "missing": 2, "security": 0, "privacy": 0}


def test_build_compares_commits_with_the_records(tmp_path, pc, log):
    (tmp_path / "Proj-One/.git/logs").mkdir(parents=True)
    stamps = [int(datetime(2026, 3, d, 12).timestamp()) for d in (9, 10, 11, 12)]
    (tmp_path / "Proj-One/.git/logs/HEAD").write_text("".join(f"0 1 A <a@b.c> {s} -0500\tcommit: x\n" for s in stamps), encoding="utf-8")
    write_day(tmp_path / "act", D1, [row(str(tmp_path / "Proj-One"))])
    write_day(tmp_path / "act", D2, [row("elsewhere", day=D2)])
    answers, _p, measures, _d = cli.build(Project(tmp_path / "Proj-One"), PERIOD, folder=tmp_path / "act", gate=tmp_path, log=log, inventory=pc(), now=NOW)
    assert measures["silent"] == 1 and answers[1].result == PARTLY and answers[1].limits[0].startswith("1 day(s) have commits but no AI record: 2026-03-11.")


def test_arguments(tmp_path, capsys):
    p, period, out, name = cli.parse([str(tmp_path)], D3)
    assert name is None and cli.parse([str(tmp_path), "--name", "a.exe=B"], D3)[3] == "a.exe=B"
    assert p.name == tmp_path.name and period == Period(D3 - timedelta(29), D3) and out == cli.default_out()
    assert cli.parse([str(tmp_path), "--days", "1"], D3)[1] == Period(D3, D3)
    assert cli.parse([str(tmp_path), "--from", "2026-03-10", "--to", "2026-03-11"], D3)[1] == Period(D1, D2)
    assert cli.parse([str(tmp_path), "--to", "2026-03-11", "--days", "2", "--out", "x"], D3)[1:3] == (Period(D1, D2), Path("x"))
    for bad in ([str(tmp_path / "none")], [str(tmp_path), "--days", "0"], [str(tmp_path), "--from", "2026-03-20"], [str(tmp_path), "--from", "soon"]):
        with pytest.raises(SystemExit) as stop:
            cli.parse(bad, D3)
        assert stop.value.code == 2
    said = capsys.readouterr().err
    assert "ends before it starts" in said and "--days must be 1 or more" in said


def test_activity_folder_setting():
    assert cli.activity_dir({}).endswith("ai-activity")
    assert cli.activity_dir({"checks": {"ai_activity_chain": {}, "ai_sanity": {"activity_dir": "B"}}}) == "B"
    assert cli.activity_dir({"checks": {"ai_activity_chain": {"activity_dir": "A"}, "ai_sanity": {"activity_dir": "B"}}}) == "A"
    assert cli.default_out({"USERPROFILE": "H"}) == Path("H/EverydayAI/ai_evidence")


@pytest.mark.parametrize("broken", [False, True])
def test_whole_command(tmp_path, monkeypatch, capsys, broken):
    for key in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOME"):
        monkeypatch.setenv(key, str(tmp_path / "home"))
    work = tmp_path / "Demo-Project"
    work.mkdir()
    today = datetime.now().astimezone().date()
    write_day(tmp_path / "act", today, [row(f"cd {work}", day=today, hour=0)])
    (tmp_path / "config.json").write_text("{broken" if broken else json.dumps({"checks": {"ai_activity_chain": {"activity_dir": str(tmp_path / "act")}}}), encoding="utf-8")
    monkeypatch.setattr(cli, "BASE_DIR", tmp_path)
    before = sorted((p, p.stat().st_mtime_ns) for p in (tmp_path / "act").iterdir())
    assert cli.main([str(work), "--out", str(tmp_path / "out")]) == 0
    said = capsys.readouterr().out
    assert ("default folders are used" in said) is broken and ("AI tools left 1 log record(s)" in said) is not broken and "Report: " in said
    assert sorted(p.suffix for p in (tmp_path / "out").iterdir()) == [".html", ".json", ".jsonl"]
    assert "Trend: Records in this project whose origin is known: none yet -> " + ("nothing to measure" if broken else "100%") in said
    assert cli.main([str(work), "--out", str(tmp_path / "out"), "--name", "code.exe=VS Code"]) == 0
    assert "whose origin is known: " + ("nothing to measure -> nothing" if broken else "100% -> 100%") in capsys.readouterr().out
    assert len(trend.read(tmp_path / "out", "Demo-Project")[0]) == 2 and origin.read_names(tmp_path / "out/names.json") == {"code.exe": "VS Code (named by the owner)"}
    for wrong in ("code.exe", "=x", "code.exe= "):
        assert cli.main([str(work), "--out", str(tmp_path / "out"), "--name", wrong]) == 2
    assert "give both" in capsys.readouterr().out and len(trend.read(tmp_path / "out", "Demo-Project")[0]) == 2
    assert sorted((p, p.stat().st_mtime_ns) for p in (tmp_path / "act").iterdir()) == before and not (tmp_path / "home").exists()       # it only reads


# ---- who started a record that names no actor

def child(parent_pid, pid=50, exe="python.exe", line="", minute=0, **more):
    ts = datetime(2026, 3, 10, 12, minute).astimezone().isoformat()
    return row(HOME, actor="unknown", source="sysmon", tool="cmd.exe", pid=pid, parent=f"{exe} (pid {parent_pid}) {line}", ts=ts, **more)


def test_children_of_an_ai_command_are_followed(tmp_path, project):
    rows = [child(20, pid=30), child(10, pid=20), row("elsewhere", pid=10, source="proc")]           # stored child first: the order in the file does not matter
    write_day(tmp_path, D1, [dict(r, ts=child(0, minute=m)["ts"]) for r, m in zip(rows, (2, 1, 0))])
    t = activity.tally(tmp_path, project, PERIOD)
    assert activity.answer(activity.Tally(ai=Counter(path=1), days={"a": Counter(ai=1), "b": Counter(started=1)}), Counter()).summary.endswith("on 1 day(s).")
    assert t.started == 2 and t.in_project == 0 and t.unknown == 0 and t.days == {"2026-03-10": Counter(started=2)}
    assert "nothing says who acted" not in text_of(activity.answer(t, Counter()))


def test_same_time_as_the_parent(tmp_path, project):
    write_day(tmp_path, D1, [child(10, pid=20), row("x", pid=10, source="proc")])
    assert activity.tally(tmp_path, project, PERIOD).started == 1


@pytest.mark.parametrize("minute, started", [(30, 1), (31, 0)])
def test_an_old_process_number_means_nothing(tmp_path, project, minute, started):
    write_day(tmp_path, D1, [row("x", pid=10), child(10, minute=minute)])
    t = activity.tally(tmp_path, project, PERIOD)
    assert (t.started, t.unknown) == (started, 1 - started)


def test_a_process_number_used_again_by_another_program(tmp_path, project):
    write_day(tmp_path, D1, [row("x", pid=10), child(99, pid=10, minute=1), child(10, pid=11, minute=2)])
    t = activity.tally(tmp_path, project, PERIOD)
    assert t.started == 0 and t.unexplained == Counter({"python.exe": 2})


def test_text_run_inside_an_ai_process_counts_but_a_new_start_does_not():
    from ai_sanity.records import from_row
    see = lambda t, r, ai=False: t.see(from_row(r)[0], ai)
    t = origin.Tracer()
    assert see(t, row("x", pid=10), True) == ("", "")
    assert see(t, row("y", pid=10, actor="unknown")) == (origin.AI, "")
    assert see(t, row("y", pid=10, actor="unknown", source="proc")) == (origin.UNEXPLAINED, "not stated")
    assert see(t, row("y", pid=10, actor="unknown")) == (origin.UNEXPLAINED, "not stated")
    assert see(t, row("y", pid=None), True) == ("", "") and see(t, row("y", pid=None, actor="unknown")) == (origin.UNEXPLAINED, "not stated")


def test_text_from_an_old_ai_process_does_not_end_the_link():
    from ai_sanity.records import from_row
    t = origin.Tracer()
    at = lambda m: datetime(2026, 3, 10, 12, m).astimezone().isoformat()
    steps = [(row("a", pid=10, ts=at(0)), True), (row("b", pid=10, ts=at(40), actor="unknown"), False), (row("c", pid=10, ts=at(20), actor="unknown"), False)]
    assert [t.see(from_row(r)[0], ai)[0] for r, ai in steps] == ["", origin.UNEXPLAINED, origin.AI]


def test_a_process_is_followed_across_midnight(tmp_path, project):
    late = datetime(2026, 3, 10, 23, 55).astimezone().isoformat()
    write_day(tmp_path, D1, [row("x", pid=10, ts=late)])
    write_day(tmp_path, D2, [dict(child(10), ts=datetime(2026, 3, 11, 0, 5).astimezone().isoformat())])
    assert activity.tally(tmp_path, project, PERIOD).started == 1


def test_known_and_taught_programs(tmp_path, project):
    write_day(tmp_path, D1, [child(1, exe="pythonw.exe", line="C:\\x\\EverydayAI-Shield.py"), child(1, exe="pythonw.exe", line="everydayai-handler.py"),
                             child(1, exe="Code.exe"), child(1, exe="My Tool.exe"), row(HOME, actor="unknown", pid=77)])
    t = activity.tally(tmp_path, project, PERIOD, {"CODE.exe": "VS Code"})
    assert t.programs == Counter({"EverydayAI-Shield itself": 1, "EverydayAI-Handler": 1, "VS Code": 1})
    assert t.unexplained == Counter({"my tool.exe": 1, "not stated": 1}) and t.days["2026-03-10"] == Counter(program=3, unexplained=2)
    a = activity.answer(t, Counter())
    assert dict(a.facts)["Records by other known programs"] == 3 and a.result == NOT_SHOWN
    assert [x["title"] for x in a.tables] == ["Other known programs", "Unexplained, by the program that started them"]


def test_parent_of():
    assert origin.parent_of("Python.exe (pid 42) python x (pid 7)") == ("python.exe", 42)
    assert origin.parent_of("") == origin.parent_of("python x") == origin.parent_of("a.exe (pid ?)") == ("", None)


def test_names_file(tmp_path):
    path = tmp_path / "n" / "names.json"
    assert origin.read_names(path) == {}
    origin.teach(path, " Code.EXE ", " VS Code ", D1)
    origin.teach(path, "a.exe", "\u00c9", D2)
    assert json.loads(path.read_text(encoding="utf-8")) == {"code.exe": {"name": "VS Code", "since": "2026-03-10"}, "a.exe": {"name": "\u00c9", "since": "2026-03-11"}}
    assert [p.name for p in path.parent.iterdir()] == ["names.json"]
    for bad in ("{broken", "[]", '{"a": 1}', '{"a": {"name": 1}}'):
        path.write_text(bad, encoding="utf-8")
        with pytest.raises(ValueError):
            origin.teach(path, "b.exe", "B", D1)
        assert path.read_text(encoding="utf-8") == bad                                       # a damaged file is left as it is


# ---- commits

def test_commit_days(tmp_path):
    assert activity.commit_days(tmp_path) == set()
    (tmp_path / ".git/logs").mkdir(parents=True)
    s = [int(datetime(2026, 3, d, 0, 30).timestamp()) for d in (10, 11, 12)]
    (tmp_path / ".git/logs/HEAD").write_text(f"0 1 A B <a@b.c> {s[0]} -0500\tcommit: a\n1 2 A B <a@b.c> {s[1]} +0200\tcheckout: moving\n"
                                             f"1 2 A B <a@b.c> {s[2]} +0200\tcommit (amend): > {s[1]} -0500 commit\n", encoding="utf-8")
    assert activity.commit_days(tmp_path) == {D1, D3}


def test_silent_days():
    t = activity.Tally(days={"2026-03-10": Counter(ai=1), "2026-03-11": Counter(started=1), "2026-03-12": Counter(unexplained=4)})
    assert activity.silent_days(t, {D1, D2, D3, D1 - timedelta(1)}, {D1, D2, D3}) == [D3]
    assert activity.silent_days(t, {D3, D1 - timedelta(1)}, {D1 - timedelta(1)}) == [D1 - timedelta(1)]


# ---- the trend

def test_share():
    assert [trend.share(*x) for x in ((0, 0), (0, 5), (5, 5), (1, 3), (9999, 10000))] == [None, 0.0, 100.0, 33.3, 99.9]


def test_measure():
    days = {"a": {"ai": 6, "started": 1, "program": 2, "unexplained": 1, "chained": 1, "unchained": 3, "needed": 2, "approved": 1, "security": 3}, "b": {"security": 1, "privacy": 2}}
    assert trend.measure(days, 1, 2) == {"explained": 90.0, "linked": 50.0, "chained": 25.0, "silent": 1, "missing": 2, "security": 4, "privacy": 2}
    assert trend.measure({}, 0, 0) == {"explained": None, "linked": None, "chained": None, "silent": 0, "missing": 0, "security": 0, "privacy": 0}


M1 = {"explained": 50.0, "linked": 0.0, "chained": None, "silent": 1, "missing": 0, "security": 2, "privacy": 0}
M2 = {**M1, "explained": 99.5}


def test_history_is_added_to_and_chained(tmp_path):
    folder = tmp_path / "o"
    assert trend.read(folder, "P") == ([], "")
    trend.add(folder, "P", PERIOD, M1, {"2026-03-10": {"ai": 1}}, "2026-03-10 09:00")
    trend.add(folder, "Other", PERIOD, M1, {}, "2026-03-11 09:00")
    trend.add(folder, "P", PERIOD, M2, {}, "2026-03-12 09:00")
    mine, problem = trend.read(folder, "P")
    assert [r["measures"] for r in mine] == [M1, M2] and problem == "" and mine[0]["period"] == ["2026-03-10", "2026-03-12"]
    path = folder / trend.FILE_NAME
    path.write_text(path.read_text(encoding="utf-8").replace("50.0", "90.0", 1), encoding="utf-8")
    assert trend.read(folder, "P")[1] == "The trend file was changed outside the program."
    path.write_text('broken\n[1]\n{"project": "P"}\n{"project": "P", "measures": {}, "days": 5}\n{"project": "P", "measures": 5, "days": {}}\n', encoding="utf-8")
    assert trend.read(folder, "P")[0] == []
    trend.add(folder, "P", PERIOD, M1, {}, "x")
    assert len(trend.read(folder, "P")[0]) == 1


def test_compares_with_an_earlier_day():
    runs = [{"made": f"2026-03-{d} 0{h}:00"} for d, h in ((9, 1), (10, 1), (10, 2))]
    runs[0]["made"] = "2026-03-09 01:00"
    assert trend.previous(runs, "2026-03-10 09:00") is runs[0] and trend.previous(runs, "2026-03-11 09:00") is runs[2]
    assert trend.previous(runs[1:], "2026-03-10 09:00") is runs[2] and trend.previous([], "x") is None


def test_trend_tables():
    first = trend.tables([], M1, {}, "2026-03-12 09:00")
    assert len(first) == 1 and first[0]["columns"][1] == "Last report" and first[0]["rows"][0][1:] == ("none yet", "50%") and first[0]["rows"][2][2] == "nothing to measure"
    old = {"made": "2026-03-11 09:00-05:00", "measures": M1, "days": {"2026-03-10": {"ai": 9}, "2026-03-01": {"ai": 3, "unexplained": 1}, "x": 5}}
    now = trend.tables([old], M2, {"2026-03-10": {"ai": 1, "started": 2, "program": 3, "unexplained": 2, "chained": 1, "unchained": 1, "needed": 4, "approved": 1}}, "2026-03-12 09:00")
    assert now[0]["columns"][1] == "Last report (2026-03-11 09:00)" and [r[1:] for r in now[0]["rows"]][0::3] == [("50%", "99.5%"), ("1", "1"), ("0", "0")] and now[0]["rows"][5][1:] == ("2", "2") and now[0]["rows"][4][1:] == ("0", "0")
    assert now[1]["rows"] == [("2026-03-01", 3, 0, 0, 1, "75%", "nothing to measure", "nothing to measure"), ("2026-03-10", 1, 2, 3, 2, "75%", "50%", "25%")]
    many = {f"2026-01-{d:02}": {"ai": 1} for d in range(1, 32)} | {"2026-02-01": {"ai": 1}}
    rows = trend.tables([], M1, many, "x")[1]["rows"]
    assert len(rows) == 31 and rows[0][0] == "2026-01-02" and rows[-1][0] == "2026-02-01"


def test_trend_notes():
    same = {"made": "2026-03-11", "version": trend.VERSION, "period": ["2026-03-10", "2026-03-12"]}
    assert trend.notes([same], "", PERIOD, "2026-03-12") == []
    assert trend.notes([], "P", PERIOD, "x")[0] == "P" and "first line of the trend" in trend.notes([], "", PERIOD, "x")[0]
    other = trend.notes([{**same, "version": "0.0.1", "period": ["a", "b"]}], "", PERIOD, "2026-03-12")
    assert len(other) == 2 and "0.0.1" in other[0] and "other dates" in other[1]


def test_trend_on_the_page(project):
    shown = {"tables": [{"title": "<b>", "columns": ["<i>"], "rows": [("<u>",)]}], "notes": ["<s>"]}
    html = report.page(project, PERIOD, sample(), "now", shown)
    assert ">Trend</h2>" in html and all(x in html for x in ("&lt;b&gt;", "&lt;i&gt;", "&lt;u&gt;", "&lt;s&gt;")) and "<u>" not in html and "<b>" not in html and "<s>" not in html
    assert "Trend" not in report.page(project, PERIOD, sample(), "now") and report.data(project, PERIOD, [], [], "now", shown)["trend"] == shown


# ---- which actions need an approval

NEEDS = linking.load_needs()


@pytest.mark.parametrize("command, kinds", [
    ("git push origin main", ["push"]), ("cd x\n  git push", ["push"]), ("git -C C:\\x push", ["push"]), ("cd x; git push", ["push"]), ("gh pr create -t x", ["push"]),
    ("git pull", []), ("git commit -m 'then git push'", []), ("echo pushing", []), ("git stash push2", []),
    ('$t=$env:TEMP\n$c="$t\\x"\nRemove-Item $c -Recurse', []),
    ('$c="$t\\x"\nRemove-Item $c -Recurse', ['delete']),
    ('$c="$env:TEMP\\..\\Documents"\nRemove-Item $c -Recurse', ['delete']),
    ('$c="$env:TEMP\\x","src"\nRemove-Item $c -Recurse', ['delete']),
    ('$c=Join-Path $env:TEMP $env:USERNAME\nRemove-Item $c -Recurse', ['delete']),
    ('$n="dw"\n$c="$env:TEMP\\es_$n"\nRemove-Item $c -Recurse', []),
    ('$n=Get-Thing\n$c="$env:TEMP\\es_$n"\nRemove-Item $c -Recurse', ['delete']),
    ('$n="a\\b"\n$c="$env:TEMP\\es_$n"\nRemove-Item $c -Recurse', ['delete']),
    ('$c="$env:TEMP\\es_$n"\nRemove-Item $c -Recurse', ['delete']),
    ('$c="$env:TEMP\\x"+[guid]::NewGuid().ToString("N").Substring(0,8)\nRemove-Item $c -Recurse', []),
    ('$c=$env:TEMP+"\\x"\nRemove-Item $c -Recurse', []),
    ('$c=$env:TEMP + "\\x"\nRemove-Item $c -Recurse', []),
    ('$a=$b\n$b=$a\nRemove-Item $a -Recurse', ['delete']),
    ('t = tempfile.mkdtemp()\nshutil.rmtree(t)', []),
    ('t = tempfile.mkdtemp(prefix="x")\nshutil.rmtree(t, ignore_errors=True)', []),
    ('t = Path(tempfile.gettempdir()) / "x"\nshutil.rmtree(t)', []),
    ('t = tempfile.gettempdir()\nu = os.path.join(t, "x")\nshutil.rmtree(u)', []),
    ('t = os.environ["TEMP"]\nshutil.rmtree(os.path.join(t, "x"))', []),
    ('shutil.rmtree(Path(os.environ.get("TMP")) / "x")', []),
    ('with tempfile.TemporaryDirectory() as t:\n    p = Path(t) / "a"\n    shutil.rmtree(p)', []),
    ('t = tempfile.mkdtemp()\nt = "src"\nshutil.rmtree(t)', ['delete']),
    ('t = tempfile.mkdtemp()\nshutil.rmtree(t); shutil.rmtree("src")', ['delete']),
    ('t = tempfile.mkdtemp()\nshutil.rmtree(Path(t).parent)', ['delete']),
    ('t = tempfile.mkdtemp()\nshutil.rmtree(os.path.join(t, name))', ['delete']),
    ('t = tempfile.mkdtemp()\nshutil.rmtree(os.path.join(t, "\\\\Users"))', ['delete']),
    ('t = Path(tempfile.gettempdir()) / ".." / "x"\nshutil.rmtree(t)', ['delete']),
    ('t = tempfile.mkdtemp()\nshutil.rmtree(t if ok else src)', ['delete']),
    ('shutil.rmtree("tempfile")', ['delete']),
    ('t = Path.home() / tempfile.gettempdir()\nshutil.rmtree(t)', ['delete']),
    ('n = "x"\nt = tempfile.gettempdir()\nshutil.rmtree(os.path.join(t, n))', []),
    ('shutil.rmtree(os.environ["USERPROFILE"])', ['delete']),
    ('t = tempfile.mkdtemp()\nshutil.rmtree(f"{t}/x")', ['delete']),
    ("Remove-Item C:\\Work\\x -Recurse -Force", ["delete"]), ("Remove-Item a.txt", []), ("rm -rf build", ["delete"]), ("rm a.txt", []), ("rmdir /s x", ["delete"]), ("shutil.rmtree(p)", ["delete"]),
    ('$t="$env:TEMP\\clone"\ngit clone x $t\nRemove-Item -LiteralPath $t -Recurse -Force', []), ("Remove-Item $env:TEMP\\x -Recurse", []), ('$t="C:\\Work"\nRemove-Item $t -Recurse', ["delete"]),
    ('$t="$env:TEMP\\a"; $u="C:\\Work"\nRemove-Item $u -Recurse', ["delete"]),
    ("$t = Join-Path $env:TEMP x\nRemove-Item $t -Recurse", []), ("$t = [IO.Path]::GetTempPath() + 'x'; Remove-Item -Path $t -Recurse", []), ('$t="$($env:TEMP)\\x"\nRemove-Item $t -Recurse -Confirm:$false', []),
    ('$t="$env:TEMP\\x"\nRemove-Item $t -Recurse; Remove-Item C:\\Work -Recurse', ["delete"]), ('$t="$env:TEMP\\x"\nRemove-Item C:\\Work -Recurse; Remove-Item $t -Recurse', ["delete"]),
    ('$t="$env:TEMP\\x"\nRemove-Item $t, C:\\Work -Recurse', ["delete"]), ('$t="$env:TEMP\\x"\nRemove-Item $t, src -Recurse', ["delete"]), ('$t="$env:TEMP\\x"\nRemove-Item $t\\..\\.. -Recurse', ["delete"]),
    ('$t="$env:TEMP\\x"\n$t="C:\\Work"\nRemove-Item $t -Recurse', ["delete"]), ('$t="$env:TEMP\\x"\nRemove-Item $t$other -Recurse', ["delete"]), ('$t="$env:TEMP\\x"\nRemove-Item $t C:\\Work -Recurse', ["delete"]), ("Remove-Item build -Recurse", ["delete"]), ("Remove-Item $x -Recurse", ["delete"]),
    ('$t="$env:TEMP\\x"\nif($t -eq $u){}\nRemove-Item $t -Recurse', []), ("Remove-Item $env:TEMP\\x -Recurse; git push", ["push"]), ("Remove-Item $env:TEMP\\$n -Recurse", ["delete"]),
    ("pip install x", ["install"]), ("C:\\Python314\\python.exe -m pip install --upgrade x", ["install"]), ("npm i x", ["install"]), ("npm run build", []), ("winget install x", ["install"]), ("pip list", []),
    ("Set-Content $env:USERPROFILE\\.claude\\settings.json $x", ["settings"]), ('p=home/".claude"/"settings.json"\nos.replace(t,p)', ["settings"]), ("Get-Content .claude\\settings.json", []),
    ("Set-ItemProperty HKCU:\\X -Name a", ["settings"]), ("git config --global a b", ["settings"]), ("git config user.name", []), ("setx A 1", ["settings"]),
    ("Stop-Service x", ["service"]), ("Register-ScheduledTask x", ["service"]), ("Get-Service x", []), ("Stop-Process -Id 4", ["service"]), ("schtasks /create /tn x", ["service"]),
    ("Invoke-RestMethod https://h -Method Post -Body $b", ["send"]), ("Invoke-RestMethod https://h -Headers $h", []), ("curl -X POST h -d @f ", ["send"]), ("curl https://h", []),
    ("Start-Process x -Verb RunAs", ["admin"]), ("python -m ai_evidence C:\\x", ["records"]), ("& C:\\P\\python.exe -B -m ai_evidence $r", ["records"]), ("python -m ai_evidence.give --words x", []),
    ('glob("ai-activity-*.jsonl")', ["records"]), ("dir ai-activity", []), ("git push; pip install x", ["push", "install"])])
def test_what_needs_an_approval(command, kinds):
    assert linking.needs_of(command, NEEDS) == kinds


OTHER_WAYS = {
    "delete": ["Remove-Item C:\\Work -Rec", "ri C:\\Work -r", "rm C:\\Work -Recurse", "del C:\\Work -Recurse -Force", "Get-ChildItem C:\\Work -Recurse | Remove-Item -Force", "gci C:\\Work -r -File | % { Remove-Item $_.FullName }", "for /d %d in (C:\\Work\\*) do rd /s /q %d",
               "rmdir /q /s x", "[IO.Directory]::Delete('C:\\Work', $true)", "[System.IO.Directory]::Delete($d,$true)", "(Get-Item C:\\Work).Delete($true)", "robocopy C:\\empty C:\\Work /MIR", "robocopy.exe a b /e /purge", "git clean -fdx", "git -C C:\\Work clean -xdf",
               "Clear-Disk 1", "Format-Volume -DriveLetter D", "vssadmin delete shadows /all"],
    "service": ["spps -Id 4", "kill 4", "Get-Process x | Stop-Process", "wmic process where name='x' delete", "wmic process 4 call terminate", "Get-CimInstance Win32_Process | Invoke-CimMethod -MethodName Terminate", "(Get-Process x).Kill()", "gps x | % { $_.Kill() }",
                "import os\nos.kill(4, 9)", "net stop spooler", "shutdown /r /t 0"],
    "send": ["(New-Object Net.WebClient).UploadString('https://h', $x)", "$c.UploadFileTaskAsync($u, $f)", "$h.PostAsync($u, $c)", "irm https://h -Body $x", "iwr https://h -Method Post", "curl -XPOST https://h", "curl.exe https://h --request PUT", "import requests\nrequests.post(u, json=x)",
             "urllib.request.urlopen(u, data=x)", "Start-BitsTransfer a b -TransferType Upload", "Send-MailMessage -To x", "aws s3 cp a s3://b", "rclone sync a b"],
    "settings": ["reg.exe add HKCU\\X", "New-Item HKCU:\\X", "Remove-ItemProperty Registry::HKEY_CURRENT_USER\\X -Name a", "[Microsoft.Win32.Registry]::SetValue('HKEY_CURRENT_USER\\X','a',1)", "winreg.SetValueEx(k, 'a', 0, 1, 'b')", "[Environment]::SetEnvironmentVariable('A','1','User')",
                 "Set-ExecutionPolicy Bypass", "Add-MpPreference -ExclusionPath C:\\", "New-NetFirewallRule -Action Allow", "Set-NetFirewallProfile -Enabled False", "netsh advfirewall set allprofiles state off", "Move-Item new.json $env:USERPROFILE\\.claude\\settings.json", "wevtutil cl Security"],
    "install": ["cargo install x", "dotnet tool install x", "uv add x", "uv tool install x", "Add-AppxPackage x.msix"], "admin": ["Start-Process x -Verb:RunAs"],
    "push": ["npm publish", "python -m twine upload dist/*", "gh api repos/a/b/issues -X POST", "gh release upload v1 a.zip", "gh issue comment 4 -b x"],
    "secrets": ["Get-Content $env:USERPROFILE\\.ssh\\id_rsa", "Copy-Item C:\\Users\\me\\.claude\\.credentials.json x", 'open("C:\\\\Users\\\\me\\\\.aws\\\\credentials")', "gc 'C:\\Users\\me\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data'"]}


@pytest.mark.parametrize("kind, command", [(k, c) for k, commands in OTHER_WAYS.items() for c in commands])
def test_the_same_thing_done_in_another_way_needs_it_too(kind, command):
    assert linking.needs_of(command, NEEDS) == [kind]


@pytest.mark.parametrize("command", [
    "Get-ChildItem C:\\Work -Recurse | Select-Object Name", "Get-ChildItem C:\\Work -Recurse; Remove-Item a.txt", "robocopy a b /e", "git clean -n", "[IO.File]::Delete('a.txt')", "[IO.Directory]::Delete('empty')", "$d.Delete()", "net start", "net use", "net view", "p.kill()",
    "Get-Process x", "(Get-Process x).Path", "wmic process list", "Get-CimInstance Win32_Process", "irm https://h", "iwr https://h -OutFile a", "requests.get(u)", "urllib.request.urlopen(u)", "curl https://h -o postcard.html", "curl -x proxy https://h", "$h.GetAsync($u)", "reg query HKCU\\X",
    "Get-ItemProperty HKCU:\\X", "Get-Item HKCU:\\X", "[Environment]::SetEnvironmentVariable('A','1')", "Get-ExecutionPolicy", "powershell -ExecutionPolicy Bypass -File a.ps1", "Get-MpPreference", "Get-NetFirewallRule", "gh pr view", "gh api repos/a/b", "npm run publish-docs",
    "Get-Content $env:USERPROFILE\\.ssh\\id_rsa.pub", "Get-Content .ssh\\config", "wevtutil qe System /c:1", "shutdown", "Copy-Item a b", "Move-Item a b", "Set-Content a.txt x"])
def test_what_only_looks_like_it_needs_none(command):
    assert linking.needs_of(command, NEEDS) == []


def test_tags():
    assert linking.tags_of("# approval A-0007\ngit push") == ["A-0007"] and linking.tags_of("git push  #approval A-0007, A-0012") == ["A-0007", "A-0012"]
    for wrong in ("approval A-0007", "# approval A-7", "# A-0007", "# approval\nA-0007"):
        assert linking.tags_of(wrong) == []


def at(minute, hour=12):
    return datetime(2026, 3, 10, hour, minute).astimezone()


def act(minute=0, needs=("push",), tags=("A-0001",), hour=12):
    return linking.Action(at(minute, hour), "s", list(needs), list(tags), "2026-03-10")


def ok(**more):
    return {"id": "A-0001", "ts": at(0).isoformat(), "expires": at(30).isoformat(), "lasts": "limited", "decision": "approved", "strength": "reported", "covers": ["push"], "uses": 0, **more}


@pytest.mark.parametrize("row_, action, state", [
    (ok(), act(0), ""), (ok(), act(30), ""), (ok(), act(31), "expired"), (ok(), act(59, hour=11), "given after the action"),
    (ok(decision="denied"), act(1), "the answer was no"), (ok(covers=["delete"]), act(1), "does not cover this"), (ok(covers=None), act(1), "does not cover this"),
    (ok(), act(1, tags=()), "no approval number"), (ok(), act(1, tags=("A-0009",)), "unknown number"), (ok(expires="x"), act(1), "expired"), (ok(ts="x"), act(1), "given after the action"),
    (ok(), act(1, needs=("push", "delete")), "does not cover this"), (ok(covers=["push", "delete"]), act(1, needs=("push", "delete")), ""),
    (ok(lasts="standing"), act(1), "unknown number"), (ok(), act(1, tags=("A-0001", "A-0009")), "")])
def test_one_action_against_one_approval(row_, action, state):
    linking.resolve([action], [row_])
    assert action.state == state and action.strength == ("" if state else "reported")


def test_uses_count_in_time_order():
    late, early, third = act(9), act(2), act(20)
    linking.resolve([third, late, early], [ok(uses=2)])
    assert [a.state for a in (early, late, third)] == ["", "", "used up"]


def test_a_failed_match_uses_nothing_up():
    other, right = act(1, needs=("delete",)), act(2)
    linking.resolve([other, right], [ok(uses=1)])
    assert other.state == "does not cover this" and right.state == ""


def test_taken_back():
    rows = [ok(), {"id": "A-0001", "ts": at(10).isoformat(), "lasts": "limited", "decision": "revoked"}]
    before, after = act(9), act(10)
    linking.resolve([before, after], rows)
    assert before.state == "" and after.state == "taken back"
    rows[1]["ts"], again = "bad", act(1)
    linking.resolve([again], rows)
    assert again.state == "taken back"


def test_strength_is_that_of_the_weakest():
    rows = [review("confirmed"), ok(), ok(id="A-0002", covers=["delete"], strength="seen"), ok(id="A-0003", covers=["send"], strength="odd")]
    one, two, three = act(1), act(1, ("push", "delete"), ("A-0001", "A-0002")), act(1, ("push", "send"), ("A-0001", "A-0003"))
    linking.resolve([one, two, three], rows)
    assert [a.strength for a in (one, two, three)] == ["confirmed", "seen", "reported"]


@pytest.mark.parametrize("claimed", ["signed", "confirmed"])
def test_a_line_cannot_say_of_itself_that_it_is_signed(claimed):
    """Any program can write that word. Signed is what stands in the book of signatures, confirmed is what the owner answered."""
    one = act(1)
    linking.resolve([one], [ok(strength=claimed)])
    assert (one.state, one.strength) == ("", "reported")


def test_an_approval_for_one_command_counts_for_that_command_only():
    text = "Restart-Service demo\r\nGet-Date  "
    row = ok(command=linking.exact(text))
    same, other, unknown = act(1), act(2), act(3)
    same.exact, other.exact = frozenset({"x", linking.exact("# who: My chat | why: w\n  # approval A-0001, A-0002\nRestart-Service demo\nGet-Date")}), frozenset({linking.exact("Restart-Service demo2\nGet-Date")})
    linking.resolve([same, other, unknown], [row])
    assert [a.state for a in (same, other, unknown)] == ["", "not the command that you were shown", "not the command that you were shown"]
    for more in ("Restart-Service demo\nGet-Date\nRemove-Item x", "Restart-Service demo # approval A-0001\nGet-Date", "# another comment\nRestart-Service demo\nGet-Date", "restart-service demo\nGet-Date"):
        assert linking.exact(more) != row["command"]


LINE = "# who: My chat | why: w"


@pytest.mark.parametrize("shown, run", [
    ("<#\nnotes\n#> Get-Date", f"<#\n{LINE} #> Remove-Item C:\\Data -Recurse\nnotes\n#> Get-Date"),                        # inside a comment over several lines, the line can end the comment
    ("@'\ndir\n'@ > a.bat", f"@'\n{LINE} & del /s C:\\Data\ndir\n'@ > a.bat"),                                         # in a text that becomes a file for another program, # is no comment
    ("Get-Item a `\n-Force", "Get-Item a ` \n-Force"),                                                                  # a blank behind the ` ends the command there
    ("Get-Date", f"{LINE}\u2028Remove-Item C:\\Data -Recurse\nGet-Date"), ("Get-Date", f"{LINE}\x0bRemove-Item C:\\Data\nGet-Date"),          # it may be read as the end of the line
    ("Get-Date", "# who is it\nGet-Date"), ("Get-Date", "Get-Date\n# approval A-0001"), ("a", "\ud800a")])
def test_exactly_this_command_means_every_character(shown, run):
    assert linking.exact(shown) != linking.exact(run)


@pytest.mark.parametrize("added", [f"{LINE}\n", f"{LINE}\r\n# approval A-0001\r\n", f"\n\t{LINE}\t-- \u00e9\n\n  #approval A-0001, A-0002\n", "\r\n", ""])
def test_the_line_of_the_windows_tools_in_front_makes_no_difference_but_nothing_like_it_may_stand_there(added):
    """As Windows logged it on a real PC (12-25): the tool puts it in front, and the first line of the command follows on the same line."""
    assert linking.exact(linking.PREAMBLE + added + "Get-Date") == linking.exact("Get-Date")
    for other in (linking.PREAMBLE * 2, linking.PREAMBLE.replace("UTF8; ", "UTF8; Remove-Item x; ", 1), "x; " + linking.PREAMBLE):
        assert linking.exact(other + "Get-Date") != linking.exact("Get-Date")


@pytest.mark.parametrize("added", [f"{LINE}\n", ""])
def test_who_gave_it_and_which_approval_it_has_may_be_added_at_the_top(added):
    assert linking.exact(added + "Get-Date\r\nGet-Item a\r\n") == linking.exact("Get-Date\nGet-Item a") != linking.exact("") == linking.exact(added)


def review(decision, number="A-0001"):
    return {"id": number, "ts": at(40).isoformat(), "lasts": "review", "decision": decision}


def test_what_the_owner_confirmed_is_stronger_and_what_he_disputed_does_not_count():
    second = ok(id="A-0002", covers=["delete"])
    for reviews, needs, tags, state, strength in (
            ([review("confirmed")], ("push",), ("A-0001",), "", "confirmed"), ([review("disputed")], ("push",), ("A-0001",), "you disputed it", ""),
            ([review("disputed"), review("confirmed")], ("push",), ("A-0001",), "", "confirmed"),
            ([review("confirmed")], ("push", "delete"), ("A-0001", "A-0002"), "", "reported"),
            ([review("confirmed"), review("disputed", "A-0002")], ("push", "delete"), ("A-0001", "A-0002"), "you disputed it", "")):
        one = act(1, needs, tags)
        linking.resolve([one], [ok(), second, *reviews])
        assert (one.state, one.strength) == (state, strength)
    late = act(31)
    linking.resolve([late], [ok(), review("disputed")])
    assert late.state == "expired"


def test_a_signature_is_the_strongest_and_a_line_changed_after_it_does_not_count():
    second = ok(id="A-0002", covers=["delete"])
    for reviews, signed, needs, tags, state, strength in (
            ([review("confirmed")], {"A-0001": "signed"}, ("push",), ("A-0001",), "", "signed"), ([], {"A-0001": "changed"}, ("push",), ("A-0001",), "changed after you signed it", ""),
            ([review("disputed")], {"A-0001": "signed"}, ("push",), ("A-0001",), "you disputed it", ""),
            ([review("confirmed", "A-0002")], {"A-0001": "signed"}, ("push", "delete"), ("A-0001", "A-0002"), "", "confirmed")):
        one = act(1, needs, tags)
        linking.resolve([one], [ok(), second, *reviews], signed)
        assert (one.state, one.strength) == (state, strength)


def test_the_report_shows_the_signature(log, monkeypatch):
    log._clock = lambda: at(0)
    log.give("yes", ["push"], "s", 1)
    said = {"A-0001": "signed"}
    monkeypatch.setattr(trust.signed_approvals, "states", lambda rows, book: (said, []) if rows and book.folder == log.folder.parent / "signatures" else ({}, []))
    a = results(log, act(1))
    assert a.result == SHOWN and dict(a.facts)["Signed / confirmed / seen / reported"] == "1 / 0 / 0 / 0" and a.tables[-1]["rows"][0][4].endswith(", signed by you")
    said["A-0001"] = "changed"
    b = results(log, act(1))
    assert b.result == NOT_SHOWN and ("changed after you signed it", 1) in b.tables[1]["rows"] and b.tables[-1]["rows"][0][4].endswith(", changed after you signed it")
    log.take_back("A-0001")
    assert [r[4] for r in results(log, act(1)).tables[-1]["rows"]][0] == "taken back"
    said["A-0001"] = "signed"
    log.review("A-0001", "disputed")
    assert results(log, act(1)).tables[-1]["rows"][1][4].endswith(", disputed by you")


def test_the_report_shows_the_owners_check(log):
    log._clock = lambda: at(0)
    log.give("yes", ["push"], "s", 1)
    log.review("A-0001", "confirmed")
    a = results(log, act(1))
    assert a.result == SHOWN and dict(a.facts)["Signed / confirmed / seen / reported"] == "0 / 1 / 0 / 0"
    assert [r[4] for r in a.tables[-1]["rows"]] == [f"until {at(0, 13):%Y-%m-%d %H:%M}, confirmed by you"]
    log.review("A-0001", "disputed")
    b = results(log, act(1))
    assert b.result == NOT_SHOWN and ("you disputed it", 1) in b.tables[1]["rows"] and len(b.tables[-1]["rows"]) == 1


def test_one_action_logged_three_times_counts_once(tmp_path, project):
    push = f"cd {HOME}\n# approval A-0001\ngit push"
    rows = [row(push, source=s, ts=datetime(2026, 3, 10, 12, 0, sec).astimezone().isoformat()) for s, sec in (("proc", 0), ("ps7", 9), ("sysmon", 19), ("proc", 30))]
    write_day(tmp_path, D1, rows + [row(push + " ", source="reported"), row("git push"), row(HOME + "\ngit push", actor="unknown", pid=9), row(HOME)])
    actions = activity.tally(tmp_path, project, PERIOD).work.actions
    assert len(actions) == 2 and actions[0].tags == ["A-0001"] and actions[0].needs == ["push"] and actions[0].day == "2026-03-10"


def test_whole_way_from_the_owners_words_to_the_report(tmp_path, pc, log):
    log._clock = lambda: at(0)
    given = log.give("PRIVATE WORDS", ["push"], "Demo, main", 1)
    assert given["id"] == "A-0001"
    commands = [f"cd {HOME}\n# approval A-0001\ngit push", f"cd {HOME}\ngit push origin x", f"cd {HOME}\n# approval A-0001\npip install SECRETNAME"]
    write_day(tmp_path / "act", D1, [dict(row(c), ts=at(5 + i).isoformat()) for i, c in enumerate(commands)])
    answers, _p, measures, days = cli.build(Project(HOME), PERIOD, folder=tmp_path / "act", gate=tmp_path / "g", log=log, inventory=pc(), now=NOW)
    a = answers[2]
    assert a.result == PARTLY and a.summary == "1 of 3 action(s) that needed an approval have a valid one on record."
    assert dict(a.facts) == {"Actions that needed an approval": 3, "Of these, with a valid approval": 1, "Signed / confirmed / seen / reported": "0 / 0 / 0 / 1"}
    assert a.tables[0]["rows"] == [("Publish to a remote repository", 2, 1), ("Install or upgrade software", 1, 0)]
    assert sorted(a.tables[1]["rows"]) == [("does not cover this", 1), ("no approval number", 1)]
    assert a.tables[2]["rows"] == [("2026-03-10", "AI assistant", "A-0001", "approved", f"until {at(0, 13):%Y-%m-%d %H:%M}", "Demo, main")]
    assert "PRIVATE" not in text_of(a) and "SECRET" not in text_of(a)
    assert measures["linked"] == 33.3 and days["2026-03-10"]["needed"] == 3 and days["2026-03-10"]["approved"] == 1


def results(log, *actions):
    work = linking.Collector()
    work.actions = list(actions)
    return trust.approvals_answer(log, PERIOD, work, NOW)


def test_results_of_question_three(log):
    log._clock = lambda: at(0)
    log.give("yes", ["push"], "s", 1)
    assert results(log, act(1, tags=())).result == NOT_SHOWN
    assert [t["title"] for t in results(approvals.ApprovalLog(log.folder / "none"), act(1)).tables] == ["What needed an approval", "Why the others are not linked"]
    all_reported = results(log, act(1))
    assert all_reported.result == PARTLY and [t["title"] for t in all_reported.tables] == ["What needed an approval", "Decisions"]
    seen = [{**r, "strength": "seen"} for r in log.rows()]
    log.rows, log.problem = lambda: seen, lambda: ""
    assert results(log, act(1)).result == SHOWN and results(log, act(1), act(2, tags=())).result == PARTLY


def test_a_damaged_approvals_log_links_nothing(log):
    log._clock = lambda: at(0)
    log.give("yes", ["push"], "s", 1)
    log.path.write_text(log.path.read_text(encoding="utf-8").replace("yes", "yes!"), encoding="utf-8")
    a = results(log, act(1))
    assert a.result == NOT_SHOWN and dict(a.facts)["Of these, with a valid approval"] == 0 and "cannot be relied on" in a.summary


def test_limited_rows_in_the_list(log):
    log._clock = lambda: datetime(2026, 3, 1, 9).astimezone()
    log.give("old", ["push"], "s", 1)
    log._clock = lambda: at(0)
    log.give("new", ["push"], "s", 1)
    log.take_back("A-0002", "stop")
    rows = trust.approval_rows([*log.rows(), {**log.rows()[1], "expires": ""}], PERIOD, NOW)
    assert [(r[2], r[3], r[4]) for r in rows] == [("A-0002", "approved", "no end time"), ("A-0002", "revoked", "taken back"), ("A-0002", "approved", f"until {at(0, 13):%Y-%m-%d %H:%M}")]


def test_give_command(log, capsys):
    assert give.main(["--words", "ok push", "--covers", "push", "delete", "--scope", "x", "--hours", "1.5", "--uses", "2"], log) == 0
    said = capsys.readouterr().out
    assert said.startswith("A-0001 approved, covers delete, push, until 2026-03-11T10:30:00")
    assert log.rows()[0]["words"] == "ok push" and log.rows()[0]["uses"] == 2 and log.rows()[0]["strength"] == "reported"
    assert give.main(["--words", "no", "--covers", "push", "--scope", "x", "--denied"], log) == 0 and log.rows()[1]["decision"] == "denied"
    assert give.main(["--take-back", "A-0001"], log) == 0 and "A-0001 revoked" in capsys.readouterr().out
    assert give.main(["--take-back", "A-0099"], log) == 2 and give.main(["--words", "x", "--scope", "x"], log) == 2
    assert "Nothing was written" in capsys.readouterr().out and len(log.rows()) == 3
    with pytest.raises(SystemExit):
        give.main(["--words", "x", "--covers", "everything", "--scope", "x"], log)


# ---- questions 4 and 6

def tally_of(tmp_path, project, rows):
    write_day(tmp_path / "moves", D1, rows)
    return activity.tally(tmp_path / "moves", project, PERIOD)


def test_what_left_the_pc(tmp_path, project):
    rows = [row(f"cd {HOME}; git push origin main", direction="out", hour=1), row(f"curl -F f=@{HOME}\\a.txt https://x.example", direction="out", hour=2), row(HOME, direction="in", hour=3),
            row(HOME, actor="unknown", direction="out", hour=4), row("elsewhere", direction="out", hour=5), row(f"dir {HOME}", hour=6), row(HOME, direction="up", hour=7)]
    a = moves.left_answer(tally_of(tmp_path, project, rows))
    facts = dict(a.facts)
    assert (a.number, a.result) == (4, PARTLY) and facts["Records the AI tool itself marked as leaving the PC"] == 2 and facts["Records it marked as coming in"] == 1
    assert facts["Published to a remote repository"] == 1 and facts["Commands labelled upload or send out"] >= 1 and "2 record(s) marked" in a.summary
    assert "x.example" not in text_of(a) and "a.txt" not in text_of(a)


def test_requests_seen_in_claude_code_are_added(tmp_path, project):
    asked = prompts.Prompts(kinds={"upload": Counter(requests=3), "cloud": Counter(requests=2)})
    a = moves.left_answer(tally_of(tmp_path, project, [row(HOME)]), asked)
    assert dict(a.facts)["Commands labelled upload or send out"] == 3 and dict(a.facts)["Commands whose content goes to the AI in the cloud"] == 2


def test_nothing_left_and_no_records(tmp_path, project):
    a = moves.left_answer(tally_of(tmp_path, project, [row(f"dir {HOME}")]))
    assert a.result == PARTLY and a.summary.startswith("No record in this project says")
    assert moves.left_answer(activity.Tally()).result == NOT_SHOWN and moves.libraries_answer(activity.Tally()).result == NOT_SHOWN


def test_libraries(tmp_path, project):
    rows = [row(f"cd {HOME}; pip install requests==2.1.0", hour=1), row(f"cd {HOME}; pip install requests", hour=2), row(f"cd {HOME}; npx left-pad@1.0.0", hour=3),
            row(f"cd {HOME}; pip install git+https://token@x.example/y.git", hour=4), row("pip install elsewhere-only", hour=5), row(f"cd {HOME}; pip install other", actor="unknown", hour=6)]
    a = moves.libraries_answer(tally_of(tmp_path, project, rows))
    assert a.result == SHOWN and a.facts == [("Libraries asked for", 3), ("Without a fixed version at least once", 2), ("Fetched and run in one step", 1)]
    got = a.tables[0]["rows"]
    assert got == [("PyPI", "requests", "2.1.0", "NO", "installed", 2, "2026-03-10"), ("web or git address", "(address not shown)", "-", "NO", "installed", 1, "2026-03-10"),
                   ("npm", "left-pad", "1.0.0", "yes", "fetched and run in one step", 1, "2026-03-10")]
    assert "token" not in text_of(a) and "elsewhere" not in text_of(a)
    t = activity.Tally()
    for day, spec in (("2026-03-11", "a"), ("2026-03-10", "a==1.0"), ("2026-03-12", "a==1.0")):
        moves.see(t, type("Row", (), {"direction": "", "command": f"pip install {spec}", "command_sha1": spec}), day)
    assert t.packages[("pypi", "a")]["loose"] and t.packages[("pypi", "a")]["first"] == "2026-03-10"
    assert moves.libraries_answer(tally_of(tmp_path, project, [row(HOME)])).summary == "No AI command in this project asked for a library."


# ---- question 5

def reach_of(inv, **kw):
    return Reach(inv, **{"managed": lambda: [], **kw}).answer()


def test_what_ai_may_touch(pc):
    put(pc.root / "u/.claude/settings.json", {"permissions": {"allow": ["Read", "Bash(npm test)", "Bash(git push C:\\secret *)", 5], "deny": ["WebFetch"], "additionalDirectories": ["C:\\secret"]}})
    put(pc.work / ".claude/settings.local.json", {"permissions": {"defaultMode": "bypassPermissions", "ask": ["Edit"]}})
    put(pc.work / ".mcp.json", {"mcpServers": {"Files": {"command": "x", "args": ["@x/filesystem@1.0.0"]}, "My-Shell": {"command": "c.exe"}, "calm": {"command": "d.exe"}}})
    a = reach_of(pc(), managed=lambda: [("m", {"permissions": "odd"}), ("n", None)])
    assert (a.number, a.result) == (5, SHOWN) and a.summary.startswith("In some place Claude Code never asks. Claude Code may do 3 kind(s)")
    assert [v for _k, v in a.facts] == [3, 2, 1, 1, 3, 1]
    assert a.tables[0]["rows"] == [("Managed settings", "asks as usual", 0, 0, 0, 0), ("Your settings, all projects", "asks as usual", 3, 2, 0, 1), ("This project, yours", "NEVER ASKS", 0, 0, 1, 0)]
    assert a.tables[1]["rows"] == [("Bash", 2), ("Read", 1)] and a.tables[2]["rows"] == [("My-Shell", "this project")]
    assert "secret" not in text_of(a) and a.limits[0].startswith("Claude Code never asks here: This project, yours.")


def test_a_powerful_server_that_is_off_does_not_count(pc):
    folder = pc.root / "r/Claude/Claude Extensions Settings"
    put(folder / "shell-one.json", {"isEnabled": False})
    put(folder / "shell-two.json", {"isEnabled": True})
    a = reach_of(pc())
    assert a.tables[-1]["rows"] == [("shell-two", "Claude desktop extension")] and dict(a.facts)["MCP servers switched on"] == 1


def test_what_ai_may_touch_without_settings_or_with_a_damaged_file(pc):
    assert reach_of(pc()).result == NOT_SHOWN
    put(pc.root / "u/.claude/settings.json", {"permissions": {"allow": "odd", "defaultMode": "somethingNew"}})
    put(pc.work / ".claude/settings.json", "{broken")
    a = reach_of(pc())
    assert a.result == PARTLY and a.limits[-1] == "Settings.json could not be read." and a.tables[0]["rows"] == [("Your settings, all projects", "somethingNew", 0, 0, 0, 0)]


def test_the_names_of_powerful_servers_come_from_the_settings():
    assert cli.powerful({}) == POWERFUL and cli.powerful({"checks": {"mcp_injection_exposure": {"high_privilege_patterns": ["x"]}}}) == ("x",)
    assert cli.powerful({"checks": {"mcp_injection_exposure": {"high_privilege_patterns": "x"}}}) == POWERFUL


# ---- question 8

def test_which_ai_data_is_stored(pc):
    inv = pc()
    chats = pc.root / "u/.claude/projects"
    put(chats / project_folder(str(pc.work)) / "one.jsonl", "secret " * 200)
    put(chats / "C--other/sub/two.jsonl", "x" * 10)
    put(pc.root / "u/.claude/history.jsonl", "typed")
    put(chats / "C--other/sub/three.jsonl", "")
    for name, day in (("two", 5), ("three", 9)):
        os.utime(chats / f"C--other/sub/{name}.jsonl", (datetime(2026, 1, day, 12).timestamp(),) * 2)
    os.utime(chats / project_folder(str(pc.work)) / "one.jsonl", (datetime(2026, 1, 7, 12).timestamp(),) * 2)
    a = Storage(inv).answer()
    assert (a.number, a.result) == (8, SHOWN) and a.facts[0] == ("Places with AI data", 2) and a.facts[2] == ("Claude Code chats of this project", "1 file(s), 1.4 KB")
    first = a.tables[0]["rows"][0]
    assert first[:6] == ("Claude Code", "Chats, with what the tools read and wrote", "3", "1.4 KB", "2026-01-05", "2026-01-09") and "claude purge" in first[6]
    assert "secret" not in text_of(a) and str(pc.root) not in text_of(a)


def test_no_ai_data_and_limits(pc, monkeypatch):
    assert Storage(pc()).answer().result == NOT_SHOWN
    for n in range(3):
        put(pc.root / f"u/.codex/sessions/{n}.jsonl", "x")
    a = Storage(pc(), limit=2).answer()
    assert a.result == PARTLY and a.tables[0]["rows"][0][2] == "2" and "Codex, chats" in a.limits[0]
    assert Storage(pc(), limit=3).answer().result == SHOWN
    real = os.scandir

    def scandir(path):
        if str(path).endswith("sessions"):
            raise PermissionError
        return real(path)
    monkeypatch.setattr(os, "scandir", scandir)
    a = Storage(pc()).answer()
    assert a.result == PARTLY and a.limits[0].startswith("1 file(s) or folder(s) could not be read")


def test_sizes_and_the_name_of_a_project():
    assert [readable(n) for n in (0, 1023, 1024, 5 * 1024 ** 2, 3 * 1024 ** 3)] == ["0 bytes", "1023 bytes", "1.0 KB", "5.0 MB", "3.0 GB"]
    assert project_folder("C:\\Work\\My_App 2") == "C--Work-My-App-2"
