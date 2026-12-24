"""What Shield may clear by itself: only with evidence that the command did not write, and never when anything is in doubt. All rows and files are invented."""
import importlib.util
import json
import os
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

import ai_proof
import review

ROOT = Path(__file__).resolve().parent.parent
DAY = "ai-activity-2026-01-05.jsonl"
T0 = datetime(2026, 1, 5, 10, 0, tzinfo=timezone(timedelta(hours=-5)))
EXT = "ant.dir.maker.tool-mcp"
at = lambda seconds: (T0 + timedelta(seconds=seconds)).isoformat()


def row(n, seconds, **more):
    return {"record_id": f"r{n}", "ts": at(seconds), "source": "ps7", "tool_type": "PowerShell 7", "actor": "someone", "command": f"command {n}", "command_sha1": f"{n:040x}", **more}


@pytest.fixture
def pc(tmp_path):
    """A folder with day files and a way to ask for the proof of a finding over some rows."""
    box = NS(folder=tmp_path / "ai", home=tmp_path / "home", env={"USERPROFILE": str(tmp_path / "home"), "APPDATA": str(tmp_path / "home" / "Roaming")}, config={}, today=date(2026, 1, 6), changed=ai_proof.last_change)
    box.folder.mkdir()
    (box.home / "Roaming" / "Claude").mkdir(parents=True)

    def store(rows, **state):
        (box.folder / DAY).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        said = {"processes": "pwsh|powershell|cmd|wsl|certutil|bitsadmin", "processes_since": at(-9999), **state}
        (box.folder / "state.json").write_text(json.dumps({"proc": {k: v for k, v in said.items() if v is not None}}), encoding="utf-8")

    def prove(sid, *rows, severity="medium"):
        finding = NS(signature_id=sid, severity=severity, refs=tuple({"file": DAY, "line": n, "ts": r["ts"], "source": r["source"], "record_id": r["record_id"]} for n, r in enumerate(rows, 1)))
        return ai_proof.Prover(box.folder, [DAY], box.config, {(DAY, n): r for n, r in enumerate(rows, 1)}, box.env, box.today, box.changed)(finding)
    box.store, box.prove = store, prove
    return box


# ---- S09: only read

def test_a_settings_file_that_was_not_changed_since_was_only_read(pc):
    times = {}
    pc.changed = lambda path: times.get(path)
    for command, path in ((r'Get-Content "C:\w\.mcp.json" -Raw', r"C:\w\.mcp.json"), (r'$p="C:\my work"; Get-Content "$p\.mcp.json"; $a > 3', r"C:\my work\.mcp.json"),
                          (r"type C:\w\mcp.json > out.txt", r"C:\w\mcp.json"), (r"$d='C:\w'; $p=\"$d\sub\"; cat \"${p}\.mcp.json\"".replace('\\"', '"'), r"C:\w\sub\.mcp.json"),
                          ("Get-Content $env:APPDATA/Claude/claude_desktop_config.json", pc.env["APPDATA"] + "/Claude/claude_desktop_config.json"),
                          ("cat %USERPROFILE%/.gemini/settings.json", pc.env["USERPROFILE"] + "/.gemini/settings.json"), ("cat ~/.codex/config.toml", pc.env["USERPROFILE"] + "/.codex/config.toml"),
                          ("cat $HOME/.claude.json", pc.env["USERPROFILE"] + "/.claude.json")):
        r = row(1, 0, command=command)
        times.clear()
        times[path] = T0.timestamp() - 3600
        assert "it only read" in pc.prove("S09", r) and Path(path.replace("\\", "/")).name in pc.prove("S09", r), command
        for later in (T0.timestamp() - 5, T0.timestamp() + 1, None):                             # changed then or later, or gone
            times[path] = later
            assert pc.prove("S09", r) == "", (command, later)


def test_a_path_that_is_not_sure_is_no_proof(pc):
    pc.changed = lambda path: T0.timestamp() - 3600
    for command in ("Set-Content .mcp.json $x", r'Set-Content "$dir\.mcp.json" $x', r"$p='C:\a'; $p='C:\b'; Get-Content $p\.mcp.json", r"$p=Get-It; Get-Content $p\.mcp.json", r"$p='C:\a'; $p+='x'; cat $p\.mcp.json",
                    r"Get-Content C:\w\.mcp.json; Set-Content $q\.mcp.json 1", r"Copy-Item C:\w\.mcp.json.bak x", r"Get-Content %NOWHERE%\.mcp.json", r"Join-Path $p '.mcp.json'", r"Set-Content C:\*\.mcp.json 1", "nothing here",
                    r"$p='$q'; $q='$p'; cat $p\.mcp.json"):
        assert pc.prove("S09", row(1, 0, command=command)) == "", command
    good = r"Get-Content C:\w\.mcp.json"
    assert pc.prove("S09", row(1, 0, command=good)) and pc.prove("S09", row(1, 0, command=good, truncated=1)) == ""        # the end of the command is not known
    assert pc.prove("S09", row(1, 0, command=good), severity="high") == ""


def test_a_home_that_the_command_set_itself_is_that_one(pc):
    asked = []
    pc.changed = lambda path: asked.append(path) or T0.timestamp() - 3600
    assert pc.prove("S09", row(1, 0, command=r"$home='C:\w'; cat $home\.mcp.json")) and asked == [r"C:\w\.mcp.json"]


def test_every_file_in_the_command_counts(pc):
    times = {r"C:\a\.mcp.json": T0.timestamp() - 3600, r"C:\b\.claude.json": T0.timestamp() - 3600}
    pc.changed = times.get
    r = row(1, 0, command=r"cat C:\a\.mcp.json, C:\b\.claude.json, C:\a\.mcp.json")
    assert pc.prove("S09", r) == "it only read .claude.json and .mcp.json: the file was not changed since"
    times[r"C:\b\.claude.json"] = T0.timestamp()
    assert pc.prove("S09", r) == ""


def test_a_time_that_was_set_back_does_not_help(tmp_path):
    file = tmp_path / "a.json"
    file.write_text("{}", encoding="utf-8")
    now = file.stat().st_mtime
    os.utime(file, (now - 90000, now - 90000))
    assert file.stat().st_mtime < now - 80000 and ai_proof.last_change(file) > now - 60
    assert ai_proof.last_change(tmp_path / "none") is None


# ---- S01: a switch that was accepted

def flip(word="Enabled", ident=EXT, seconds=0, **more):
    return row(1, seconds, **{"source": "mcpstate", "record_id": f"mcpstate:{ident}:{at(seconds)}", "command": f"Status: {word}", **more})


def test_switching_an_accepted_extension_is_expected(pc, tmp_path):
    risks = tmp_path / "risks.json"
    pc.config = {"checks": {"mcp_injection_exposure": {"accepted_risks_file": str(risks)}}}
    write = lambda ident=EXT, until="2026-03-17", check="mcp_injection_exposure": risks.write_text(json.dumps({"accepted": [
        {"check": check, "finding": f"Claude Desktop extension '{ident}' is ENABLED (high-privilege: 'x')", "expires": until}]}), encoding="utf-8")
    assert pc.prove("S01", flip()) == ""                                                           # no list
    write()
    assert pc.prove("S01", flip()) == "you accepted tool-mcp until 2026-03-17, so switching it on or off is expected" == pc.prove("S01", flip("Disabled"))
    for other in (flip(ident="ant.dir.other"), flip(ident=EXT + "2"), flip("Removed (settings file gone)"), flip("Enabled (first check)"), flip(source="chromestate", record_id=f"chromestate:{EXT}:{at(0)}"), flip(record_id="odd")):
        assert pc.prove("S01", other) == ""
    for until in ("2026-01-05", "2026-01-04"):                                                    # over today, or over then
        write(until=until)
        assert pc.prove("S01", flip()) == ""
    write(ident=EXT + "-2")
    assert pc.prove("S01", flip()) == ""                                                           # another one with a longer name
    write(check="another_check")
    assert pc.prove("S01", flip()) == ""
    risks.write_text("{", encoding="utf-8")
    assert pc.prove("S01", flip()) == ""


# ---- S19: the first tool was never started

def start(n, seconds, name):
    return row(n, seconds, source="proc", tool_type=name)


def test_a_tool_that_was_only_mentioned_is_no_second_try(pc):
    first, then = row(1, 0, command="print('certutil -urlcache')"), row(2, 60, command="print('bitsadmin /transfer')")
    around = [start(3, -100, "cmd.exe"), start(4, 300, "cmd.exe")]
    pc.store([first, then, *around])
    assert pc.prove("S19", first, then) == "certutil.exe was not started at that time, its name was only text"
    for seconds in (-9, 0, 30, 69):
        pc.store([first, then, *around, start(5, seconds, "CertUtil.exe")])
        assert pc.prove("S19", first, then) == "", seconds
    pc.store([first, then, *around, start(5, 200, "certutil.exe")])                              # another time
    assert pc.prove("S19", first, then)
    for rows in ([around[0]], [around[1]], []):                                                      # the record does not cover the time
        pc.store([first, then, *rows])
        assert pc.prove("S19", first, then) == ""


def test_the_record_must_say_that_it_stores_this_tool_and_lost_nothing(pc):
    first, then = row(1, 0, command="certutil -urlcache"), row(2, 60, command="bitsadmin /transfer")
    rows = [first, then, start(3, -100, "cmd.exe"), start(4, 300, "cmd.exe")]
    for state, proved in (({}, True), ({"processes": "pwsh|cmd"}, False), ({"processes": None}, False), ({"processes_since": at(-5)}, False), ({"processes_since": at(-20)}, True), ({"processes_since": None}, False),
                          ({"lost_at": at(500)}, False), ({"lost_at": at(-500)}, True)):
        pc.store(rows, **state)
        assert bool(pc.prove("S19", first, then)) is proved, state
    (pc.folder / "state.json").write_text("{", encoding="utf-8")
    assert pc.prove("S19", first, then) == ""


def test_a_command_that_makes_a_copy_is_looked_at_by_the_owner(pc):
    then = row(2, 60, command="bitsadmin /transfer")
    for command in ("copy certutil.exe x.exe; x -urlcache", "Copy-Item certutil.exe x.exe", "cp certutil x", "mv certutil x", "ren certutil.exe x.exe", "Rename-Item certutil.exe x", "New-Item -ItemType HardLink certutil", "shutil.move('certutil')"):
        first = row(1, 0, command=command)
        pc.store([first, then, start(3, -100, "cmd.exe"), start(4, 300, "cmd.exe")])
        assert pc.prove("S19", first, then) == "", command
        assert pc.prove("S19", row(1, 0), {**then, "command": command}) == ""


# ---- S02: nothing to write

def test_a_silent_log_is_explained_when_the_program_was_not_started(pc):
    before, after = row(1, 0, source="ps5"), row(2, 9000, source="ps5")
    pc.store([before, after, start(3, 100, "cmd.exe"), start(4, 200, "pwsh.exe")])
    assert "no Windows PowerShell was started" in pc.prove("S02", before, after)
    pc.store([before, after, start(3, 100, "cmd.exe"), start(4, 200, "PowerShell.exe")])          # it was started and wrote nothing: that is the case to look at
    assert pc.prove("S02", before, after) == ""
    pc.store([before, after, start(3, -100, "cmd.exe"), start(4, 9100, "powershell.exe")])
    assert pc.prove("S02", before, after) == ""                                                   # no record of that time at all
    good = [before, after, start(3, 100, "cmd.exe")]
    for state, proved in (({}, True), ({"processes": "cmd"}, False), ({"lost_at": at(1)}, False), ({"lost_at": at(-1)}, True), ({"processes": None}, False)):
        pc.store(good, **state)
        assert bool(pc.prove("S02", before, after)) is proved, state
    pc.store(good)
    assert pc.prove("S02", {**before, "source": "proc"}, after) == "" and pc.prove("S02", before) == ""


# ---- in general

def test_no_proof_for_other_rules_missing_rows_or_odd_times(pc):
    r = row(1, 0, command=r"cat C:\w\.mcp.json")
    pc.changed = lambda path: 0.0
    assert pc.prove("S09", r) and pc.prove("S18", r) == "" and pc.prove("S09") == ""
    finding = NS(signature_id="S09", severity="medium", refs=({"file": DAY, "line": 1, "ts": at(0)},))
    assert ai_proof.Prover(pc.folder, [DAY], {}, {}, pc.env)(finding) == ""
    odd = NS(signature_id="S09", severity="medium", refs=({"file": DAY, "line": 1, "ts": "yesterday"},))
    assert ai_proof.Prover(pc.folder, [DAY], {}, {(DAY, 1): r}, pc.env)(odd) == ""


def test_damaged_lines_do_not_stop_the_reading(tmp_path):
    (tmp_path / DAY).write_text('{"proc"\n{"source": "proc"}\n["proc"]\n{"source": "proc", "ts": "2026-01-05T10:00:00", "tool_type": "a.exe"}\n{"source": "ps7", "tool_type": "proc", "ts": "%s"}\n%s\n%s\n'
                                % (at(0), json.dumps(start(1, 5, "B.exe")), json.dumps(start(2, 1, "c.exe"))), encoding="utf-8")
    assert ai_proof.program_starts(tmp_path, ["none.jsonl", DAY]) == [(T0 + timedelta(seconds=1), "c.exe"), (T0 + timedelta(seconds=5), "b.exe")]


def test_the_whole_way_the_card_is_green_and_says_why_until_the_file_changes(tmp_path):
    spec = importlib.util.spec_from_file_location("check_ai_sanity_proof", ROOT / "checks" / "check_ai_sanity.py")
    ck = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ck)
    ck.KNOWN = tmp_path / "known.json"
    folder, file = tmp_path / "ai", tmp_path / "project" / ".mcp.json"
    folder.mkdir()
    file.parent.mkdir()
    file.write_text("{}", encoding="utf-8")
    soon = datetime.now(timezone.utc) + timedelta(hours=1)                                       # the command came after the last change
    say = lambda n, **more: {**row(n, 0), "ts": (soon + timedelta(seconds=n)).isoformat(), **more}
    rows = [say(1), say(2, source="proc", tool_type="cmd.exe"), say(3, source="ps5"), say(4, source="sysmon"), say(5, source="mcpstate", command="Status: Enabled (first check)"), say(6, source="chromestate", command="Status: Enabled (first check)"),
            say(7, command=f'Get-Content "{file}" -Raw; $x > 3'), say(8, command=f'Get-Content "{file}" -Raw; $x > 3')]
    (folder / DAY).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    config = {"checks": {"ai_sanity": {"activity_dir": str(folder), "allowlist_file": str(tmp_path / "allow.txt")}}}
    r = ck.run(config)
    assert r.status == "PASS" and "cleared by Shield, because it has the proof (2):" in r.details
    assert "      S09: it only read .mcp.json: the file was not changed since (x2)" in r.details and ck.review_items(config) == [] and ck.review_label() == ""
    reads, real = [], review.stored_rows
    ck.review.stored_rows = lambda *a: reads.append(1) or real(*a)
    try:
        ck.run(config)
        assert not reads                                                                           # nothing new in the log: it is not read again
        (folder / DAY).write_text("".join(json.dumps(r) + "\n" for r in [*rows, say(9, command=f'Get-Content "{file}"; $y > 4')]), encoding="utf-8")
        assert "cleared by Shield, because it has the proof (3):" in ck.run(config).details and len(reads) == 1
    finally:
        ck.review.stored_rows = real
    os.utime(file, (soon.timestamp() + 60,) * 2)                                                  # written later: the proof is gone, also without a new row
    r = ck.run(config)
    assert r.status == "WARN" and "3 finding(s)" in r.message and not any("cleared by" in d for d in r.details) and len(ck.review_items(config)) == 3
    for n in ck.review_items(config):
        assert not n.why_not
    assert review.load_known(ck.KNOWN) == {}
