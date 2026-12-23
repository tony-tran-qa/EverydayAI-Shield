"""Tests for Phase 3 (SysmonSource, CompositeSource) and Phase 5 (Quarantine) of download_guard. Pure logic: the event log program and the
clock are fakes; the quarantine tests move real files, but only inside pytest's temp folder."""
import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import download_guard as dg                                         # noqa: E402
from download_guard import model, responders as resp, sources as src, store as st    # noqa: E402

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
NOW = 2_000_000_000.0


def event_xml(rid, target, image=r"C:\Program Files\Browser\browser.exe", contents="[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://ref.example/page?x=1\r\n"
              "HostUrl=https://dl.example/a.exe?token=SECRET", event_id=15):
    return (f"<Event xmlns='{NS}'><System><EventID>{event_id}</EventID><EventRecordID>{rid}</EventRecordID></System><EventData>"
            f"<Data Name='Image'>{image}</Data><Data Name='TargetFilename'>{target}</Data><Data Name='Contents'>{contents}</Data></EventData></Event>")


class Runner:
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, argv, timeout):
        self.calls.append((argv, timeout))
        return self.answers.pop(0) if self.answers else (0, "")


class Stat:
    def __init__(self, table):
        self.table = table

    def __call__(self, path):
        if path not in self.table:
            raise FileNotFoundError(path)
        size, mtime = self.table[path]
        return os.stat_result((0o100644, 0, 0, 1, 0, 0, size, 0, 0, 0)) if False else type("S", (), {"st_size": size, "st_mtime_ns": int(mtime * 1e9)})()


def make_source(runner, folders=(), table=None, **kw):
    kw.setdefault("clock", lambda: NOW)
    return src.SysmonSource(runner, folders=folders, stat=Stat(table or {}), **kw)


# ---- the query and the parser ------------------------------------------------------------------------------------------------

def test_first_query_looks_back_by_time_and_later_ones_ask_only_for_newer_record_numbers():
    first = src.wevtutil_argv(0, 60, 200)
    assert first[:3] == [src.wevtutil_path(), "qe", "Microsoft-Windows-Sysmon/Operational"] and "/c:200" in first and "/rd:false" in first and "/f:xml" in first
    assert first[3] == "/q:*[System[(EventID=15) and TimeCreated[timediff(@SystemTime)<=3600000]]]"
    assert src.wevtutil_argv(41, 60, 7)[3] == "/q:*[System[(EventID=15) and EventRecordID>41]]" and "/c:7" in src.wevtutil_argv(41, 60, 7)


def test_parse_events_reads_the_record_number_and_named_data_in_order_and_survives_bad_input():
    events, err = src.parse_events(event_xml(5, r"C:\a\b.exe:Zone.Identifier") + "\n" + event_xml(6, r"C:\a\c.exe:Zone.Identifier"))
    assert err == "" and [e["id"] for e in events] == [5, 6] and events[0]["data"]["TargetFilename"] == r"C:\a\b.exe:Zone.Identifier"
    assert src.parse_events("")[0] == [] and src.parse_events("")[1] == ""
    assert src.parse_events("<Event><oops")[1] == "the answer could not be read"
    assert src.parse_events("x" * (src.MAX_OUTPUT_CHARS + 1)) == ([], "the answer was larger than the limit")
    assert src.parse_events(f"<Event xmlns='{NS}'><System><EventRecordID>abc</EventRecordID></System></Event>")[0] == []     # no usable number: skipped


def test_zone_text_is_read_as_key_value_lines_and_ignores_the_rest():
    assert src.parse_zone_text("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://a/b=c\r\n=x\r\nnoise") == {"ZoneId": "3", "HostUrl": "https://a/b=c"}
    assert src.parse_zone_text(None) == {}


# ---- SysmonSource.poll -------------------------------------------------------------------------------------------------------

def test_a_settled_web_marked_file_comes_out_with_the_writer_and_the_address_without_its_query(tmp_path):
    f = str(tmp_path / "dl" / "a.exe")
    runner = Runner((0, event_xml(10, f + ":Zone.Identifier")))
    s = make_source(runner, [str(tmp_path / "dl")], {f: (1234, NOW - 100)})
    [e] = s.poll()
    assert (e.path, e.size, e.mtime_ns) == (f, 1234, int((NOW - 100) * 1e9))
    assert e.facts == {"writer": "browser.exe", "sysmon_writer_image": r"C:\Program Files\Browser\browser.exe", "sysmon_zone_id": 3,
                       "sysmon_host_url": "https://dl.example/a.exe", "sysmon_referrer_url": "https://ref.example/page"}
    assert s.problem == "" and s.problems() == [] and s.last_record == 10
    assert s.poll() == []                                                  # handed out once
    assert runner.calls[1][0][3] == "/q:*[System[(EventID=15) and EventRecordID>10]]" and runner.calls[0][1] == 20.0


def test_streams_that_are_not_the_web_mark_and_files_outside_the_watched_folders_are_left_out_but_still_advance_the_record_number(tmp_path):
    inside, outside = str(tmp_path / "dl" / "a.exe"), str(tmp_path / "other" / "b.exe")
    s = make_source(Runner((0, event_xml(1, inside + ":hidden") + event_xml(2, outside + ":Zone.Identifier") + event_xml(3, inside + ":ZONE.identifier"))),
                    [str(tmp_path / "dl")], {inside: (1, NOW - 100), outside: (1, NOW - 100)})
    got = s.poll()
    assert [e.path for e in got] == [inside] and s.last_record == 3                     # the case of the stream name does not matter
    sibling = make_source(Runner((0, event_xml(1, str(tmp_path / "dl2" / "c.exe") + ":Zone.Identifier"))), [str(tmp_path / "dl")],
                          {str(tmp_path / "dl2" / "c.exe"): (1, NOW - 100)})
    assert sibling.poll() == []                                                          # dl2 is not inside dl
    anywhere = make_source(Runner((0, event_xml(1, outside + ":Zone.Identifier"))), [], {outside: (1, NOW - 100)})
    assert [e.path for e in anywhere.poll()] == [outside]                                # no folders given: every path counts


def test_a_zone_with_no_number_or_an_empty_content_gives_a_none_zone_and_empty_addresses(tmp_path):
    f = str(tmp_path / "a.exe")
    s = make_source(Runner((0, event_xml(1, f + ":Zone.Identifier", contents="", image=""))), [], {f: (1, NOW - 100)})
    [e] = s.poll()
    assert e.facts["sysmon_zone_id"] is None and e.facts["sysmon_host_url"] == "" and e.facts["writer"] == ""


def test_a_file_still_being_written_waits_and_a_missing_or_old_file_is_dropped(tmp_path):
    fresh, gone, old = (str(tmp_path / n) for n in ("fresh.exe", "gone.exe", "old.exe"))
    clock = {"t": NOW}
    runner = Runner((0, event_xml(1, fresh + ":Zone.Identifier") + event_xml(2, gone + ":Zone.Identifier") + event_xml(3, old + ":Zone.Identifier")))
    s = make_source(runner, [], {fresh: (5, NOW - 3), old: (5, NOW - 15 * 86400)}, settle_seconds=10, max_age_days=14, clock=lambda: clock["t"])
    assert s.poll() == [] and list(s._waiting) == [fresh.lower()]                          # gone and old were dropped, fresh waits
    clock["t"] = NOW + 20
    s.stat_table = None
    [e] = s.poll()
    assert e.path == fresh and s._waiting == {}


def test_a_file_dated_in_the_future_is_not_treated_as_still_being_written(tmp_path):
    f = str(tmp_path / "a.exe")
    [e] = make_source(Runner((0, event_xml(1, f + ":Zone.Identifier"))), [], {f: (1, NOW + 500)}).poll()
    assert e.path == f


def test_the_waiting_list_is_bounded_and_the_latest_event_for_a_path_replaces_the_earlier(tmp_path):
    names = [str(tmp_path / f"{i}.exe") for i in range(5)]
    xml = "".join(event_xml(i + 1, n + ":Zone.Identifier") for i, n in enumerate(names)) + event_xml(9, names[0] + ":Zone.Identifier", image=r"C:\x\second.exe")
    s = make_source(Runner((0, xml)), [], {n: (1, NOW - 1) for n in names}, max_waiting=3)
    s.poll()
    assert len(s._waiting) == 3 and s._waiting[names[0].lower()][1]["writer"] == "second.exe"      # kept: the newest three entries


def test_problems_are_named_in_one_sentence_and_clear_when_the_log_can_be_read_again():
    s = make_source(Runner((None, ""), (5, "ERROR: Access is denied."), (15007, "The specified channel could not be found."), (0, "<Event><oops"),
                           (0, "")))
    assert s.poll() == [] and "could not be started or timed out" in s.problem
    assert s.poll() == [] and "may read it" in s.problem
    assert s.poll() == [] and "is Sysmon installed" in s.problem
    assert s.poll() == [] and s.problem == "the answer could not be read" and s.problems() == ["sysmon_source: the answer could not be read"]
    assert s.poll() == [] and s.problem == "" and s.problems() == []
    assert s.last_record == 0                                                              # nothing was read, so the position did not move


def test_an_empty_error_text_still_gives_the_installed_hint():
    s = make_source(Runner((1, "")))
    s.poll()
    assert "is Sysmon installed" in s.problem


# ---- CompositeSource ---------------------------------------------------------------------------------------------------------

class Listing:
    def __init__(self, *batches, problems=()):
        self.batches, self._problems = list(batches), list(problems)

    def poll(self):
        return self.batches.pop(0) if self.batches else []

    def problems(self):
        return self._problems


class Broken:
    def poll(self):
        raise RuntimeError("boom")


def fe(path="C:\\a\\x.exe", size=1, mtime=2, **facts):
    e = dg.FileEvent(path, size, mtime)
    e.facts.update(facts)
    return e


def test_a_file_reported_by_two_sources_comes_out_once_with_the_facts_of_both_and_not_again_later():
    comp = src.CompositeSource([Listing([fe(zone_id=3)], [fe(zone_id=3)]), Listing([fe(writer="browser.exe", zone_id=9)], [fe(writer="x")])])
    [e] = comp.poll()
    assert e.facts == {"zone_id": 3, "writer": "browser.exe"}                           # the first source's value wins, the second adds
    assert comp.poll() == []                                                             # the same file (same key) is not handed out again


def test_a_changed_file_is_handed_out_again_and_a_failing_source_is_skipped():
    comp = src.CompositeSource([Broken(), Listing([fe(size=1)], [fe(size=2)])])
    assert len(comp.poll()) == 1 and len(comp.poll()) == 1


def test_the_remembered_keys_are_bounded_and_problems_are_gathered_from_every_source_that_has_them():
    comp = src.CompositeSource([Listing([fe("C:\\a\\1.exe"), fe("C:\\a\\2.exe"), fe("C:\\a\\3.exe")], [fe("C:\\a\\1.exe")]),
                                Listing(problems=["sysmon_source: x"]), Broken()], max_remembered=2)
    assert len(comp.poll()) == 3 and len(comp._emitted) == 2
    assert len(comp.poll()) == 1                                                         # 1.exe was forgotten, so it is new again
    assert comp.problems() == ["sysmon_source: x"]

    class BadProblems:
        def poll(self):
            return []

        def problems(self):
            raise RuntimeError("x")
    assert src.CompositeSource([BadProblems()]).problems() == []


# ---- Quarantine --------------------------------------------------------------------------------------------------------------

def setup_file(tmp_path, name="bad.exe", data=b"MZ-payload"):
    folder = tmp_path / "dl"
    folder.mkdir(exist_ok=True)
    path = folder / name
    path.write_bytes(data)
    s = path.stat()
    event = dg.FileEvent(str(path), s.st_size, s.st_mtime_ns, {"sha256": "ab" * 32})
    return folder, path, event


def verdict(event, severity="HIGH"):
    return dg.Verdict(event, [dg.Finding("T01", severity, "Program disguised as a document", "d")])


def quarantine(tmp_path, folder, **kw):
    kw.setdefault("clock", lambda: datetime(2026, 12, 23, 13, 5, 9))
    return resp.Quarantine(tmp_path / "q", [str(folder)], **kw)


def test_a_high_finding_moves_the_file_keeps_every_byte_writes_a_note_and_prints_the_way_back(tmp_path):
    folder, path, event = setup_file(tmp_path)
    q = quarantine(tmp_path, folder)
    lines = q.respond(verdict(event))
    dest = tmp_path / "q" / "20261223-130509_abababab_bad.exe.quarantine"
    assert not path.exists() and dest.read_bytes() == b"MZ-payload"
    assert lines[0] == f"quarantined bad.exe -> {dest}" and lines[-1] == f"restore: Move-Item -LiteralPath '{dest}' -Destination '{path}'"
    note = json.loads((tmp_path / "q" / (dest.name + ".json")).read_text(encoding="utf-8"))
    assert note["original_path"] == str(path) and note["quarantined_to"] == str(dest) and note["sha256"] == "ab" * 32 and note["severity"] == "HIGH"
    assert note["findings"] == [{"rule": "T01", "severity": "HIGH", "title": "Program disguised as a document"}] and "restore: " + note["restore"] == lines[-1]
    assert note["moved_at"] == "2026-12-23T13:05:09" and note["size"] == event.size and len(lines) == 2


def test_below_the_threshold_nothing_moves_and_medium_moves_only_when_asked_for(tmp_path):
    folder, path, event = setup_file(tmp_path)
    assert quarantine(tmp_path, folder).respond(verdict(event, "MEDIUM")) == [] and path.exists()
    assert quarantine(tmp_path, folder, min_severity="MEDIUM").respond(verdict(event, "MEDIUM"))[0].startswith("quarantined ")
    folder, path, event = setup_file(tmp_path, "low.exe")
    assert quarantine(tmp_path, folder, min_severity="MEDIUM").respond(verdict(event, "LOW")) == [] and path.exists()
    assert quarantine(tmp_path, folder, min_severity="nonsense").respond(verdict(event, "MEDIUM")) == [] and path.exists()       # an unknown level means HIGH


def test_an_allow_listed_file_is_never_moved(tmp_path):
    folder, path, event = setup_file(tmp_path)
    v = dg.Verdict(event, [dg.Finding("T01", "HIGH", "t"), dg.Finding("D02", "INFO", "allowed", suppresses=True)])
    assert quarantine(tmp_path, folder).respond(v) == [] and path.exists()


def test_a_file_outside_the_watched_folders_or_already_in_the_quarantine_folder_is_refused(tmp_path):
    folder, path, event = setup_file(tmp_path)
    other = tmp_path / "elsewhere"
    other.mkdir()
    assert quarantine(tmp_path, other).respond(verdict(event))[0] == "quarantine skipped (not inside a watched folder): bad.exe" and path.exists()
    assert resp.Quarantine(tmp_path / "q", [], clock=datetime.now).respond(verdict(event))[0].endswith("(not inside a watched folder): bad.exe")
    sibling = tmp_path / "dl2"
    sibling.mkdir()
    (sibling / "s.exe").write_bytes(b"x")
    s = (sibling / "s.exe").stat()
    assert "not inside a watched folder" in quarantine(tmp_path, folder).respond(verdict(dg.FileEvent(str(sibling / "s.exe"), s.st_size, s.st_mtime_ns)))[0]
    inside_q = resp.Quarantine(folder, [str(tmp_path)], clock=datetime.now)                      # the quarantine folder is below a watched folder
    assert inside_q.respond(verdict(event))[0] == "quarantine skipped (already in the quarantine folder): bad.exe"


def test_a_file_that_changed_vanished_or_became_a_link_is_left_alone(tmp_path):
    folder, path, event = setup_file(tmp_path)
    path.write_bytes(b"different size now")
    assert quarantine(tmp_path, folder).respond(verdict(event))[0] == "quarantine skipped (changed after it was looked at): bad.exe" and path.exists()
    folder, path, event = setup_file(tmp_path, "two.exe")
    os.utime(path, ns=(event.mtime_ns + 5_000_000_000, event.mtime_ns + 5_000_000_000))
    assert "changed after it was looked at" in quarantine(tmp_path, folder).respond(verdict(event))[0]                 # same size, new time
    folder, path, event = setup_file(tmp_path, "three.exe")
    path.unlink()
    assert "not a regular file any more" in quarantine(tmp_path, folder).respond(verdict(event))[0]
    folder, path, event = setup_file(tmp_path, "four.exe")
    assert "not a regular file any more" in quarantine(tmp_path, folder, islink=lambda p: True).respond(verdict(event))[0] and path.exists()
    assert "cannot be read" in quarantine(tmp_path, folder, stat=lambda p: (_ for _ in ()).throw(PermissionError())).respond(verdict(event))[0]


def test_the_limit_per_hour_counts_moves_and_frees_up_as_time_passes(tmp_path):
    clock = {"t": datetime(2026, 12, 23, 13, 0, 0)}
    q = quarantine(tmp_path, tmp_path / "dl", max_per_hour=2, clock=lambda: clock["t"])
    moved = []
    for name in ("a.exe", "b.exe", "c.exe"):
        folder, path, event = setup_file(tmp_path, name)
        moved.append(q.respond(verdict(event))[0])
    assert [m.startswith("quarantined") for m in moved] == [True, True, False] and moved[2].endswith("(limit of 2 per hour reached): c.exe")
    clock["t"] += timedelta(minutes=61)
    folder, path, event = setup_file(tmp_path, "d.exe")
    assert q.respond(verdict(event))[0].startswith("quarantined")
    clock["t"] += timedelta(minutes=59)                                                                 # d is 59 minutes old, still counted; c.exe is not
    folder, path, event = setup_file(tmp_path, "e.exe")
    assert q.respond(verdict(event))[0].startswith("quarantined")


def test_two_files_with_the_same_name_in_the_same_second_both_survive(tmp_path):
    q = quarantine(tmp_path, tmp_path / "dl")
    for data in (b"first", b"second"):
        folder, path, event = setup_file(tmp_path, "same.exe", data)
        assert q.respond(verdict(event))[0].startswith("quarantined")
    kept = sorted(p.name for p in (tmp_path / "q").iterdir() if p.name.endswith(".quarantine"))
    assert kept == ["20261223-130509_abababab_same.exe.quarantine", "20261223-130509_abababab_same.exe_2.quarantine"]
    assert sorted(p.read_bytes() for p in (tmp_path / "q").iterdir() if p.name.endswith(".quarantine")) == [b"first", b"second"]


def test_names_are_made_safe_the_hash_may_be_missing_and_an_apostrophe_cannot_break_the_restore_command(tmp_path):
    assert resp.safe_name("C:\\x\\in<v>o|ice?.exe") == "in_v_o_ice_.exe" and resp.safe_name("...") == "file" and len(resp.safe_name("a" * 300)) == 100
    folder, path, event = setup_file(tmp_path, "it's.exe")
    event.facts.clear()
    lines = quarantine(tmp_path, folder).respond(verdict(event))
    assert "_nohash_it_s.exe.quarantine" in lines[0] and lines[-1].endswith("-Destination '" + str(path).replace("'", "''") + "'")
    assert resp.restore_command("C:\\q\\it's", "C:\\d\\a'b") == "Move-Item -LiteralPath 'C:\\q\\it''s' -Destination 'C:\\d\\a''b'"


def test_a_failed_move_leaves_the_file_where_it_is_and_says_so_and_a_failed_note_does_not_undo_the_move(tmp_path):
    folder, path, event = setup_file(tmp_path)

    def deny(a, b):
        raise PermissionError("locked")
    assert quarantine(tmp_path, folder, mover=deny).respond(verdict(event)) == ["quarantine skipped (could not be moved: PermissionError): bad.exe"]
    assert path.exists()

    def no_note(p, note):
        raise OSError("disk full")
    lines = quarantine(tmp_path, folder, write_note=no_note).respond(verdict(event))
    assert not path.exists() and lines[1] == "quarantine note not written (OSError); the restore command below still works" and lines[-1].startswith("restore: ")


def test_respond_never_raises(tmp_path):
    folder, path, event = setup_file(tmp_path)

    def explode(p):
        raise RuntimeError("x")
    assert quarantine(tmp_path, folder, mkdir=explode).respond(verdict(event)) == ["quarantine failed (RuntimeError): bad.exe"] and path.exists()


def test_the_default_mover_never_overwrites_and_falls_back_to_a_copy_when_a_rename_is_not_possible(tmp_path, monkeypatch):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"1")
    b.write_bytes(b"2")
    with pytest.raises(FileExistsError):
        resp.replace_or_move(str(a), str(b))
    assert b.read_bytes() == b"2" and a.exists()
    monkeypatch.setattr(os, "rename", lambda s, d: (_ for _ in ()).throw(OSError("cross-device")))
    c = tmp_path / "c"
    resp.replace_or_move(str(a), str(c))
    assert c.read_bytes() == b"1" and not a.exists()


def test_inside_compares_whole_folder_names_and_resolves_dots(tmp_path):
    f = str(tmp_path / "dl")
    assert resp.inside(f + os.sep + "a.exe", f) and resp.inside(f + os.sep + "x" + os.sep + ".." + os.sep + "a.exe", f)
    assert not resp.inside(f + "2" + os.sep + "a.exe", f) and not resp.inside(f, f) and not resp.inside(str(tmp_path / "a.exe"), f)
    assert resp.inside(f + os.sep + "a.exe", f + os.sep)


# ---- restore and the list ----------------------------------------------------------------------------------------------------

def quarantined_note(tmp_path):
    folder, path, event = setup_file(tmp_path)
    quarantine(tmp_path, folder).respond(verdict(event))
    return path, resp.list_quarantined(tmp_path / "q")


def test_the_list_finds_the_notes_oldest_first_and_skips_junk(tmp_path):
    path, notes = quarantined_note(tmp_path)
    assert len(notes) == 1 and notes[0]["original_path"] == str(path)
    (tmp_path / "q" / "bad.quarantine.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "q" / "empty.quarantine.json").write_text("{}", encoding="utf-8")
    (tmp_path / "q" / "list.quarantine.json").write_text("[1]", encoding="utf-8")
    (tmp_path / "q" / "other.txt").write_text("x", encoding="utf-8")
    assert len(resp.list_quarantined(tmp_path / "q")) == 1 and resp.list_quarantined(tmp_path / "nothing") == []


def test_restore_puts_the_file_back_and_refuses_to_overwrite_or_to_guess(tmp_path):
    path, [note] = quarantined_note(tmp_path)
    path.write_bytes(b"someone made a new file here")
    assert resp.restore(note) == f"restore refused: {path} already exists" and Path(note["quarantined_to"]).exists()
    path.unlink()
    assert resp.restore(note) == f"restored bad.exe -> {path}" and path.read_bytes() == b"MZ-payload" and not Path(note["quarantined_to"]).exists()
    assert resp.restore(note) == "restore refused: " + Path(note["quarantined_to"]).name + " is not in the quarantine folder any more"
    assert resp.restore({}) == "restore refused: the note has no paths" and resp.restore({"original_path": "x"}) == "restore refused: the note has no paths"


def test_a_failed_restore_says_so_and_changes_nothing(tmp_path):
    path, [note] = quarantined_note(tmp_path)

    def deny(a, b):
        raise PermissionError()
    assert resp.restore(note, mover=deny) == "restore failed (PermissionError): " + Path(note["quarantined_to"]).name and Path(note["quarantined_to"]).exists()


# ---- the pipeline keeps what the responder did -------------------------------------------------------------------------------

class OneFile:
    def __init__(self, event):
        self.event = event

    def poll(self):
        return [self.event]


class Flag:
    def inspect(self, event):
        return [dg.Finding("T01", "HIGH", "bad program")]


def test_a_quarantine_through_the_pipeline_is_on_the_stored_record_with_the_restore_line(tmp_path):
    folder, path, event = setup_file(tmp_path)
    store = st.JsonlStore(tmp_path / "dg.jsonl")
    pipe = dg.Pipeline(OneFile(event), [], [Flag()], quarantine(tmp_path, folder), store, clock=lambda: datetime(2026, 12, 23, 13, 5, 9))
    pipe.run_once()
    [rec] = store.recent(10)
    assert rec["v"] == 2 and rec["actions"][0].startswith("quarantined bad.exe -> ") and rec["actions"][-1].startswith("restore: Move-Item")
    assert not path.exists() and rec["writer"] == ""


def test_a_responder_that_fails_does_not_stop_the_finding_from_being_recorded(tmp_path):
    class Boom:
        def respond(self, verdict):
            raise RuntimeError("x")
    store = st.JsonlStore(tmp_path / "dg.jsonl")
    pipe = dg.Pipeline(OneFile(dg.FileEvent("C:\\a\\b.exe", 1, 2)), [], [Flag()], Boom(), store)
    pipe.run_once()
    [rec] = store.recent(10)
    assert rec["actions"] == ["responder failed: RuntimeError"] and pipe.store_errors == 0


def test_the_writer_from_sysmon_is_on_the_record_and_alert_only_leaves_actions_empty(tmp_path):
    e = dg.FileEvent("C:\\a\\b.exe", 1, 2, {"writer": "browser.exe"})
    rec = dg.Verdict(e, [dg.Finding("T01", "HIGH", "t")]).to_record("2026-12-23T13:00:00")
    assert rec["writer"] == "browser.exe" and rec["actions"] == [] and model.RECORD_VERSION == 2
    assert dg.AlertOnly().respond(dg.Verdict(e)) == []


# ---- second round: behaviours the first mutation run showed were not pinned ----------------------------------------------------

def test_a_drive_or_filesystem_root_works_as_a_watched_folder_and_case_is_ignored_on_windows(tmp_path):
    root = tmp_path.anchor
    assert resp.inside(os.path.join(root, "x.exe"), root)
    if os.name == "nt":
        assert resp.inside(str(tmp_path / "A.exe").upper(), str(tmp_path).lower()) and src._inside(str(tmp_path / "A.exe").upper(), [str(tmp_path).lower()])
    assert src._inside(os.path.join(root, "x.exe"), [root]) and not src._inside(str(tmp_path / "dl2" / "a"), [str(tmp_path / "dl")])


def test_the_lowest_level_is_accepted_by_the_class_and_two_watched_folders_both_count(tmp_path):
    folder, path, event = setup_file(tmp_path)
    assert quarantine(tmp_path, folder, min_severity="LOW").respond(verdict(event, "LOW"))[0].startswith("quarantined ")
    folder, path, event = setup_file(tmp_path, "two.exe")
    other = tmp_path / "elsewhere"
    other.mkdir()
    q = resp.Quarantine(tmp_path / "q", [str(other), str(folder)], clock=lambda: datetime(2026, 12, 23, 13, 5, 9))
    assert q.respond(verdict(event))[0].startswith("quarantined ")                                      # in the second folder only


def test_a_file_whose_size_changed_but_not_its_time_is_left_alone(tmp_path):
    folder, path, event = setup_file(tmp_path)
    path.write_bytes(b"longer content than before")
    os.utime(path, ns=(event.mtime_ns, event.mtime_ns))
    assert quarantine(tmp_path, folder).respond(verdict(event))[0] == "quarantine skipped (changed after it was looked at): bad.exe" and path.exists()


def test_the_hourly_limit_does_not_forget_a_move_after_ten_minutes(tmp_path):
    clock = {"t": datetime(2026, 12, 23, 13, 0, 0)}
    q = quarantine(tmp_path, tmp_path / "dl", max_per_hour=1, clock=lambda: clock["t"])
    folder, path, event = setup_file(tmp_path, "a.exe")
    assert q.respond(verdict(event))[0].startswith("quarantined")
    clock["t"] += timedelta(minutes=10)
    folder, path, event = setup_file(tmp_path, "b.exe")
    assert "limit of 1 per hour reached" in q.respond(verdict(event))[0]
    clock["t"] += timedelta(minutes=51)
    assert q.respond(verdict(event))[0].startswith("quarantined")


def test_the_limit_window_is_cleaned_as_time_passes(tmp_path):
    clock = {"t": datetime(2026, 12, 23, 13, 0, 0)}
    q = quarantine(tmp_path, tmp_path / "dl", max_per_hour=5, clock=lambda: clock["t"])
    for name in ("a.exe", "b.exe"):
        folder, path, event = setup_file(tmp_path, name)
        q.respond(verdict(event))
    assert len(q._recent) == 2
    clock["t"] += timedelta(hours=2)
    q._over_limit(clock["t"])
    assert len(q._recent) == 0


def test_a_note_file_that_is_already_there_makes_the_next_name_different_too(tmp_path):
    folder, path, event = setup_file(tmp_path)
    (tmp_path / "q").mkdir()
    taken = tmp_path / "q" / "20261223-130509_abababab_bad.exe.quarantine.json"
    taken.write_text("{}", encoding="utf-8")
    lines = quarantine(tmp_path, folder).respond(verdict(event))
    assert lines[0].endswith("20261223-130509_abababab_bad.exe_2.quarantine") and taken.read_text(encoding="utf-8") == "{}"


def test_the_note_is_never_written_over_an_existing_one_and_every_move_and_refusal_is_logged(tmp_path, caplog):
    target = tmp_path / "n.json"
    resp.Quarantine._default_note(str(target), {"a": 1})
    with pytest.raises(FileExistsError):
        resp.Quarantine._default_note(str(target), {"a": 2})
    assert json.loads(target.read_text(encoding="utf-8")) == {"a": 1}
    folder, path, event = setup_file(tmp_path)
    with caplog.at_level("INFO", logger="download_guard.quarantine"):
        quarantine(tmp_path, folder).respond(verdict(event))
        quarantine(tmp_path, folder).respond(verdict(event))                                    # the file is gone now: a refusal
    levels = [(r.levelname, r.getMessage()) for r in caplog.records]
    assert levels[0][0] == "INFO" and levels[0][1].startswith(f"quarantined {path} -> ") and "severity HIGH, 1 finding(s)" in levels[0][1]
    assert levels[1] == ("WARNING", "quarantine skipped (not a regular file any more): bad.exe")


def test_the_list_only_reads_quarantine_notes_in_name_order_and_needs_both_paths(tmp_path, monkeypatch):
    q = tmp_path / "q"
    q.mkdir()
    full = {"original_path": "C:\\a", "quarantined_to": "C:\\q\\a"}
    (q / "b.quarantine.json").write_text(json.dumps({**full, "n": 2}), encoding="utf-8")
    (q / "a.quarantine.json").write_text(json.dumps({**full, "n": 1}), encoding="utf-8")
    (q / "plain.json").write_text(json.dumps(full), encoding="utf-8")                          # not a quarantine note: ignored
    (q / "c.quarantine.json").write_text(json.dumps({"original_path": "C:\\a"}), encoding="utf-8")
    (q / "d.quarantine.json").write_text(json.dumps({"quarantined_to": "C:\\q"}), encoding="utf-8")
    real = os.listdir
    monkeypatch.setattr(os, "listdir", lambda p: sorted(real(p), reverse=True))
    assert [n["n"] for n in resp.list_quarantined(q)] == [1, 2]


def test_whatever_a_responder_returns_is_kept_as_text_and_none_means_nothing_done(tmp_path):
    class Odd:
        def __init__(self, out):
            self.out = out

        def respond(self, verdict):
            return self.out
    for out, expected in ((None, []), ([1, "x"], ["1", "x"])):
        store = st.JsonlStore(tmp_path / f"{len(expected)}.jsonl")
        dg.Pipeline(OneFile(dg.FileEvent("C:\\a\\b.exe", 1, 2)), [], [Flag()], Odd(out), store).run_once()
        assert store.recent(1)[0]["actions"] == expected


def test_sysmon_text_details_unnamed_data_whitespace_long_image_names_and_out_of_order_numbers(monkeypatch, tmp_path):
    xml = f"<Event xmlns='{NS}'><System><EventRecordID>4</EventRecordID></System><EventData><Data>unnamed</Data><Data Name='A'>1</Data></EventData></Event>"
    assert src.parse_events(xml)[0] == [{"id": 4, "data": {"A": "1"}}]
    assert src.parse_zone_text("ZoneId = 3 \r\n HostUrl =https://x/y ") == {"ZoneId": "3", "HostUrl": "https://x/y"}
    f = str(tmp_path / "a.exe")
    s = make_source(Runner((0, event_xml(1, f + ":Zone.Identifier", image="C:\\" + "d" * 400 + "\\x.exe"))), [], {f: (1, NOW - 100)})
    assert len(s.poll()[0].facts["sysmon_writer_image"]) == 260
    s = make_source(Runner((0, event_xml(9, f + ":Zone.Identifier") + event_xml(3, f + ".b:Zone.Identifier"))), [], {f: (1, NOW - 100)})
    s.poll()
    assert s.last_record == 9                                                                    # the highest number, not the last one read
    monkeypatch.setattr(src, "MAX_OUTPUT_CHARS", 30)
    assert src.parse_events("<Event/>" + " " * 20)[1] == "" and src.parse_events("<Event/>" + " " * 40)[1] == "the answer was larger than the limit"
    assert src.parse_events("<" * 30)[1] == "the answer could not be read" and src.parse_events("<" * 31)[1].startswith("the answer was larger")


def link_folder(link, target):
    """A folder link: a junction on Windows (needs no special right), a symbolic link elsewhere."""
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def test_a_junction_inside_a_watched_folder_cannot_make_shield_move_a_file_from_somewhere_else(tmp_path):
    watched, private = tmp_path / "dl", tmp_path / "private"
    watched.mkdir()
    private.mkdir()
    (private / "keep.exe").write_bytes(b"mine")
    link_folder(watched / "trap", private)
    through = watched / "trap" / "keep.exe"
    s = through.stat()
    v = verdict(dg.FileEvent(str(through), s.st_size, s.st_mtime_ns))
    assert quarantine(tmp_path, watched).respond(v) == ["quarantine skipped (not inside a watched folder): keep.exe"]
    assert (private / "keep.exe").read_bytes() == b"mine"


def test_a_watched_folder_that_is_itself_a_link_still_works(tmp_path):
    folder, path, event = setup_file(tmp_path)
    link_folder(tmp_path / "relocated", folder)
    assert quarantine(tmp_path, tmp_path / "relocated").respond(verdict(event))[0].startswith("quarantined ")


def test_the_event_log_program_is_named_by_its_full_system_path(monkeypatch):
    monkeypatch.setenv("SystemRoot", "E:\\W")
    assert src.wevtutil_path() == "E:\\W\\System32\\wevtutil.exe"
    assert src.wevtutil_path({"SystemRoot": "D:\\Win\\"}) == "D:\\Win\\System32\\wevtutil.exe"
    assert src.wevtutil_path({}) == "C:\\Windows\\System32\\wevtutil.exe" and src.wevtutil_argv(0, 1, 1)[0].endswith("\\System32\\wevtutil.exe")
