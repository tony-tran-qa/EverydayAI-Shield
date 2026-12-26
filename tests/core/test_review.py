"""Check and accept (review.py and the two checks that offer it): what is shown, what can be accepted, and exactly what is written."""
import json
from datetime import date
from types import SimpleNamespace as NS

import pytest

import logchain
import review
from ai_sanity.allowlist import Allowlist
from tests.support import load_check

DAY = "ai-activity-2026-01-05.jsonl"
ON = date(2026, 1, 6)
SHA = "a" * 40


def stored(n, **more):
    return {"record_id": f"r{n}", "ts": f"2026-01-05T10:00:{n:02d}-05:00", "source": "ps7", "actor": "someone", "tool_type": "PowerShell 7", "parent": "",
            "command": f"command {n}", "command_sha1": f"{n:040x}", **more}


def day(folder, *rows, name=DAY):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text("".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in rows), encoding="utf-8")


def group(line, record_id, sid="S16", count=1, refs=1, file=DAY):
    ref = {"file": file, "line": line, "record_id": record_id}
    return {"finding": NS(signature_id=sid, title="Title", severity="high", refs=(ref,) * refs), "count": count, "newest": "2026-01-05T10:00:01-05:00"}


def item(sha=SHA, why="", sid="S16"):
    return review.Item(f"{sid}|{sha}", "t", (), "text", "effect", why)


# ---- what is shown

def test_a_command_is_shown_with_its_text_and_can_be_accepted(tmp_path):
    day(tmp_path, stored(1), stored(2, command="second", parent="pwsh.exe"))
    sig = NS(id="S16", rule_type="pattern", false_positives="Your own script.")
    got, = review.command_items([group(2, "r2", count=3)], tmp_path, [sig])
    assert got.text == "second" and got.key == f"S16|{2:040x}" and not got.why_not and "S16" in got.effect
    assert dict(got.facts) == {"Rule": "S16, severity high", "When": "2026-01-05 10:00:01, logged 3 times", "Started by": "someone | PowerShell 7 | pwsh.exe",
                               "Often harmless": "Your own script."}
    once, = review.command_items([group(1, "r1")], tmp_path, [])
    assert dict(once.facts)["When"] == "2026-01-05 10:00:01" and "Often harmless" not in dict(once.facts)


@pytest.mark.parametrize("change, kind, refs, why", [
    ({}, "sequence", 1, review.TOGETHER), ({}, "threshold", 1, review.TOGETHER), ({}, "silence", 1, review.TOGETHER), ({}, "pattern", 2, review.TOGETHER),
    ({"command_sha1": "not a hash"}, "pattern", 1, review.TOGETHER), ({"command_sha1": None}, "pattern", 1, review.TOGETHER),
    ({"source": "mcpstate"}, "pattern", 1, review.STATE), ({"source": "chromestate"}, "pattern", 1, review.STATE), ({}, "pattern", 1, "")])
def test_only_one_command_can_be_accepted_never_a_state_or_several_lines(tmp_path, change, kind, refs, why):
    day(tmp_path, stored(1, **change))
    got, = review.command_items([group(1, "r1", refs=refs)], tmp_path, [NS(id="S16", rule_type=kind, false_positives="")])
    assert got.why_not == why and got.text == "command 1"
    if why:
        assert got.key == "S16|r1"
        with pytest.raises(review.ReviewError) as told:
            review.accept_command(tmp_path / "allow.txt", got, "mine", ON)
        assert str(told.value) == why
        assert not (tmp_path / "allow.txt").exists()


def test_the_wrong_line_is_never_shown_as_the_finding(tmp_path):
    day(tmp_path, stored(1), "{broken", "[1]", stored(4))
    groups = [group(1, "other"), group(9, "r9"), group(1, "r1", file="gone.jsonl"), group(1, "r1", file="../" + DAY)]
    assert [i.why_not for i in review.command_items(groups, tmp_path / "x" / "..", [])] == [review.GONE] * 4
    assert all(i.text == "" for i in review.command_items(groups, tmp_path, []))
    assert review.stored_rows(tmp_path, [{"file": DAY, "line": 3, "record_id": "r3"}]) == {}
    assert list(review.stored_rows(tmp_path, [{"file": DAY, "line": 4, "record_id": "r4"}, {"file": DAY, "line": 1, "record_id": "r1"}])) == [(DAY, 1), (DAY, 4)]
    (tmp_path / "inside").mkdir()
    assert review.stored_rows(tmp_path / "inside", [{"file": "../" + DAY, "line": 1, "record_id": "r1"}]) == {}         # never outside the log folder
    no_refs = {"finding": NS(signature_id="S02", title="t", severity="low", refs=()), "count": 1, "newest": ""}
    assert review.command_items([no_refs], tmp_path, [])[0].why_not == review.GONE


# ---- accepting a command

def test_accepting_writes_one_line_the_scan_understands_and_never_twice(tmp_path):
    path = tmp_path / "new" / "allowlist.txt"
    assert review.accept_command(path, item(), "  my own\n script ", ON) is True
    assert path.read_text(encoding="utf-8") == review.HEADER + f"S16 | {SHA} | - | my own script | 2026-01-06\n"
    assert review.accept_command(path, item(), "again", ON) is False
    assert review.accept_command(path, item(sid="S18"), "other rule", ON) is True
    assert review.accept_command(path, item(sha="b" * 40), "other command", ON) is True
    parsed = Allowlist.load(path)
    assert not parsed.problems and [(e.signature_id, e.what[0]) for e in parsed.entries] == [("S16", "a"), ("S18", "a"), ("S16", "b")]


def test_what_is_in_the_list_already_stays_byte_for_byte(tmp_path):
    path = tmp_path / "allowlist.txt"
    old = f"# mine\nS16 | {SHA} | pwsh.exe | only from there | 2026-01-01".encode()          # no line end, and limited to one parent program
    path.write_bytes(old)
    assert review.accept_command(path, item(), "everywhere", ON) is True
    assert path.read_bytes() == old + f"\nS16 | {SHA} | - | everywhere | 2026-01-06\n".encode()


@pytest.mark.parametrize("reason, told", [("", "Type a reason"), ("   ", "Type a reason"), (None, "Type a reason"), ("a | b", "must not contain")])
def test_a_reason_is_required_and_cannot_break_the_line(tmp_path, reason, told):
    with pytest.raises(review.ReviewError, match=told):
        review.accept_command(tmp_path / "a.txt", item(), reason, ON)
    assert not (tmp_path / "a.txt").exists()


def test_a_long_reason_is_cut_and_a_bad_key_is_refused():
    assert f"| {'x' * 300} |" in review.allowance(item(), "x" * 400, ON)
    assert review.allowance(item(), "ok").endswith(date.today().isoformat())
    for bad in (item(sha="python.exe"), item(sid="nonsense"), review.Item("", "t", (), "")):       # a program name would accept far too much
        with pytest.raises(review.ReviewError, match="no command to accept"):
            review.allowance(bad, "ok", ON)


def test_a_list_that_cannot_be_read_or_written_is_reported_and_left_alone(tmp_path):
    path = tmp_path / "a.txt"
    path.write_bytes(b"\xff\xfe\x00bad")
    for target in (path, tmp_path):
        with pytest.raises(review.ReviewError, match="could not be written"):
            review.accept_command(target, item(), "ok", ON)
    assert path.read_bytes() == b"\xff\xfe\x00bad"


# ---- breaks in the log

def chained(folder, count=4, name=DAY):
    prev, rows = "", []
    for n in range(count):
        row = stored(n)
        row["chain"] = prev = logchain.chain_value(prev, row)
        rows.append(row)
    day(folder, *rows, name=name)
    heads = logchain.load_heads(folder)
    logchain.record_head(heads, name, logchain.chains_of(rows))
    logchain.save_heads(folder, heads)
    return rows


def test_a_break_is_shown_and_accepted_without_touching_the_log(tmp_path):
    rows = chained(tmp_path)
    rows[1]["command"], rows[3]["command"] = "edited", "edited too"
    day(tmp_path, *rows)
    before = (tmp_path / DAY).read_bytes()
    chain = load_check("ai_activity_chain")
    config = {"checks": {"ai_activity_chain": {"activity_dir": str(tmp_path), "max_cache_age_seconds": 0}}}
    items = chain.review_items(config)
    assert len(items) == 2 and dict(items[0].facts) == {"File": DAY, "Line": "2", "Kind": "changed"} and chain.run(config).status == "FAIL"
    with pytest.raises(review.ReviewError):
        chain.review_accept(config, items[0], " ")
    assert chain.review_accept(config, items[0], "I cleaned it") is True
    assert chain.review_items(config) == items[1:] and chain.run(config).status == "FAIL"          # only the one that was shown and accepted
    assert chain.review_accept(config, items[0], "again") is False
    assert chain.review_accept(config, items[1], "me too") is True and chain.run(config).status == "PASS"
    assert (tmp_path / DAY).read_bytes() == before


def test_a_day_file_that_is_gone_is_accepted_only_while_it_is_gone(tmp_path):
    chained(tmp_path)
    chained(tmp_path, name="ai-activity-2026-01-06.jsonl")
    (tmp_path / DAY).rename(tmp_path / "kept")
    chain = load_check("ai_activity_chain")
    config = {"checks": {"ai_activity_chain": {"activity_dir": str(tmp_path), "max_cache_age_seconds": 0}}}
    got, = chain.review_items(config)
    assert got.key == f"missing|{DAY}" and chain.run(config).status == "FAIL"
    (tmp_path / "kept").rename(tmp_path / DAY)
    assert chain.review_accept(config, got, "back again") is False and DAY in logchain.load_heads(tmp_path)["files"]
    (tmp_path / DAY).rename(tmp_path / "kept")
    assert chain.review_accept(config, got, "I moved it") is True and chain.run(config).status == "PASS"
    assert chain.review_accept(config, got, "I moved it") is False


def test_a_damaged_heads_file_changes_nothing(tmp_path):
    chained(tmp_path)
    (tmp_path / logchain.HEADS_NAME).write_text("{broken", encoding="utf-8")
    for key in (f"missing|{DAY}", f"break|{DAY}|changed:x"):
        with pytest.raises(review.ReviewError, match="damaged"):
            review.accept_break(tmp_path, review.Item(key, "t", (), ""), "ok")
    assert (tmp_path / logchain.HEADS_NAME).read_text(encoding="utf-8") == "{broken"


def test_a_heads_file_that_cannot_be_written_or_a_strange_key_is_reported(tmp_path, monkeypatch):
    rows = chained(tmp_path)
    for key in (f"break|../{DAY}|changed:x", "other|x|y"):
        with pytest.raises(review.ReviewError, match="not a break"):
            review.accept_break(tmp_path, review.Item(key, "t", (), ""), "ok")
    rows[1]["command"] = "edited"
    day(tmp_path, *rows)
    got, = review.break_items(logchain.check_folder(tmp_path))

    def locked(*a):
        raise PermissionError
    monkeypatch.setattr(logchain, "save_heads", locked)
    with pytest.raises(review.ReviewError, match="could not be written"):
        review.accept_break(tmp_path, got, "ok")


def test_a_log_that_cannot_be_read_is_reported(tmp_path, monkeypatch):
    chain = load_check("ai_activity_chain")

    def broken(*a, **k):
        raise PermissionError
    monkeypatch.setattr(chain.logchain, "check_folder", broken)
    with pytest.raises(review.ReviewError, match="PermissionError"):
        chain.review_items({"checks": {"ai_activity_chain": {"activity_dir": str(tmp_path)}}})


# ---- the whole way through the sanity check

def test_the_sanity_card_fails_shows_the_command_and_passes_the_command_after_it_is_accepted(tmp_path):
    sanity = load_check("ai_sanity")
    sanity.KNOWN = tmp_path / "known.json"
    folder, config = tmp_path / "ai", {"checks": {"ai_sanity": {"activity_dir": str(tmp_path / "ai"), "allowlist_file": str(tmp_path / "allow.txt"), "max_cache_age_seconds": 0}}}
    with pytest.raises(review.ReviewError, match="Scan Now"):
        sanity.review_items(config)
    command = "cloudflared tunnel --url http://localhost:1"
    day(folder, stored(1), stored(2, command=command), stored(3, command=command, command_sha1=f"{2:040x}"))
    assert sanity.run(config).status == "FAIL"
    mine = [i for i in sanity.review_items(config) if i.key.startswith("S18|")]
    assert len(mine) == 1 and mine[0].text == command and "logged 2 times" in dict(mine[0].facts)["When"]
    assert sanity.review_accept(config, mine[0], "my own tunnel test") is True
    after = sanity.run(config)
    assert after.status != "FAIL" and "accepted by the allowlist: S18 x2" in after.details
    assert not [i for i in sanity.review_items(config) if i.key.startswith("S18|")]


# ---- what is not a command can be explained

def finding(sig, *ids):
    return NS(signature_id=sig, refs=tuple({"record_id": i, "file": DAY, "line": n} for n, i in enumerate(ids, 1)))


def test_an_event_is_known_by_its_rule_and_its_rows():
    key = review.event_key
    assert key(finding("S01", "a")) == key(finding("S01", "a")) and key(finding("S01", "a")).startswith("S01|")
    assert len({key(finding("S01", "a")), key(finding("S02", "a")), key(finding("S01", "b")), key(finding("S01", "a", "b")), key(finding("S01", "ab"))}) == 5
    assert key(finding("S01")) == "" and key(finding("S01", "")) != key(finding("S01", "", ""))            # a row without an id is known by its place


def test_only_what_is_not_a_command_becomes_an_event():
    group = lambda *f: {"hits": list(f)}
    make = lambda why: review.Item("k", "t", (("Rule", "S01"),), "text", "old effect", why)
    state, together, gone, command, nowhere = review.as_events([make(w) for w in (review.STATE, review.TOGETHER, review.GONE, "", review.STATE)],
                                                               [group(finding("S01", "a"), finding("S01", "b")), group(finding("S19", "c")), group(finding("S01", "d")), group(finding("S04", "e")), group(finding("S01"))])
    assert not state.why_not and state.events == (review.event_key(finding("S01", "a")), review.event_key(finding("S01", "b"))) and state.effect == review.KNOW_EFFECT
    assert dict(state.facts)["Note"] == review.KNOW_STATE and dict(together.facts)["Note"] == review.KNOW_TOGETHER and dict(state.facts)["Rule"] == "S01"
    assert gone == make(review.GONE) and command == make("") and nowhere == make(review.STATE)


def test_explaining_needs_a_reason_and_is_written_once(tmp_path):
    path, item = tmp_path / "h" / "known.json", review.Item("k", "t", (), "", events=("e1", "e2"))
    assert review.load_known(path) == {}
    for reason in ("", "  ", None):
        with pytest.raises(review.ReviewError, match="reason"):
            review.know(path, item, reason)
    assert not path.exists() and review.know(path, item, "I  did\nthis", date(2026, 1, 5)) is True
    assert review.load_known(path) == {"e1": {"reason": "I did this", "date": "2026-01-05"}, "e2": {"reason": "I did this", "date": "2026-01-05"}}
    assert review.know(path, item, "again") is False and review.load_known(path)["e1"]["reason"] == "I did this"
    assert review.know(path, review.Item("k", "t", (), "", events=("e2", "e3")), "x" * 400) is True
    known = review.load_known(path)
    assert known["e2"]["reason"] == "I did this" and len(known["e3"]["reason"]) == 300 and list(known) == ["e1", "e2", "e3"] and [p.name for p in path.parent.iterdir()] == ["known.json"]


def test_the_list_of_events_does_not_grow_without_end_and_a_damaged_one_is_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(review, "MAX_KNOWN", 3)
    path = tmp_path / "known.json"
    for n in range(5):
        review.know(path, review.Item("k", "t", (), "", events=(f"e{n}",)), "r")
    assert list(review.load_known(path)) == ["e2", "e3", "e4"]
    for bad in ("{", "[]", '{"known": []}', '{"known": {"a": 1}}', "{}"):
        path.write_text(bad, encoding="utf-8")
        with pytest.raises(review.ReviewError, match="cannot be read"):
            review.know(path, review.Item("k", "t", (), "", events=("n",)), "r")
        assert path.read_text(encoding="utf-8") == bad

    def full(*_a):
        raise OSError("disk full")
    monkeypatch.setattr("os.replace", full)
    with pytest.raises(review.ReviewError, match="written"):
        review.know(tmp_path / "other.json", review.Item("k", "t", (), "", events=("n",)), "r")


def test_the_whole_way_with_a_switched_extension_and_rows_that_do_not_fit(tmp_path):
    sanity = load_check("ai_sanity")
    sanity.KNOWN = tmp_path / "known.json"
    folder, config = tmp_path / "ai", {"checks": {"ai_sanity": {"activity_dir": str(tmp_path / "ai"), "allowlist_file": str(tmp_path / "allow.txt"), "max_cache_age_seconds": 0}}}
    off = lambda n: stored(n, source="mcpstate", command="Status: Disabled (was Enabled)", command_sha1=f"{9:040x}")
    base = [stored(1), stored(2, source="proc"), stored(3, source="ps5"), stored(4, source="sysmon"), stored(5, source="chromestate", command="Status: Enabled (first check)")]
    long = [stored(20, location="x" * 21), stored(21, location="x" * 21)]
    day(folder, *base, off(10), off(11), *long)
    first = sanity.run(config)
    assert first.status == "WARN" and "2 stored row(s) did not fit" in " ".join(first.details)
    assert sanity.review_label() == "Check and accept..."
    items = {i.key.split("|")[0]: i for i in sanity.review_items(config)}
    assert set(items) == {"S01", "skipped"} and len(items["S01"].events) == 2 and not items["S01"].why_not and "field too long: location" in items["skipped"].text
    assert sanity.review_accept(config, items["S01"], "I switch it on and off") is True and not (tmp_path / "allow.txt").exists()
    second = sanity.run(config)
    assert sanity.review_label() and second.status == "WARN" and "explained by you: S01 x2" in second.details and [i.key.split("|")[0] for i in sanity.review_items(config)] == ["skipped"]
    assert sanity.review_accept(config, items["skipped"], "my own long lines") is True
    third = sanity.run(config)
    assert sanity.review_label() == "" and third.status == "PASS" and "explained by you: S01 x2, rows that could not be checked x2" in third.details and sanity.review_items(config) == []
    day(folder, *base, off(10), off(11), *long, off(30))
    again = sanity.run(config)
    assert again.status == "WARN" and "1 finding" in again.message and len(sanity.review_items(config)[0].events) == 1                # the next time is reported
    day(folder, *base, off(10), off(11), *long, stored(31, location="y" * 21))
    assert "3 stored row(s)" in " ".join(sanity.run(config).details)
    sanity.KNOWN.write_text("{", encoding="utf-8")
    broken = sanity.run(config)
    assert broken.status == "WARN" and "events that you explained cannot be read" in " ".join(broken.details) and "S01" in " ".join(broken.details)


def test_who_started_a_command_and_what_is_often_harmless(tmp_path):
    day(tmp_path, stored(1, actor="me", tool_type="", parent="cmd.exe"), stored(2, actor="", tool_type=None, parent=""))
    sigs = [NS(id="S16", rule_type="pattern", false_positives="a backup")]
    one, two = review.command_items([group(1, "r1", count=1), group(2, "r2", count=3)], tmp_path, sigs)
    assert dict(one.facts)["Started by"] == "me | cmd.exe" and dict(two.facts)["Started by"] == "not known"
    assert dict(one.facts)["Often harmless"] == "a backup" and "logged" not in dict(one.facts)["When"] and dict(two.facts)["When"].endswith(", logged 3 times")


@pytest.mark.parametrize("reason", ["", "   ", None])
def test_a_break_needs_a_reason(tmp_path, reason):
    with pytest.raises(review.ReviewError, match="Type a reason first"):
        review.accept_break(tmp_path, item(), reason)
