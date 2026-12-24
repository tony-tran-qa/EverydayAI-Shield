"""
Tests for checks/check_ai_activity_chain.py - the read-only chain check over the Handler's AI Activity day files.
Day files are built with logchain.py itself (the same code the Handler writes them with). No real folder is read.
"""

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import logchain  # noqa: E402

_spec = importlib.util.spec_from_file_location("check_ai_activity_chain", ROOT / "checks" / "check_ai_activity_chain.py")
cc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cc)

DAY = "ai-activity-2026-01-10.jsonl"


def config(folder, **extra):
    return {"checks": {"ai_activity_chain": {"activity_dir": str(folder), "max_cache_age_seconds": 0, **extra}}}   # 0: every scan reads everything


def write(folder, n, start=0, name=DAY):
    """What the Handler does when it stores rows: chain them onto the file and remember its end."""
    path = Path(folder) / name
    heads = logchain.load_heads(folder)
    stored = [r for r, _n, _d in logchain.read_lines(path) if r is not None]
    chains = logchain.chains_of(stored)
    prev = chains[-1] if chains else ""
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        for i in range(start, start + n):
            row = {"record_id": f"r{i}", "command": f"item{i}"}
            prev = row["chain"] = logchain.chain_value(prev, row)
            chains.append(prev)
            fh.write(json.dumps(row) + "\n")
    logchain.record_head(heads, name, chains)
    logchain.save_heads(folder, heads)


def edit(folder, old, new, name=DAY):
    path = Path(folder) / name
    path.write_text(path.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")


def snapshot(folder):
    return {p.name: p.read_bytes() for p in Path(folder).iterdir()}


def test_a_clean_log_passes_and_says_how_much_was_checked(tmp_path):
    write(tmp_path, 5)
    write(tmp_path, 3, name="ai-activity-2026-01-11.jsonl")
    r = cc.run(config(tmp_path))
    assert r.status == "PASS" and "8 chained row(s) in 2 file(s)" in r.message and r.check_id == "ai_activity_chain"


def test_an_edited_row_fails_with_the_file_row_and_kind_and_a_remediation(tmp_path):
    write(tmp_path, 6)
    edit(tmp_path, "item2", "tampered")
    r = cc.run(config(tmp_path))
    assert r.status == "FAIL" and r.severity == "HIGH" and r.details == [f"{DAY} row 3 (changed): {logchain.KINDS['changed']}"]
    assert "Check and accept" in r.remediation


def test_a_cut_end_fails(tmp_path):
    write(tmp_path, 6)
    path = tmp_path / DAY
    path.write_text("\n".join(path.read_text(encoding="utf-8").splitlines()[:4]) + "\n", encoding="utf-8")
    r = cc.run(config(tmp_path))
    assert r.status == "FAIL" and "(cut)" in r.details[0]


def test_a_deleted_day_file_fails_as_missing(tmp_path):
    write(tmp_path, 3)
    write(tmp_path, 3, name="ai-activity-2026-01-11.jsonl")
    (tmp_path / DAY).unlink()
    r = cc.run(config(tmp_path))
    assert r.status == "FAIL" and r.details == [f"{DAY} (missing): the day file is gone and was not deleted by the Handler's clean-up"]


def test_a_break_the_handler_accepted_passes_again_and_is_counted(tmp_path):
    write(tmp_path, 6)
    edit(tmp_path, "item2", "tampered")
    assert logchain.accept(tmp_path, [tmp_path / DAY]) == 1                       # what the Handler's Accept breaks button does
    r = cc.run(config(tmp_path))
    assert r.status == "PASS" and "1 accepted break(s)" in r.details[0]
    edit(tmp_path, "tampered", "tampered again")
    assert cc.run(config(tmp_path)).status == "FAIL"                              # a different change is reported again


def test_rows_from_before_the_chain_are_not_breaks_but_a_log_with_no_chain_warns(tmp_path):
    (tmp_path / DAY).write_text("\n".join(json.dumps({"record_id": f"o{i}", "command": "old"}) for i in range(3)) + "\n", encoding="utf-8")
    r = cc.run(config(tmp_path))
    assert r.status == "WARN" and "has not started" in r.message and "3 older row(s)" in r.details[0]
    write(tmp_path, 2)
    assert cc.run(config(tmp_path)).status == "PASS"


def test_a_damaged_heads_file_warns_and_is_left_alone(tmp_path):
    write(tmp_path, 4)
    (tmp_path / logchain.HEADS_NAME).write_text("{broken", encoding="utf-8")
    before = snapshot(tmp_path)
    r = cc.run(config(tmp_path))
    assert r.status == "WARN" and "damaged" in r.message
    assert snapshot(tmp_path) == before                                          # read-only: no .bad, no new file


def test_a_missing_folder_or_a_folder_without_day_files_is_skipped_with_the_setting_named(tmp_path):
    for folder in (tmp_path / "nope", tmp_path):
        r = cc.run(config(folder))
        assert r.status == "SKIP" and "checks.ai_activity_chain.activity_dir" in r.message


def test_only_the_newest_max_files_are_read(tmp_path):
    for d in (1, 2, 3):
        write(tmp_path, 2, name=f"ai-activity-2026-01-0{d}.jsonl")
    edit(tmp_path, "item0", "tampered", name="ai-activity-2026-01-01.jsonl")
    assert cc.run(config(tmp_path, max_files=2)).status == "PASS"                 # the oldest file is outside the window
    assert cc.run(config(tmp_path, max_files=3)).status == "FAIL"


def test_many_breaks_give_the_real_total_and_list_only_the_first_few(tmp_path):
    for name in (DAY, "ai-activity-2026-01-11.jsonl"):
        write(tmp_path, 40, name=name)
        for i in range(0, 40, 2):
            edit(tmp_path, f'"item{i}"', f'"x{i}"', name=name)
    r = cc.run(config(tmp_path))
    assert r.status == "FAIL" and "40 chain break(s)" in r.message                 # 20 in each file, not the 5 logchain lists per file
    assert len(r.details) == cc.SHOWN + 1 and r.details[-1] == "... and 30 more"  # 5 + 5 listed, 30 not listed


def test_the_check_never_writes_anything(tmp_path):
    write(tmp_path, 5)
    edit(tmp_path, "item1", "tampered")
    before = snapshot(tmp_path)
    cc.run(config(tmp_path))
    assert snapshot(tmp_path) == before


def test_settings_default_and_can_be_overridden():
    assert cc._cfg({})["max_files"] == 200 and cc._cfg({})["max_cache_age_seconds"] == 21600 and cc._cfg({})["activity_dir"].endswith("ai-activity")
    assert cc._cfg({"checks": {"ai_activity_chain": {"max_files": 5}}})["max_files"] == 5
    assert cc.run({"checks": {"ai_activity_chain": {"activity_dir": "C:\\no\\such\\folder\\x", "severity": "LOW"}}}).severity == "LOW"


# ---- unchanged day files are not read again ---------------------------------------------------------------------------------

import os  # noqa: E402


def cached_config(folder, **extra):
    return {"checks": {"ai_activity_chain": {"activity_dir": str(folder), "max_cache_age_seconds": 3600, **extra}}}


class Counter:
    """Counts the day files logchain really verifies."""
    def __init__(self, monkeypatch):
        self.names = []
        real = logchain.verify_file
        monkeypatch.setattr(logchain, "verify_file", lambda path, *a, **k: (self.names.append(Path(path).name), real(path, *a, **k))[1])


def test_a_second_scan_reads_only_the_files_that_changed(tmp_path, monkeypatch):
    write(tmp_path, 4, name="ai-activity-2026-01-10.jsonl")
    write(tmp_path, 4, name="ai-activity-2026-01-11.jsonl")
    counter = Counter(monkeypatch)
    first = cc.run(cached_config(tmp_path))
    assert first.status == "PASS" and sorted(counter.names) == ["ai-activity-2026-01-10.jsonl", "ai-activity-2026-01-11.jsonl"]
    assert "2 read this scan, 0 unchanged" in first.details[0]
    counter.names.clear()
    second = cc.run(cached_config(tmp_path))
    assert second.status == "PASS" and counter.names == [] and "0 read this scan, 2 unchanged" in second.details[0]
    assert "8 chained row(s) in 2 file(s)" in second.message                      # same answer, no reading
    write(tmp_path, 2, start=4, name="ai-activity-2026-01-11.jsonl")                # the Handler appends to today's file
    counter.names.clear()
    third = cc.run(cached_config(tmp_path))
    assert third.status == "PASS" and counter.names == ["ai-activity-2026-01-11.jsonl"] and "10 chained row(s)" in third.message


def test_an_edit_is_seen_even_when_the_file_was_cached(tmp_path):
    write(tmp_path, 5)
    assert cc.run(cached_config(tmp_path)).status == "PASS"
    edit(tmp_path, "item2", "item9")                                               # same size; the modification time moves on
    st = Path(tmp_path, DAY).stat()
    os.utime(Path(tmp_path, DAY), ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    r = cc.run(cached_config(tmp_path))
    assert r.status == "FAIL" and "changed" in "".join(r.details)


def test_the_heads_file_changing_makes_a_cached_file_be_read_again(tmp_path, monkeypatch):
    write(tmp_path, 5)
    cc.run(cached_config(tmp_path))
    heads = logchain.load_heads(tmp_path)
    heads["files"][DAY]["head"] = "f" * 64                                         # the heads file now says the file ended with a row that is not there: a cut
    logchain.save_heads(tmp_path, heads)
    counter = Counter(monkeypatch)
    r = cc.run(cached_config(tmp_path))
    assert counter.names == [DAY] and r.status == "FAIL"


def test_a_cached_result_is_not_trusted_past_the_cache_age(tmp_path, monkeypatch):
    write(tmp_path, 5)
    cache = {}
    counter = Counter(monkeypatch)
    folder = Path(tmp_path)
    files = sorted(folder.glob(logchain.DEFAULT_PATTERN))
    cc.verified_report(folder, files, 100, cache, now=1000.0)
    cc.verified_report(folder, files, 100, cache, now=1050.0)
    assert counter.names == [DAY]                                                  # second call was inside the age
    cc.verified_report(folder, files, 100, cache, now=1101.0)
    assert counter.names == [DAY, DAY]                                             # past the age: read again
    cc.verified_report(folder, files, 0, cache, now=1102.0)
    cc.verified_report(folder, files, 0, cache, now=1102.0)
    assert counter.names == [DAY] * 4                                              # age 0: always read


def test_a_file_that_leaves_the_window_leaves_the_cache(tmp_path):
    write(tmp_path, 3, name="ai-activity-2026-01-10.jsonl")
    write(tmp_path, 3, name="ai-activity-2026-01-11.jsonl")
    cache, folder = {}, Path(tmp_path)
    both = sorted(folder.glob(logchain.DEFAULT_PATTERN))
    cc.verified_report(folder, both, 100, cache)
    cc.verified_report(folder, both[1:], 100, cache)
    assert sorted(cache[str(folder)]) == ["ai-activity-2026-01-11.jsonl"]


def test_a_size_change_with_the_modification_time_put_back_is_seen(tmp_path):
    write(tmp_path, 5)
    assert cc.run(cached_config(tmp_path)).status == "PASS"
    path = Path(tmp_path, DAY)
    st = path.stat()
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"record_id": "x", "command": "added by hand"}) + "\n")      # a row with no chain value
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))                                  # timestamp put back: only the size gives it away
    assert cc.run(cached_config(tmp_path)).status == "FAIL"


def test_accepting_a_break_clears_a_cached_fail_without_the_file_changing(tmp_path):
    write(tmp_path, 5)
    edit(tmp_path, "item2", "item9")
    assert cc.run(cached_config(tmp_path)).status == "FAIL"
    assert logchain.accept(tmp_path, [Path(tmp_path, DAY)]) == 1                         # the day file itself is not touched
    r = cc.run(cached_config(tmp_path))
    assert r.status == "PASS" and "1 accepted break(s)" in r.details[0]


def test_cache_age_zero_reads_every_file_on_every_scan(tmp_path, monkeypatch):
    write(tmp_path, 3)
    counter = Counter(monkeypatch)
    cc.run(config(tmp_path))
    cc.run(config(tmp_path))
    assert counter.names == [DAY, DAY]
