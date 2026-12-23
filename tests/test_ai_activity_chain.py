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
    return {"checks": {"ai_activity_chain": {"activity_dir": str(folder), **extra}}}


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
    assert "Accept breaks" in r.remediation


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
    assert cc._cfg({})["max_files"] == 35 and cc._cfg({})["activity_dir"].endswith("ai-activity")
    assert cc._cfg({"checks": {"ai_activity_chain": {"max_files": 5}}})["max_files"] == 5
    assert cc.run({"checks": {"ai_activity_chain": {"activity_dir": "C:\\no\\such\\folder\\x", "severity": "LOW"}}}).severity == "LOW"
