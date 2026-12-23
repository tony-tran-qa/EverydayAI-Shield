"""audit_ignore.py and pip-audit-ignore.txt: the CI dependency-audit exceptions are explained and cannot be forgotten."""
import sys
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import audit_ignore as ai  # noqa: E402

REASON = "Does not affect this app because the vulnerable function is never called by it."
GOOD = f"CVE-2026-1234, GHSA-abcd-ef12-3456 | 2027-01-31 | {REASON}\n"


def test_an_entry_gives_one_ignore_pair_per_id():
    entries = ai.parse(GOOD)
    assert ai.pip_audit_args(entries, date(2026, 12, 22)) == ["--ignore-vuln", "CVE-2026-1234", "--ignore-vuln", "GHSA-abcd-ef12-3456"]
    assert entries[0].review_by == date(2027, 1, 31) and entries[0].reason == REASON and entries[0].line == 1


def test_comments_and_blank_lines_are_skipped():
    assert len(ai.parse("# note\n\n" + GOOD + "\n# more\n")) == 1 and ai.parse("# only a note\n") == []


def test_windows_line_endings_parse_the_same(tmp_path):
    """Git on Windows (and the CI runner) may check the file out with CRLF."""
    path = tmp_path / "crlf.txt"
    path.write_bytes(("# note\n" + GOOD).replace("\n", "\r\n").encode("utf-8"))
    entries = ai.load(path)
    assert [e.reason for e in entries] == [REASON] and entries[0].ids == ("CVE-2026-1234", "GHSA-abcd-ef12-3456")


def test_an_expired_entry_is_no_longer_passed_on_and_is_listed_as_expired():
    entries = ai.parse(GOOD)
    assert ai.pip_audit_args(entries, date(2027, 1, 31)) != []             # the review-by day itself still counts
    assert ai.pip_audit_args(entries, date(2027, 2, 1)) == [] and ai.expired(entries, date(2027, 2, 1)) == entries


@pytest.mark.parametrize("line, why", [
    ("CVE-2026-1234 | 2027-01-31", "expected"),
    (f"CVE-2026-1234 | 31/01/2027 | {REASON}", "YYYY-MM-DD"),
    (f"--ignore-vuln | 2027-01-31 | {REASON}", "not a CVE-"),
    (f"cve-2026-1234 | 2027-01-31 | {REASON}", "not a CVE-"),
    (f" | 2027-01-31 | {REASON}", "not a CVE-"),
    ("CVE-2026-1234 | 2027-01-31 | ok", "shorter than"),
])
def test_a_malformed_line_is_an_error_naming_the_line(line, why):
    with pytest.raises(ai.IgnoreFileError, match=why) as err:
        ai.parse("# header\n" + line + "\n")
    assert "line 2" in str(err.value)


def test_main_prints_one_argument_per_line_and_reports_errors_with_exit_2(tmp_path, capsys):
    good = tmp_path / "ok.txt"
    good.write_text(GOOD, encoding="utf-8")
    assert ai.main(today=date(2026, 12, 22), path=good) == 0
    assert capsys.readouterr().out.split() == ["--ignore-vuln", "CVE-2026-1234", "--ignore-vuln", "GHSA-abcd-ef12-3456"]
    bad = tmp_path / "bad.txt"
    bad.write_text("CVE-2026-1234 | soon | because\n", encoding="utf-8")
    assert ai.main(today=date(2026, 12, 22), path=bad) == 2 and "YYYY-MM-DD" in capsys.readouterr().err
    assert ai.main(today=date(2026, 12, 22), path=tmp_path / "missing.txt") == 2


def test_main_with_no_entries_prints_nothing(tmp_path, capsys):
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing to ignore\n", encoding="utf-8")
    assert ai.main(path=empty) == 0 and capsys.readouterr().out.strip() == ""


def test_the_real_ignore_file_is_valid_and_has_no_expired_entry():
    """Fails on the review-by date: re-check the advisory, then renew the date or delete the line."""
    entries = ai.load()
    late = ai.expired(entries, date.today())
    assert not late, "review needed: " + "; ".join(f"{', '.join(e.ids)} (review by {e.review_by})" for e in late)
