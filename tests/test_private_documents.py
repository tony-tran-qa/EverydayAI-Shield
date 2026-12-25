"""Internal documents stay out of the public repository: no tracked file may carry the internal mark or sit in an internal folder."""
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
WORD = (".doc", ".docx", ".docm", ".dotx")                # compressed, so a mark inside is not seen: none of them may be there
MARK = "INTERNAL DOCUMENT" + ": DO NOT PUBLISH"          # written in two parts, so this file does not match itself


def problems(root, names):
    out = [n for n in names if any(part.lower() == "internal" for part in Path(n).parts[:-1]) or Path(n).suffix.lower() in WORD]
    for name in names:
        try:
            head = (root / name).read_bytes()[:4000]
        except OSError:
            continue
        if MARK.encode() in head:
            out.append(name)
    return out


def test_no_tracked_file_is_an_internal_document():
    done = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True)
    if done.returncode:
        pytest.skip("not a git checkout")
    assert problems(ROOT, [n for n in done.stdout.decode("utf-8").split("\0") if n]) == []


def test_the_guard_finds_a_marked_file_and_an_internal_folder(tmp_path):
    (tmp_path / "INTERNAL").mkdir()
    (tmp_path / "INTERNAL" / "a.md").write_text("x")
    (tmp_path / "b.md").write_text(f"# Title\n\n{MARK}\n")
    (tmp_path / "c.md").write_text("ordinary")
    assert problems(tmp_path, ["INTERNAL/a.md", "b.md", "c.md", "gone.md", "docs/Some.DOCX"]) == ["INTERNAL/a.md", "docs/Some.DOCX", "b.md"]


@pytest.mark.parametrize("name", ["eShield_Technical_Doc.docx", "EverydayAI-Shield_Technical_Doc.docx", "docs/another.docx", "~$hield_Technical_Doc.docx", "_backup/eShield_Technical_Doc.docx.bak-20260101a"])
def test_git_leaves_word_files_out(name):
    done = subprocess.run(["git", "check-ignore", "-q", "--no-index", name], cwd=ROOT, capture_output=True)
    if done.returncode == 128:
        pytest.skip("not a git checkout")
    assert done.returncode == 0
