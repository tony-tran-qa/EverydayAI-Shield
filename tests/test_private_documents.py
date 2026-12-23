"""Internal documents stay out of the public repository: no tracked file may carry the internal mark or sit in an internal folder."""
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
MARK = "INTERNAL DOCUMENT" + ": DO NOT PUBLISH"          # written in two parts, so this file does not match itself


def problems(root, names):
    out = [n for n in names if any(part.lower() == "internal" for part in Path(n).parts[:-1])]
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
    assert problems(tmp_path, ["INTERNAL/a.md", "b.md", "c.md", "gone.md"]) == ["INTERNAL/a.md", "b.md"]
