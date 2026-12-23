"""
Tests for version.py - the version number is written in one place and the interface reads it from there.
"""

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import version  # noqa: E402


def test_the_version_is_four_whole_numbers():
    assert re.fullmatch(r"\d+\.\d+\.\d+\.\d+", version.__version__)
    assert version.version_tuple() == tuple(int(x) for x in version.__version__.split("."))


def test_this_release_is_1_2_1_1():
    assert version.__version__ == "1.2.1.1"


@pytest.mark.parametrize("bad", ["1.0", "1.2.0", "1.2.0.0.1", "1.2.x.0", "", "v1.2.0.0", "1.2.0.-1"])
def test_a_version_that_is_not_four_whole_numbers_is_refused(bad):
    with pytest.raises(ValueError):
        version.version_tuple(bad)


def test_display_names_the_app_and_the_version():
    assert version.display() == f"{version.APP_NAME} v{version.__version__}" == "EverydayAI-Shield v1.2.1.1"


def test_the_main_program_reads_the_version_and_does_not_type_one():
    text = (ROOT / "everydayai-shield.py").read_text(encoding="utf-8")
    assert "import version" in text and text.count("version.display()") >= 2
    assert not re.search(r"EverydayAI-Shield v\d", text), "a version number is typed into the interface code"


def test_the_changelog_names_this_version():
    assert f"release {version.__version__}" in (ROOT / "docs" / "CHANGELOG.md").read_text(encoding="utf-8")


def test_the_module_uses_only_the_standard_library_and_has_no_side_effects():
    source = (ROOT / "version.py").read_text(encoding="utf-8")
    assert [l for l in source.splitlines() if l.startswith(("import ", "from ")) and "__future__" not in l] == []

