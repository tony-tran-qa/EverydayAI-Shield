import types

import about
import build_info

V = types.SimpleNamespace(APP_NAME="EverydayAI-Shield", __version__="1.2.1.0", AUTHOR="Tony Tran")


def test_rows_have_product_version_source_author_and_help():
    rows = about.about_rows(V, {"commit": "a" * 40, "short": "aaaaaaa", "branch": "main", "origin": "git"})
    assert [r[0] for r in rows] == ["Product", "Version", "Source version", "Author", "Help"]
    d = dict(rows)
    assert d["Product"] == "EverydayAI-Shield - AI Security Monitor Tool" and d["Version"] == "1.2.1.0"
    assert d["Source version"] == "aaaaaaa (main)" and d["Author"] == "Tony Tran" and "README.md" in d["Help"]


def test_source_version_says_not_available_when_unknown():
    assert dict(about.about_rows(V, {"commit": ""}))["Source version"] == build_info.NOT_AVAILABLE


def test_as_text_is_one_line_per_row():
    assert about.as_text([("A", "1"), ("B", "2")]) == "A: 1\nB: 2"


def test_the_real_version_module_has_the_author():
    import version
    assert version.AUTHOR == "Tony Tran" and about.about_rows(version, {"commit": ""})[1][1] == version.__version__
