"""The recovery sheet: which accounts come first, and what is on the page. No real account file is looked at."""
import html
import os
import re
from datetime import date, timedelta
from pathlib import Path

import pytest

import recovery as rc

DAY = date(2026, 12, 23)


def account(name="Tool", signs=("%HOMEX%\\.tool\\login*.json",), steps=("End <all> sessions",), links=(("Help", "https://example.com/a?b=1&c=2"),), checked=DAY):
    return rc.Account(name, signs, steps, links, checked)


@pytest.fixture
def pc(tmp_path):
    (tmp_path / ".tool").mkdir()
    return {"HOMEX": str(tmp_path), "USERPROFILE": str(tmp_path)}


def test_signs_are_files_that_are_there(pc, tmp_path):
    one = account()
    assert not rc.here(one, pc) and not rc.here(one, {})
    (tmp_path / ".tool" / "login1.json").write_text("SECRET")
    assert rc.here(one, pc) and not rc.here(account(signs=()), pc)
    assert rc.here(account(signs=("%NOT_SET%\\x", "%HOMEX%\\.tool")), pc)


def test_accounts_found_here_come_first_and_nothing_from_inside_is_shown(pc, tmp_path):
    (tmp_path / ".tool" / "login1.json").write_text("SECRET")
    path = rc.make(env=pc, today=DAY, accounts=[account("Other", signs=("%HOMEX%\\none",)), account("Mine")])
    text = path.read_text(encoding="utf-8")
    assert path == tmp_path / "EverydayAI" / "recovery" / "recovery-sheet.html" and [p.name for p in path.parent.iterdir()] == ["recovery-sheet.html"]
    assert text.index("signs of use on this PC") < text.index("<h2>Mine</h2>") < text.index("If you also use") < text.index("<h2>Other</h2>") < text.index("After that")
    assert "SECRET" not in text and str(tmp_path) not in text and "End &lt;all&gt; sessions" in text and 'href="https://example.com/a?b=1&amp;c=2" rel="noreferrer">https://example.com/a?b=1&amp;c=2</a>' in text
    assert "<script" not in text and not re.search(r'(src=|url\(|<link|@import)', text)


def test_nothing_found_and_everything_found(pc, tmp_path):
    none = rc.make(tmp_path / "o", env={}, today=DAY, accounts=[account()]).read_text(encoding="utf-8")
    assert "No account of a known AI tool shows signs of use" in none
    (tmp_path / ".tool" / "login.json").write_text("")
    every = rc.make(tmp_path / "o", env=pc, today=DAY, accounts=[account()]).read_text(encoding="utf-8")
    assert "If you also use" not in every and "No account of" not in every


@pytest.mark.parametrize("days, old", [(0, False), (180, False), (181, True)])
def test_old_steps_say_so(days, old):
    assert ("That is a while ago" in rc.page([account()], [], DAY + timedelta(days=days))) is old


def test_the_real_list_is_complete():
    accounts = rc.load()
    assert [a.name.split()[0] for a in accounts] == ["Claude", "OpenAI", "GitHub", "Google", "Cursor", "Cline"]
    for a in accounts:
        assert a.signs and a.steps and isinstance(a.checked, date) and all(s.startswith("%") for s in a.signs)
        assert len({address for _l, address in a.links}) == len(a.links) and (a.links or a.name.startswith("Cline"))
    text = rc.page(accounts, [], DAY)
    for a in accounts:
        assert html.escape(a.name) in text and all(html.escape(s) in text for s in a.steps)
    assert all(title in text for title, _t in (*rc.FIRST, *rc.AFTER))


def test_every_ai_login_file_belongs_to_an_account():
    """A tool that ai_login_files knows must not be missing on the sheet."""
    text = (Path(rc.BASE_DIR) / "checks" / "check_ai_login_files.py").read_text(encoding="utf-8")
    known = set(re.findall(r'\("([^"%]+)", "%', text))
    covered = {"Claude Code": "Claude", "Claude Desktop": "Claude", "Codex": "OpenAI", "Gemini CLI": "Google", "Cursor": "Cursor",
               "VS Code (Copilot and other AI extensions)": "GitHub", "Cline": "Cline", "Continue": "Cline"}
    assert known == set(covered) and set(covered.values()) == {a.name.split()[0] for a in rc.load()}


def test_only_https_links(tmp_path):
    bad = tmp_path / "a.toml"
    bad.write_text('[[account]]\nname="x"\nsigns=[]\nsteps=[]\nchecked=2026-01-01\nlinks=[["a","javascript:1"]]\n')
    with pytest.raises(ValueError):
        rc.load(bad)


def test_the_default_place():
    assert rc.default_out({"USERPROFILE": "U"}) == Path("U/EverydayAI/recovery") and rc.default_out({"HOME": "/h"}) == Path("/h/EverydayAI/recovery")
    assert os.path.isfile(rc.ACCOUNTS)
