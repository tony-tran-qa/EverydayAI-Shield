"""The AI service lines inside the ai_service_block row of the Configure tab, on a real (transparent) Tk window. The firewall is never touched."""
import types

import pytest

pytest.importorskip("tkinter")
import ai_block as ab  # noqa: E402
from tests import test_config_tab_gui as base  # noqa: E402
from tests.test_ai_block import SVC, as_windows  # noqa: E402
from tests.test_config_tab_gui import root, shield  # noqa: E402,F401  (fixtures)

EXES = ["C:\\x\\Tool\\tool.exe"]
OTHER = ab.Service("other", "Other", ports=(1,))
WEB = ab.Service("web", "Web", sites=("example.com",))
NEW = ("_render_ai_block", "_fill_ai_block", "_change_ai_block", "_apply_ai_block", "_ai_block_done")


@pytest.fixture
def tab(shield, root, monkeypatch):                                    # noqa: F811
    box = types.SimpleNamespace(have=[], pages={}, services=[SVC, OTHER], asked=[], answer=True, warned=[], applied=[], problem=None, approvals=[], saved=[], scans=[])
    monkeypatch.setattr(ab, "load_services", lambda: box.services)
    monkeypatch.setattr(ab, "read_rules", lambda: box.have)
    monkeypatch.setattr(ab, "read_pages", lambda: box.pages)
    monkeypatch.setattr(ab, "programs_of", lambda s: EXES if s is SVC else [])
    monkeypatch.setattr(ab, "record_approval", lambda one: box.approvals.append((one.service.id, one.wanted)))

    def apply(one):
        box.applied.append(one)
        if box.problem:
            raise ab.BlockError(box.problem)
        if one.service is WEB:
            box.pages = {(p.browser, p.number): p.site for p in ab.pages_for(WEB)} if one.wanted else {}
            return
        box.have = [as_windows(r) for r in ab.rules_for(SVC, EXES)] if one.wanted else []
    monkeypatch.setattr(ab, "apply", apply)
    monkeypatch.setattr(shield.messagebox, "askyesno", lambda title, text, **k: box.asked.append(text) or box.answer)
    monkeypatch.setattr(shield.messagebox, "showwarning", lambda title, text, **k: box.warned.append(text))
    monkeypatch.setattr(shield, "save_config", lambda config, path: box.saved.append(list(ab.wanted(config))))
    monkeypatch.setattr(shield.threading, "Thread", lambda target, args, daemon: types.SimpleNamespace(start=lambda: target(*args)))
    monkeypatch.setattr(base, "METHODS", base.METHODS + NEW)

    def build(block, width=1000):
        config = {"checks": {ab.CHECK_ID: {"enabled": True, "severity": "HIGH", "description": "d " * 60, "block": block}}, "scan_interval_seconds": 180}
        box.app = base.build(shield, root, width=width, config=config)
        box.app.engine = types.SimpleNamespace(run_now=lambda changed=False: box.scans.append(1))
        root.update()
        return box
    return build


def texts(box):
    return [w.cget("text") for w in base.walk(box.app._ab_box) if w.winfo_class() in ("Label", "Checkbutton")]


def tick(box):
    return next(w for w in base.walk(box.app._ab_box) if w.winfo_class() == "Checkbutton")


def apply_buttons(box):
    return [w for w in base.walk(box.app._ab_box) if type(w).__name__ == "RoundButton"]


@pytest.mark.parametrize("width", [700, 1000, 1500])
def test_the_lines_fit(tab, width):
    box = tab(["tool"], width)
    assert texts(box)[:3] == ["└ Tool", ab.STATUS["apply"], "Block"] and texts(box)[-1] == "Not installed here: Other"
    edge = box.app._ab_box.winfo_rootx() + box.app._ab_box.winfo_width()
    for w in base.walk(box.app._ab_box):
        if w.winfo_class() in ("Label", "Checkbutton"):
            assert w.winfo_width() >= w.winfo_reqwidth() and w.winfo_rootx() + w.winfo_width() <= edge
    assert len(apply_buttons(box)) == 1


def test_apply_asks_with_the_rules_writes_the_yes_down_and_changes(tab, root):          # noqa: F811
    box = tab(["tool"])
    box.app._change_ai_block("tool", None)
    root.update()
    assert "TCP port 11434" in box.asked[0] and EXES[0] in box.asked[0] and box.approvals == [("tool", True)]
    assert len(box.applied) == 1 and box.saved == [] and box.scans == [1] and not box.warned
    assert ab.STATUS["blocked"] in texts(box) and not apply_buttons(box) and box.app._ab_vars["tool"].get()


def test_a_no_changes_nothing(tab, root):                                               # noqa: F811
    box = tab([])
    box.answer = False
    tick(box).invoke()
    root.update()
    assert box.asked and not (box.applied or box.approvals or box.saved) and box.app._ab_vars["tool"].get() is False and ab.wanted(box.app.config) == []


def test_ticking_saves_the_setting_and_unticking_takes_the_rules_out(tab, root):        # noqa: F811
    box = tab([])
    tick(box).invoke()
    root.update()
    assert box.saved == [["tool"]] and box.have
    tick(box).invoke()
    root.update()
    assert box.saved == [["tool"], []] and box.have == [] and box.approvals == [("tool", True), ("tool", False)] and ab.STATUS["off"] in texts(box)


def test_without_administrator_rights_the_line_says_so_and_can_be_applied_later(tab, root):   # noqa: F811
    box = tab(["tool"])
    box.problem = "You did not give administrator rights. Nothing was changed."
    box.app._change_ai_block("tool", None)
    root.update()
    assert box.warned == [box.problem] and len(apply_buttons(box)) == 1 and box.scans == [] and box.app._ab_busy is False


def test_no_record_no_change(tab, root, monkeypatch):                                   # noqa: F811
    box = tab([])

    def refuse(_one):
        raise ab.BlockError("not written down")
    monkeypatch.setattr(ab, "record_approval", refuse)
    tick(box).invoke()
    root.update()
    assert box.warned == ["not written down"] and not box.applied and not box.saved and box.app._ab_vars["tool"].get() is False


def test_a_service_that_is_not_installed_needs_no_question(tab, root):                  # noqa: F811
    box = tab([])
    box.app._change_ai_block("other", True)
    root.update()
    assert not box.asked and box.saved == [["other"]] and ab.STATUS["absent"] in texts(box)


def test_a_second_click_waits_for_the_first(tab, root):                                 # noqa: F811
    box = tab(["tool"])
    box.app._ab_busy = True
    box.app._change_ai_block("tool", None)
    assert not box.asked


def test_rules_that_cannot_be_read(tab, monkeypatch):
    box = tab(["tool"])

    def fail():
        raise OSError("x")
    monkeypatch.setattr(ab, "read_rules", fail)
    box.app._fill_ai_block()
    assert texts(box) == ["The rules could not be read (OSError)"]


def test_a_web_site_is_offered_unblocked_and_goes_on_and_off_with_a_yes(tab, root):     # noqa: F811
    box = tab([])
    box.services = [WEB]
    box.app._fill_ai_block()
    root.update()
    assert texts(box) == ["└ Web", ab.STATUS["off"], "Block"]
    tick(box).invoke()
    root.update()
    assert "Chrome: example.com" in box.asked[0] and "Edge: example.com" in box.asked[0] and box.saved == [["web"]] and ab.STATUS["blocked"] in texts(box)
    tick(box).invoke()
    root.update()
    assert "will open again" in box.asked[1] and box.pages == {} and box.approvals == [("web", True), ("web", False)] and ab.STATUS["off"] in texts(box)
