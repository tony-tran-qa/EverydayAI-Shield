"""own_files.py: a change that something else made in Shield's own small files is noticed, named, and can be put back."""
import json
import threading

import pytest

import own_files as of
import state_file


@pytest.fixture
def pc(tmp_path):
    class Pc:
        journal, folder = tmp_path / "history" / "own_files.json", tmp_path / "history"
        accepted, settings = folder / "accepted.json", tmp_path / "config.json"

        def start(self):
            of.start(self.journal, (self.settings, tmp_path / "config.local.json"))

        def by_hand(self, path, change):
            data = json.loads(path.read_text(encoding="utf-8"))
            change(data)
            path.write_text(json.dumps(data), encoding="utf-8")
    box = Pc()
    box.settings.write_text(json.dumps({"checks": {"one": {"enabled": True, "hours": 24, "list": ["a"]}, "two": {"enabled": True}}}), encoding="utf-8")
    box.start()
    state_file.write(box.accepted, {"known": {"x": {"reason": "mine"}}})
    yield box
    of.stop()


def test_what_shield_writes_itself_is_no_change(pc):
    assert of.look() == [] and of.watching() == 2
    state_file.write(pc.accepted, {"known": {}})
    assert of.look() == [] and json.loads(pc.journal.read_text())[str(pc.accepted)]["sha"][0] == of._sha(pc.accepted.read_bytes())
    pc.start()
    assert of.look() == [] and of.watching() == 2


def test_a_line_that_something_else_adds_is_named_and_can_be_put_back(pc):
    before = pc.accepted.read_bytes()
    pc.by_hand(pc.accepted, lambda d: d["known"].update(evil={"reason": "it is fine", "date": "today"}))
    one, = of.look()
    assert (one.path, one.running, one.what) == (str(pc.accepted), True, ("added: known > evil",)) and "it is fine" not in str(one.what) and one.when.startswith("20")
    assert of.look() == [one] and of.can_put_back(one)                      # it stays until somebody settles it
    of.put_back(one.path, one.found)
    assert pc.accepted.read_bytes() == before and of.look() == [] and not list(pc.folder.glob("*.back"))
    pc.start()
    assert of.look() == []


def test_a_change_is_not_lost_when_shield_writes_the_same_file_after_it(pc):
    pc.by_hand(pc.accepted, lambda d: d["known"].update(evil={}))
    data = json.loads(pc.accepted.read_text())
    data["known"]["own"] = {}
    state_file.write(pc.accepted, data)                                      # Shield read the added line too, and writes it back with its own
    one, = of.look()
    assert one.what == ("added: known > evil",) and not of.can_put_back(one)
    with pytest.raises(ValueError):
        of.put_back(one.path, one.found)
    pc.start()                                                               # and not by a restart either
    again, = of.look()
    assert again.path == one.path and not again.running
    assert of.settle(one.path, again.found) and not of.settle(one.path, again.found) and of.look() == []
    pc.start()
    assert of.look() == []


def test_two_changes_after_each_other_are_told_together(pc):
    pc.by_hand(pc.accepted, lambda d: d["known"].update(evil={}))
    of.look()
    pc.by_hand(pc.accepted, lambda d: d["known"].pop("x"))
    one, = of.look()
    assert one.what == ("added: known > evil", "taken out: known > x")
    of.put_back(one.path, one.found)
    assert list(json.loads(pc.accepted.read_text())["known"]) == ["x"]


def test_only_the_change_that_was_shown_is_settled_or_put_back(pc):
    pc.by_hand(pc.accepted, lambda d: d["known"].update(mine={}))
    shown, = of.look()
    pc.by_hand(pc.accepted, lambda d: d["known"].update(evil={}))               # while the owner reads
    with pytest.raises(ValueError, match="again"):
        of.settle(shown.path, shown.found)
    with pytest.raises(ValueError):
        of.put_back(shown.path, shown.found)
    now, = of.look()
    assert now.what == ("added: known > mine", "added: known > evil") and of.settle(now.path, now.found) and of.look() == []


def test_the_first_start_remembers_the_settings_already(tmp_path):
    settings, journal = tmp_path / "config.json", tmp_path / "not there yet" / "own_files.json"
    settings.write_text('{"checks": {"one": {"enabled": true, "word": "private words"}}}')
    try:
        of.start(journal, (settings,))
        assert "private words" not in journal.read_text() and "enabled" in journal.read_text()
        of.stop()
        settings.write_text("{")                                                # nothing that can be compared: it is told, and it is no update
        of.start(journal, (settings,))
        one, = of.look()
        assert one.what == () and not one.running and not one.only_new_checks
        of.stop()
        assert of.look() == []
    finally:
        of.stop()


def test_what_was_changed_while_shield_was_closed(pc):
    of.stop()
    assert of.watching() == 0 and of.look() == []
    pc.by_hand(pc.accepted, lambda d: d["known"].update(evil={}))
    pc.by_hand(pc.settings, lambda d: (d["checks"]["one"].update(enabled=False, hours=1, list=["a", "b", "c"]), d["checks"].pop("two")))
    pc.start()
    found = {c.path: c for c in of.look()}
    assert found[str(pc.accepted)].what == () and not found[str(pc.accepted)].running and not of.can_put_back(found[str(pc.accepted)])
    assert found[str(pc.settings)].what == ("taken out: checks > two", "changed: checks > one > enabled: true -> false", "changed: checks > one > hours: 24 -> 1", "changed: checks > one > list: 2 added, 0 taken out")
    pc.start()
    assert len(of.look()) == 2                                               # still not settled
    for c in found.values():
        of.settle(c.path, c.found)
    pc.start()
    assert of.look() == []


def test_an_update_that_only_adds_the_settings_of_a_new_check_is_told_apart(pc):
    of.stop()
    pc.by_hand(pc.settings, lambda d: d["checks"].update(three={"enabled": True, "severity": "HIGH"}))
    pc.start()
    one, = of.look()
    assert one.what == ("added: checks > three",) and one.only_new_checks
    for change in (lambda d: d["checks"]["one"].update(more=1), lambda d: d.update(new={}), lambda d: d["checks"]["one"].update(enabled=False)):
        pc.by_hand(pc.settings, change)
        assert not of.look()[0].only_new_checks
    state_file.write(pc.folder / "other.json", {"checks": {}})
    pc.by_hand(pc.folder / "other.json", lambda d: d["checks"].update(three={}))
    assert not next(c for c in of.look() if c.path.endswith("other.json")).only_new_checks              # only in a settings file


def test_a_pc_that_stops_while_a_file_is_written_is_no_false_alarm(pc):
    old = pc.accepted.read_bytes()
    with pytest.raises(KeyboardInterrupt), of.writing(pc.accepted, b'{"new": 1}'):
        raise KeyboardInterrupt
    assert of.look() == [] and of.watching() == 2                             # nothing was put in place
    pc.start()                                                               # the journal names both, the old one is still there
    assert of.look() == [] and pc.accepted.read_bytes() == old
    with of.writing(pc.accepted, b'{"new": 1}'):
        pc.accepted.write_bytes(b'{"new": 1}')
    pc.start()
    assert of.look() == []


def test_a_new_file_that_could_not_be_written_is_not_watched(pc):
    with pytest.raises(OSError), of.writing(pc.folder / "never.json", b"{}"):
        raise OSError
    assert of.watching() == 2


def test_a_file_that_is_gone_or_was_never_there_is_no_change(pc):
    pc.accepted.unlink()
    assert of.look() == [] and not of.settle("nothing", "")
    pc.start()
    assert of.look() == [] and of.watching() == 1 and not of.settle(str(pc.journal), "")
    with pytest.raises(ValueError):
        of.put_back("nothing", "")


@pytest.mark.parametrize("row", ["", "1", "{}", '{"sha": []}', '{"sha": 7}'])
def test_an_odd_journal_is_no_journal(pc, row):
    pc.journal.write_text("{" if not row else json.dumps({str(pc.settings): json.loads(row)}))
    pc.start()
    assert of.look() == [] and of.watching() == 1


def test_a_journal_that_cannot_be_written_does_not_stop_shield(pc, monkeypatch):
    monkeypatch.setattr(of.Path, "write_text", lambda *a, **k: (_ for _ in ()).throw(PermissionError()))
    state_file.write(pc.accepted, {"known": {}})
    assert of.look() == [] and json.loads(pc.accepted.read_text()) == {"known": {}}


def test_what_is_saved_as_text_is_not_watched(pc):
    state_file.save(pc.folder / "page.html", "x")
    assert of.watching() == 2


def test_a_large_file_is_compared_but_cannot_be_put_back(pc, monkeypatch):
    monkeypatch.setattr(of, "KEEP", 40)
    state_file.write(pc.accepted, {"known": "x" * 50})
    pc.accepted.write_text(json.dumps({"known": "y" * 50}))
    one, = of.look()
    assert one.what == () and not of.can_put_back(one)


def test_a_file_without_a_readable_time(pc, monkeypatch):
    pc.by_hand(pc.accepted, lambda d: d.update(evil=1))
    monkeypatch.setattr(of.os, "stat", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    assert of._time(str(pc.accepted)) == "no readable time"


def test_the_names_of_what_is_different():
    def told(a, b):
        return of.differences(of.flat(json.dumps(a).encode()), of.flat(json.dumps(b).encode()))
    assert told({"a": 1}, {"a": 1}) == [] and told({"a": 1}, {"a": True}) == ["changed: a: 1 -> true"] and told({"a": "secret"}, {"a": "other"}) == ["changed: a"] and told({"a": 1.5}, {"a": "x"}) == ["changed: a"]
    assert told({"a": [1, 2]}, {"a": [2, 3, 4]}) == ["changed: a: 2 added, 1 taken out"] and told({"a": [1]}, {"a": 1}) == ["changed: a"] == told({"a": 1}, {"a": [1]})
    assert told({}, {"n": {"a": 1, "b": {"c": 2}}}) == ["added: n"] and len(told({}, {str(n): n for n in range(of.SHOWN)})) == of.SHOWN
    assert told({"a": {"b": {"c": 1}}}, {"a": {"b": {"c": 1, "d": {"e": 1, "f": 2}}}}) == ["added: a > b > d"] and told({"a": {}}, {"a": {"b": 1}}) == ["added: a > b"] and told({"a": {"b": 1}}, {"a": {}}) == ["taken out: a > b"] and told({"a": 1}, {"a": {"b": 1}}) == ["added: a > b"]
    assert told({"ab": 1}, {"ab": 1, "a": 2}) == ["added: a"]
    many = told({}, {str(n): n for n in range(20)})
    assert len(many) == of.SHOWN + 1 and many[-1].startswith("... and ")
    assert of.flat(b"{") is None and of.differences(None, {}) == [] == of.differences({}, None) and told([1], [2]) == ["changed: the whole file: 1 added, 1 taken out"]
    assert told({"a": 1}, {}) == ["taken out: a"] and told({}, []) == ["added: the whole file"]
    deep = {"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}}
    assert list(of.flat(json.dumps(deep).encode())) == ["a > b > c > d > e"]
    assert of.flat(b'{"a": [{"x": 1, "y": 2}]}') == of.flat(b'{"a": [{"y": 2, "x": 1}]}') and "secret" not in str(of.flat(b'{"a": "secret", "b": ["secret"]}'))


def test_many_writers_at_once_are_no_change(pc):
    stop, wrong = threading.Event(), []

    def write(n):
        for k in range(30):
            state_file.write(pc.folder / f"f{n}.json", {"k": k})

    def look():
        while not stop.is_set():
            wrong.extend(of.look())
    looking = threading.Thread(target=look)
    writers = [threading.Thread(target=write, args=(n,)) for n in range(4)]
    looking.start()
    for t in writers:
        t.start()
    for t in writers:
        t.join()
    stop.set()
    looking.join()
    assert wrong == [] and of.look() == [] and of.watching() == 6


def test_without_a_start_nothing_is_watched_and_nothing_written(tmp_path):
    of.stop()
    state_file.write(tmp_path / "a.json", {})
    (tmp_path / "a.json").write_text("[]")
    assert of.look() == [] and of.watching() == 0 and [p.name for p in tmp_path.iterdir()] == ["a.json"]
