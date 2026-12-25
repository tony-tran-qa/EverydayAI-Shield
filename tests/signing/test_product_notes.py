"""Sign-And-Recognize: only what the owner allowed with his signature explains anything, and only by a genuine, recent note of the same process."""
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from own_signature import book as bk
from own_signature import hello as hl
from process_facts import Facts
from products import permits as pm
from products import sign_and_recognize as sr
from tests.support import signing_stand_in as hand
from tests.support import ROOT, load_check
from tests.support.signing import ask, press

ck = load_check("product_notes")
T = 1_770_000_000.0


@pytest.fixture
def pc(tmp_path, monkeypatch):
    class Pc:
        home, root, now, hello, app = tmp_path / "EverydayAI", tmp_path / "EverydayAI" / "products", [T], hand.StandIn(), tmp_path / "apps" / "one"

        def product(self, name="JobGuard", hosts=("web.archive.org",), why="looks up companies"):
            return sr.Product(name, hosts, why, self.app, self.root, lambda: self.now[0])

        def yes(self, *names):
            choices = dict(ask(ck, {}))
            return press(ck, {}, names or list(choices))
    box = Pc()
    box.home.mkdir()
    box.app.mkdir(parents=True)
    box.book = bk.Book(box.home / "signatures", box.hello)
    box.permits = pm.Permits(box.root, box.book, lambda: box.now[0])
    monkeypatch.setattr(ck, "_permits", lambda: box.permits)
    return box


def test_the_whole_way(pc):
    r = ck.run({})
    assert (r.status, r.severity) == ("SKIP", "MEDIUM")
    me = pc.product()
    assert me.did("web.archive.org") is False                                     # nobody said yes yet
    r = ck.run({"checks": {"product_notes": {"severity": "HIGH"}}})
    assert (r.status, r.severity, r.message) == ("WARN", "HIGH", "1 product(s) ask to be recognised") and r.details == ["[~] JobGuard asks to explain: web.archive.org. It says why: looks up companies"]
    assert pc.yes() == (False, ["There is no key yet. Make it on the card Own Signature first."])
    pc.book.new_key()
    (name, question), = ask(ck, {})
    assert name == "JobGuard" and "web.archive.org" in question and "looks up companies" in question and str(pc.app) in question
    assert pc.yes() == (True, ["S-0001: JobGuard may connect to web.archive.org."]) and pc.hello.asked == ["create", "sign"]
    assert ck.run({}).status == "PASS" and ask(ck, {}) == []
    assert me.did("Web.Archive.org.", "old copies") is True
    notes, bad = pc.permits.notes()
    assert notes == [pm.Note("JobGuard", T, os.getpid(), "web.archive.org", "old copies", str(pc.app))] and bad == 0
    r = ck.run({})
    assert r.message == "1 product(s) sign what they do" and r.details == [f"JobGuard (in {pc.app}) may explain: web.archive.org. 1 note(s) in the last hour"]
    text = "".join(p.read_text(encoding="utf-8") for p in (pc.root / "JobGuard").iterdir() if p.name != "key")
    assert (pc.root / "JobGuard" / "key").read_text() not in text


def test_a_product_that_wants_more_asks_again_and_keeps_what_it_had(pc):
    pc.book.new_key()
    pc.product()
    pc.yes()
    more = pc.product(hosts=["web.archive.org", "example.org"])
    more.did("web.archive.org")
    more.did("example.org")
    r = ck.run({})
    assert r.status == "WARN" and "example.org, web.archive.org" in r.details[0] and "1 note(s) are not genuine" in r.details[1] and "1 note(s) in the last hour" in r.details[2]
    pc.yes()
    more.did("example.org")
    assert {n.host for n in pc.permits.notes()[0]} == {"example.org"}               # a new permit has a new key


def test_one_pin_for_several_products_and_only_those_with_a_yes(pc):
    pc.book.new_key()
    for name in ("One", "Two", "Three"):
        pc.product(name, ["*"] if name == "Two" else ["a.example.org"])
    ok, said = pc.yes("One", "Two")
    assert ok and said == ["S-0001: One may connect to a.example.org; Two may connect to any website, and names each one."] and pc.hello.asked.count("sign") == 1
    assert {f.name: bool(f.permit) for f in pc.permits.look()} == {"One": True, "Two": True, "Three": False}
    assert "any website (it names each one)" in str(ck.run({}).details)
    pc.product("Two", ["*"]).did("b.example.org")
    said = "\n".join(ck.run({}).details)
    assert "a.example.org. 0 note(s)" in said and "each one). 1 note(s)" in said


def test_what_was_asked_after_the_question_is_not_signed(pc):
    pc.book.new_key()
    pc.product()
    ask(ck, {})
    pc.product(hosts=["*"])
    ok, said = press(ck, {}, ["JobGuard"])
    assert not ok and "asks for something else now" in said[0] and "sign" not in pc.hello.asked
    assert press(ck, {}, ["Unknown"])[0] is False


def test_a_permit_or_key_that_somebody_changed_counts_for_nothing(pc):
    pc.book.new_key()
    me = pc.product()
    pc.yes()
    me.did("web.archive.org")
    folder = pc.root / "JobGuard"
    permit, key = (folder / "permit.json").read_text(), (folder / "key").read_text()
    for text in (permit.replace("web.archive.org", "*"), "[]", "{", permit.replace("looks", "Looks")):
        (folder / "permit.json").write_text(text)
        r = ck.run({})
        assert r.status == "FAIL" and "[!] JobGuard: its permit is not the one that you signed" in r.details and pc.permits.notes() == ([], 0)
        assert [name for name, _q in ask(ck, {})] == ["JobGuard"]
    (folder / "permit.json").write_text(permit)
    (folder / "key").write_text("0" * 64)
    assert me.did("web.archive.org") and pc.permits.notes() == ([], 1) and ck.run({}).status == "WARN"
    (folder / "key").write_bytes(b"\xff")
    assert pc.permits.notes() == ([], 1) and me.did("web.archive.org") is False
    (folder / "key").unlink()
    assert pc.permits.notes() == ([], 1)
    (folder / "key").write_text(key)
    assert len(pc.permits.notes()[0]) == 1 and pc.permits.notes()[1] == 1


def test_a_permit_of_one_product_does_not_fit_another(pc):
    pc.book.new_key()
    pc.product()
    pc.yes()
    other = pc.root / "Other"
    other.mkdir()
    for name in ("permit.json", "key"):
        (other / name).write_text((pc.root / "JobGuard" / name).read_text())
    assert {f.name: f.changed for f in pc.permits.look()} == {"JobGuard": False, "Other": True}


def test_only_genuine_recent_notes_count(pc):
    pc.book.new_key()
    me = pc.product()
    pc.yes()
    me.did("web.archive.org")
    path, = (pc.root / "JobGuard").glob("notes-*.jsonl")
    line, key = json.loads(path.read_bytes()), (pc.root / "JobGuard" / "key").read_text()
    said = json.loads(line["said"])

    def lines(*rows):
        path.write_text("".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in rows))

    def sealed(**change):
        text = json.dumps({**said, **change})
        return {"said": text, "seal": sr.seal(key, text)}
    for bad in ({"said": line["said"].replace("web.", "wab."), "seal": line["seal"]}, {**line, "seal": "0" * 64}, {**line, "seal": 7}, "[]", sealed(product="Other"), sealed(host="example.org"),
                sealed(host="org"), sealed(host=7), sealed(when="x"), sealed(pid="x"), {"said": line["said"]}):
        lines(bad)
        assert pc.permits.notes() == ([], 1), bad
    lines(sealed(when=T - pm.FRESH), sealed(when=T - pm.FRESH - 1), sealed(when=T + 5), sealed(when=T + 6), sealed(host="x.web.archive.org"))
    assert [n.when - T for n in pc.permits.notes()[0]] == [-pm.FRESH, 5, 0] and pc.permits.notes()[1] == 0


def test_a_scrap_of_a_note_explains_nothing_and_is_no_alarm(pc):
    pc.book.new_key()
    me = pc.product()
    pc.yes()
    me.did("web.archive.org")
    path, = (pc.root / "JobGuard").glob("notes-*.jsonl")
    whole = path.read_bytes()
    path.write_bytes(whole + b'7c411c"}\n{\n' + b"[" * 100_000 + b"\n" + whole)
    good, bad = pc.permits.notes()
    assert (len(good), bad, pc.permits.unreadable) == (2, 0, 3)
    r = ck.run({})
    assert (r.status, r.message) == ("PASS", "1 product(s) sign what they do") and r.details[-1].startswith("3 line(s) in the notes are only a scrap")
    path.write_bytes(whole)
    assert pc.permits.notes()[1] == 0 and pc.permits.unreadable == 0 and len(ck.run({}).details) == 1


def test_notes_of_the_same_moment_do_not_damage_each_other(pc):
    """Many threads in several programs at once, with the real lock of the system that runs the test."""
    from concurrent.futures import ThreadPoolExecutor
    pc.book.new_key()
    me = pc.product()
    pc.yes()
    code = ("import sys, time; from concurrent.futures import ThreadPoolExecutor; sys.path.insert(0, sys.argv[1]); import sign_and_recognize as sr; sr.WAIT = 60\n"
            "me = sr.Product('JobGuard', ['web.archive.org'], 'looks up companies', sys.argv[3], sys.argv[2], lambda: float(sys.argv[4]))\n"
            "with ThreadPoolExecutor(8) as p: print(sum(p.map(lambda n: me.did('web.archive.org', 'x' * (n % 90)), range(100))))")
    others = [subprocess.Popen([sys.executable, "-c", code, str(ROOT / "products"), str(pc.root), str(pc.app), str(T)], stdout=subprocess.PIPE, text=True) for _ in range(2)]
    before, sr.WAIT = sr.WAIT, 60
    try:
        with ThreadPoolExecutor(8) as pool:
            mine = sum(pool.map(lambda n: me.did("web.archive.org", "y" * (n % 90)), range(100)))
    finally:
        sr.WAIT = before
    assert [mine] + [int(p.communicate(timeout=120)[0]) for p in others] == [100, 100, 100]
    good, bad = pc.permits.notes()
    path, = (pc.root / "JobGuard").glob("notes-*.jsonl")
    assert (len(good), bad, pc.permits.unreadable) == (300, 0, 0) and path.stat().st_size < 200_000


def test_a_writer_that_does_not_finish_is_not_waited_for_long(pc, monkeypatch):
    import time
    pc.book.new_key()
    me = pc.product()
    pc.yes()
    me.did("web.archive.org")
    path, = (pc.root / "JobGuard").glob("notes-*.jsonl")
    monkeypatch.setattr(sr, "WAIT", 0.05)
    with open(path, "ab", buffering=0) as fh, sr._alone(fh):
        start = time.monotonic()
        assert me.did("web.archive.org") is False and 0.04 < time.monotonic() - start < 5
        assert len(pc.permits.notes()[0]) == 1                                      # Shield can read meanwhile
    assert me.did("web.archive.org") and len(pc.permits.notes()[0]) == 2


def test_the_right_to_write_is_given_back_after_a_fault(pc):
    path = pc.home / "f"
    with open(path, "ab", buffering=0) as one, open(path, "ab", buffering=0) as two:
        with pytest.raises(ZeroDivisionError), sr._alone(one):
            1 / 0
        with sr._alone(two):
            two.write(b"x")
    assert path.read_bytes() == b"x"


def test_any_website_still_needs_the_full_name_of_one(pc):
    pc.book.new_key()
    me = pc.product(hosts=["*"])
    pc.yes()
    assert me.did("a.example.org") and not any(me.did(h) for h in ("org", "1.2.3.4", "", "a b.org", "https://a.org/x", None, "::1", "a..org"))
    path, key = next((pc.root / "JobGuard").glob("notes-*.jsonl")), (pc.root / "JobGuard" / "key").read_text()
    text = json.dumps({**json.loads(json.loads(path.read_bytes())["said"]), "host": "org"})
    path.write_text(json.dumps({"said": text, "seal": sr.seal(key, text)}) + "\n")
    assert pc.permits.notes() == ([], 1)                                           # "org" would fit every address that ends with .org


def test_a_note_from_before_midnight_is_found(pc):
    import time
    pc.book.new_key()
    me = pc.product()
    pc.yes()
    midnight = time.mktime((2026, 3, 10, 0, 0, 0, 0, 0, -1))
    pc.now[0] = midnight - 60
    me.did("web.archive.org")
    pc.now[0] = midnight + 60
    me.did("web.archive.org")
    assert len(pc.permits.notes()[0]) == 2 and len(list((pc.root / "JobGuard").glob("notes-*"))) == 2


def test_which_note_explains_a_connection():
    notes = [pm.Note("P", 1, 7, "a.org", "old"), pm.Note("P", 3, 7, "a.org", "new"), pm.Note("P", 2, 8, "b.org", "")]
    one = lambda *a, **k: getattr(pm.explains(notes, *a, **k), "when", None)
    assert one("7", {"www.a.org", "1.2.3.4"}) == 3 and one("7", {"b.org"}) is None and one("9", {"a.org"}) is None and one("8", {"xb.org"}) is None and pm.explains([], "7", {"a.org"}) is None
    asked = []
    find = lambda host: asked.append(host) or ({"1.1.1.1"} if host == "a.org" else set())
    assert one("7", {"other.net"}, address="1.1.1.1", resolve=find) == 3 and asked == ["a.org"] and one("8", set(), address="1.1.1.1", resolve=find) is None and one("7", {None, ""}) is None
    many = [pm.Note("P", n, 7, f"h{n}.org", "") for n in range(60)]
    asked.clear()
    assert pm.explains(many, 7, set(), "1.1.1.1", find) is None and len(asked) == pm.MAX_ASKED and asked[0] == "h59.org"


@pytest.mark.parametrize("change", [{"hosts": []}, {"hosts": "a.org"}, {"hosts": {"a.org": 1}}, {"hosts": ["org"]}, {"hosts": ["1.2.3.4"]}, {"hosts": ["a.org"] * 51}, {"hosts": [7]}, {"hosts": ["A.org"]}, {"hosts": ["*.org"]}, {"why": 7}, {"name": "Other"}, {"more": 1}, {"folder": 7}, {"folder": "apps/one"}, {"folder": os.path.abspath(os.sep)}, {"folder": os.path.join(tempfile.gettempdir(), "a", "b", "is not there")}])
def test_a_request_that_is_not_in_order_is_not_offered(pc, change):
    pc.product()
    path = pc.root / "JobGuard" / "request.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))
    r = ck.run({})
    assert r.status == "WARN" and r.message == "Something here is not as it should be" and r.details[0].startswith("[~] JobGuard: its request") + r.details[0].startswith(("[~] JobGuard: it names", "[~] JobGuard: its own folder")) == 1 and ask(ck, {}) == []
    path.write_text("{")
    assert "cannot be read" in ck.run({}).details[0]


def test_odd_folders_are_left_alone(pc):
    pc.product()
    (pc.root / "a b").mkdir()
    (pc.root / "file").write_text("x")
    assert [f.name for f in pc.permits.look()] == ["JobGuard"]


def test_a_book_that_is_not_in_order_is_the_first_thing_to_look_at(pc, monkeypatch):
    pc.book.new_key()
    pc.product()
    pc.yes()
    lines = pc.book.folder / bk.LINES
    lines.write_text(lines.read_text().replace("web.archive", "wab.archive"))
    r = ck.run({})
    assert r.status == "ERROR" and "Own Signature" in r.remediation and pc.permits.notes() == ([], 0)
    (pc.book.folder / bk.KEYS).write_text("{")
    r = ck.run({})
    assert r.status == "ERROR" and "keys.json" in r.message
    with pytest.raises(bk.BookError, match="keys.json"):
        ask(ck, {})
    monkeypatch.setattr(pc.permits, "look", lambda: (_ for _ in ()).throw(PermissionError()))
    assert "PermissionError" in ck.run({}).message


def test_a_no_from_windows_allows_nothing(pc, monkeypatch):
    pc.book.new_key()
    pc.product()
    pc.hello.no["sign"] = hl.HelloError("You closed the Windows window", "UserCanceled")
    assert pc.yes() == (False, ["You closed the Windows window."]) and not (pc.root / "JobGuard" / "key").exists()
    pc.hello.no.clear()
    real = os.replace
    monkeypatch.setattr(pm.os, "replace", lambda a, b: (_ for _ in ()).throw(PermissionError()) if "products" in str(b) else real(a, b))
    ok, said = pc.yes()
    assert ok and "It is signed, but something after it did not work" in said[1] and "could not be written" in said[1] and ck.run({}).status == "WARN"          # it asks again


# ---- no, and taking it back

def test_a_no_is_remembered_until_the_product_asks_for_something_else(pc):
    pc.book.new_key()
    pc.product()
    ck.run({})
    assert ck.waiting() == 1 and "not asked about this again" in ck.refuse({}, "JobGuard") and ask(ck, {}) == []
    r = ck.run({})
    assert r.status == "PASS" and ck.waiting() == 0 and "JobGuard: you said no to what it asks for" in r.details
    pc.product()                                                                   # started again: the same question
    assert ask(ck, {}) == []
    (key, text), = ck.in_force({})
    assert text.startswith("You said no to JobGuard") and "next scan asks you again" in ck.take_back({}, key) and [n for n, _q in ask(ck, {})] == ["JobGuard"] and ck.in_force({}) == []
    ck.refuse({}, "JobGuard")
    pc.product(hosts=["other.example.org"])
    assert [n for n, _q in ask(ck, {})] == ["JobGuard"]
    ck.refuse({}, "Nobody")
    assert not (pc.root / "Nobody").exists()


def test_a_product_can_be_taken_back_and_a_copy_of_its_files_does_not_bring_it_back(pc, tmp_path):
    import shutil
    pc.book.new_key()
    me = pc.product()
    pc.yes()
    me.did("web.archive.org")
    assert len(pc.permits.notes()[0]) == 1
    shutil.copytree(pc.root / "JobGuard", tmp_path / "copy")
    (key, text), = ck.in_force({})
    assert key == "JobGuard" and "web.archive.org" in text and str(pc.app) in text
    assert ck.take_back({}, key) == "JobGuard: it is not recognised any more." and ck.take_back({}, key) == "There was nothing to take back."
    assert pc.permits.notes() == ([], 0) and not me.did("web.archive.org") and ck.run({}).status == "PASS" and ask(ck, {}) == []
    for name in ("key", "permit.json"):
        shutil.copy(tmp_path / "copy" / name, pc.root / "JobGuard" / name)
    assert pc.permits.notes()[0] == [] and ck.run({}).status == "FAIL"


# ---- the product's half never disturbs the product

def test_without_shield_nothing_is_left_behind(tmp_path):
    me = sr.Product("P", ["a.org"], "w", None, tmp_path / "none" / "products")
    assert me.did("a.org") is False and not list(tmp_path.iterdir())
    for name in ("", "a/b", "..", "x" * 40):
        (tmp_path / "E").mkdir(exist_ok=True)
        assert sr.Product(name, ["a.org"], "w", None, tmp_path / "E" / "products").did("a.org") is False
    assert not list((tmp_path / "E").iterdir())


def test_faults_stay_inside(pc, monkeypatch):
    pc.book.new_key()
    me = pc.product()
    pc.yes()
    monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(PermissionError()))
    assert me.did("web.archive.org") is False
    monkeypatch.undo()
    monkeypatch.setattr(Path, "mkdir", lambda *a, **k: (_ for _ in ()).throw(PermissionError()))
    sr.Product("New", ["a.org"], "w", None, pc.root).did("a.org")


def test_the_notes_stay_small_and_old_days_go(pc, monkeypatch):
    pc.book.new_key()
    me = pc.product()
    pc.yes()
    folder = pc.root / "JobGuard"
    me.did("web.archive.org")
    pc.now[0] = T + 7 * 86400
    me.did("web.archive.org")
    assert len(list(folder.glob("notes-*"))) == 2
    pc.now[0] = T + 8 * 86400
    me.did("web.archive.org")
    assert len(list(folder.glob("notes-*"))) == 2 and (folder / "permit.json").exists()
    monkeypatch.setattr(sr, "MAX_FILE", 10)
    assert me.did("web.archive.org") is False


def test_only_the_end_of_a_large_file_is_read(pc, monkeypatch):
    path = pc.home / "f"
    path.write_bytes(b"aaaa\nbbbb\ncccc\n")
    assert pm._tail(path) == [b"aaaa", b"bbbb", b"cccc"] and pm._tail(pc.home / "none") == []
    monkeypatch.setattr(pm, "READ", 8)
    assert pm._tail(path) == [b"cccc"]


def test_a_long_reason_is_cut_and_the_same_request_is_not_written_twice(pc):
    pc.book.new_key()
    me = pc.product(why="w" * 900)
    path = pc.root / "JobGuard" / "request.json"
    assert len(json.loads(path.read_text())["why"]) == sr.MAX_TEXT
    before = path.stat().st_mtime_ns
    pc.product(why="w" * 900)
    assert path.stat().st_mtime_ns == before
    pc.yes()
    me.did("web.archive.org", "y" * 900)
    assert len(pc.permits.notes()[0][0].why) == sr.MAX_TEXT


def test_the_products_half_works_alone_in_another_program(pc, tmp_path):
    """It is copied into another project, so it may need nothing of Shield."""
    pc.book.new_key()
    pc.now[0] = __import__("time").time()
    (tmp_path / "app").mkdir()
    pc.app = tmp_path / "app"
    pc.product()
    pc.yes()
    (tmp_path / "app" / "sign_and_recognize.py").write_bytes((ROOT / "products" / "sign_and_recognize.py").read_bytes())
    code = "import os\nfrom sign_and_recognize import Product\nprint(os.getpid(), Product('JobGuard', ['web.archive.org'], 'looks up companies').did('web.archive.org', 'é'))"
    env = {**os.environ, "USERPROFILE": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": ""}
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path / "app", env=env, capture_output=True, text=True, timeout=60)
    pid, ok = done.stdout.split()
    note, = pc.permits.notes()[0]
    assert ok == "True" and note.pid == int(pid) and note.why == "é"


def test_a_folder_that_takes_in_too_much_or_leads_out_is_refused(pc, monkeypatch):
    (pc.app / "a" / "b" / "c" / "d").mkdir(parents=True)
    monkeypatch.chdir(pc.app)
    good = {"name": "P", "hosts": ["a.org"], "why": "", "folder": str(pc.app)}
    assert pm.good_request(good, "P") == ""
    for folder in (os.path.join("a", "b", "c", "d"), os.path.dirname(os.path.dirname(str(pc.app))) + os.sep + "..", str(pc.app) + os.sep + "..", os.path.abspath(os.sep) + "tmp"):
        assert "folder" in pm.good_request({**good, "folder": folder}, "P"), folder


def test_a_note_needs_the_word_of_windows(pc):
    (pc.app / "main.py").write_text("")
    note = pm.Note("P", T, 7, "a.org", "", str(pc.app))
    one = lambda **k: Facts(**{"program": "/x/python.exe", "started_with": ("python", "main.py"), "folder": str(pc.app), "since": T - 1, **k})
    assert pm.confirmed(note, one()) and pm.confirmed(note, one(since=T + pm.CLOCK))
    assert not pm.confirmed(note, None) and not pm.confirmed(note, one(since=T + pm.CLOCK + 0.1)) and not pm.confirmed(note, one(folder=str(pc.home))) and not pm.confirmed(replace(note, folder=str(pc.home)), one())


def test_the_card_uses_the_folder_of_this_user(monkeypatch, tmp_path):
    monkeypatch.undo()
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    p = ck._permits()
    assert p.root == tmp_path / "EverydayAI" / "products" and p.book.folder == tmp_path / "EverydayAI" / "signatures" and ck.run({}).status == "SKIP"
