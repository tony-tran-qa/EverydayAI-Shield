"""Security bulletins: comparing versions, reading the public lists, making drafts, and what the check says. All lists here are invented; nothing is downloaded."""
import io
import json
import subprocess
import types
import urllib.error
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import review
from bulletins import __main__ as cli
from bulletins import feeds, inventory, research, rules, upgrade, versions
from bulletins.inventory import Program
from bulletins.rules import RuleError, Store, make
from tests.support import ROOT, load_check

ck = load_check("security_bulletins")
WIN = "Windows 11 Version 25H2 for x64-based Systems"
NOW = datetime(2026, 1, 10, 9, 0).astimezone()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path / "EverydayAI" / "bulletins"


def here(windows="10.0.26200.100", programs=(), python=None, npm=None):
    return types.SimpleNamespace(windows=Program(WIN, windows, "Microsoft"), programs=[Program(*p) for p in programs], python=python or {}, npm=npm or {})


def rule(**more):
    return make(**{"id": "x", "kind": "program", "name": "Tool", "title": "t", "close": "Update.", "ranges": [{"from": "", "below": "2.0", "upto": ""}], **more})


# ---- versions

@pytest.mark.parametrize("a, b, want", [
    ("1.0", "1.0.0", 0), ("1.9", "1.10", -1), ("v2.1", "2.1", 0), ("1.0rc1", "1.0", -1), ("1.0-beta.2", "1.0-beta.10", -1), ("1.0.0-alpha", "1.0.0-beta", -1),
    ("1.0.post1", "1.0", 1), ("1.0.post1", "1.0.1", -1), ("10.0.26200.7171", "10.0.26200.10248", -1), ("1.0+local", "1.0", 0), ("3.0", "2.9.9", 1), ("x", "1", None), ("1", "", None)])
def test_versions(a, b, want):
    assert versions.compare(a, b) == want and (want is None or versions.compare(b, a) == -want)


def test_which_versions_are_affected():
    ranges = [{"from": "", "below": "1.4", "upto": ""}, {"from": "2.0", "below": "2.3", "upto": ""}, {"from": "3.0", "below": "", "upto": "3.1"}]
    assert [v for v in ("0.1", "1.3.9", "1.4", "1.9", "2.0", "2.2.9", "2.3", "3.0", "3.1", "3.1.1") if versions.affected(v, ranges)] == ["0.1", "1.3.9", "2.0", "2.2.9", "3.0", "3.1"]
    assert versions.affected("1.0.0", (), ["1.0"]) and versions.affected("odd-name", (), ["odd-name"]) and not versions.affected("1.1", (), ["1.0"])
    assert versions.affected("9.9", [{"from": "0"}]) and not versions.affected("9", [{"from": "", "below": "", "upto": ""}])
    assert not versions.affected("odd", ranges) and not versions.affected("1", [{"from": "", "below": "odd", "upto": ""}])
    assert versions.highest(["1.2", "1.10", "", "odd"]) == "1.10" and versions.highest([]) == ""


# ---- downloading

class Answer(io.BytesIO):
    def __init__(self, body, headers=None):
        super().__init__(body)
        self.headers = headers or {}


def test_a_download_is_kept_and_asked_for_again_only_when_it_changed(tmp_path):
    asked, answers = [], [Answer(b"one", {"ETag": '"a"', "Content-Length": "3"}), urllib.error.HTTPError("u", 304, "", {}, None), Answer(b"two")]

    def opener(url, headers, timeout):
        asked.append(headers.get("If-None-Match"))
        got = answers.pop(0)
        if isinstance(got, Exception):
            raise got
        return got
    target = tmp_path / "new" / "list.json"
    assert feeds.fetch(feeds.CISA, target, 100, opener=opener).read_bytes() == b"one"
    assert feeds.fetch(feeds.CISA, target, 100, opener=opener).read_bytes() == b"one"
    assert feeds.fetch(feeds.CISA, target, 100, opener=opener).read_bytes() == b"two"
    assert asked == [None, '"a"', '"a"'] and sorted(p.name for p in target.parent.iterdir()) == ["list.json"]          # the old mark went with the old file


@pytest.mark.parametrize("answer, words", [
    (Answer(b"x" * 11), "larger than"), (Answer(b"abc", {"Content-Length": "9"}), "cut off"), (urllib.error.HTTPError("u", 404, "", {}, None), "not found"),
    (urllib.error.HTTPError("u", 302, "", {}, None), "answered 302"), (urllib.error.URLError("x"), "no connection"), (TimeoutError(), "no connection")])
def test_a_failed_download_leaves_the_old_file(tmp_path, answer, words):
    target = tmp_path / "list.json"
    target.write_bytes(b"old")

    def opener(*_a):
        if isinstance(answer, Exception):
            raise answer
        return answer
    with pytest.raises(feeds.FeedError, match=words):
        feeds.fetch(feeds.CISA, target, 10, opener=opener)
    assert target.read_bytes() == b"old"


@pytest.mark.parametrize("url", ["http://raw.githubusercontent.com/x", "https://example.com/x", "https://raw.githubusercontent.com.evil.example/x", "file:///etc/passwd"])
def test_only_the_known_addresses_are_asked(tmp_path, url):
    with pytest.raises(feeds.FeedError, match="not on the list"):
        feeds.fetch(url, tmp_path / "x", 10, opener=lambda *a: pytest.fail("asked"))


def test_every_address_is_an_allowed_one():
    for url in (feeds.CISA, feeds.MICROSOFT, feeds.OSV.format("npm"), feeds.cve_url("CVE-2026-1234")):
        assert url.startswith("https://") and url.split("/")[2] in feeds.HOSTS
    assert feeds.cve_url("CVE-2026-118696").endswith("/cves/2026/118xxx/CVE-2026-118696.json") and feeds.cve_url("CVE-2026-0001").endswith("/0xxx/CVE-2026-0001.json")
    for bad in ("CVE-2026-1/../../x", "x", "CVE-2026-1234\n"):
        with pytest.raises(feeds.FeedError):
            feeds.cve_url(bad)


# ---- reading the lists

def cisa_data(*rows):
    return {"vulnerabilities": [{"cveID": c, "vendorProject": v, "product": p, "vulnerabilityName": f"{p} weakness", "dateAdded": d} for c, v, p, d in rows]}


def month_data(rows, name=WIN):
    return {"ProductTree": {"FullProductName": [{"ProductID": "1", "Value": name}, {"ProductID": "2", "Value": "Other"}]},
            "Vulnerability": [{"CVE": c, "Title": {"Value": f"title {c}"}, "Threats": [{"Type": 1, "Description": {"Value": f"Publicly Disclosed:No;Exploited:{'Yes' if used else 'No'}"}}, {"Type": 0}],
                               "Remediations": [{"ProductID": ["1", "2"], "FixedBuild": fixed, "Description": {"Value": kb}}, {"ProductID": ["1"], "URL": "x"}, {"FixedBuild": "9"}]} for c, fixed, kb, used in rows]}


def test_the_lists_are_read_and_a_new_layout_is_said():
    assert [r["cve"] for r in feeds.cisa(cisa_data(("CVE-2025-0001", "A", "B", "2025-01-01"), ("CVE-2026-0002", "A", "B", "2026-01-01")))] == ["CVE-2026-0002", "CVE-2025-0001"]
    value = [{"ID": i, "InitialReleaseDate": d} for i, d in (("2025-Dec", "2025-12-09"), ("2026-Jan", "2026-01-13"), ("2016-Apr-old", "2030"), ("2025-Nov", "2025-11-11"))]
    assert feeds.months({"value": value}, 2) == ["2026-Jan", "2025-Dec"]
    got = feeds.microsoft(month_data([("CVE-1", "10.0.1.5", "5001", True)]), {WIN: 0, "Missing": 0})
    assert got == {WIN: [{"cve": "CVE-1", "title": "title CVE-1", "fixed": "10.0.1.5", "kb": "5001", "exploited": True}], "Missing": []}
    for reader, data in ((feeds.cisa, {}), (feeds.cisa, {"vulnerabilities": []}), (feeds.cisa, {"vulnerabilities": [{}]}), (feeds.microsoft, {}), (feeds.cve_record, []), (feeds.cve_record, {"containers": {}})):
        with pytest.raises(feeds.FeedError):
            reader(data, {}) if reader is feeds.microsoft else reader(data)
    for data in ({}, {"value": []}, {"value": [{"ID": 5}]}):
        with pytest.raises(feeds.FeedError):
            feeds.months(data, 2)


def advisory(ident, name, events=(), exact=(), **more):
    return {"id": ident, "summary": f"about {name}", "affected": [{"package": {"ecosystem": "PyPI", "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": list(events)}] if events else [], "versions": list(exact)}], **more}


def zipped(path, *entries, extra=()):
    with zipfile.ZipFile(path, "w") as z:
        for e in entries:
            z.writestr(f"{e['id']}.json", json.dumps(e))
        for name, body in extra:
            z.writestr(name, body)
    return path


def test_the_package_list(tmp_path):
    file = zipped(tmp_path / "x.zip",
                  advisory("GHSA-1", "Good_Lib", [{"introduced": "0"}, {"fixed": "1.2"}, {"introduced": "2.0"}, {"last_affected": "2.1"}], aliases=["CVE-1"]),
                  advisory("MAL-1", "evil", [{"introduced": "0"}]), advisory("GHSA-2", "evil", exact=["1"], withdrawn="2026"), advisory("GHSA-3", "other", exact=["1"]),
                  {"id": "GHSA-8", "affected": [{"package": {"name": "other2"}, "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}], "versions": ["1"]}]},
                  extra=[("GHSA-4.json", '{"package": {"name": "evil"} broken'), ("readme.txt", "x")])
    assert feeds.osv(file, {"other2"})[0]["other2"][0]["ranges"] == []                                  # a commit is not a version
    got, bad = feeds.osv(file, {"good-lib", "evil"}, inventory.python_name)
    assert bad == 1 and set(got) == {"good-lib", "evil"} and [e["id"] for e in got["evil"]] == ["MAL-1"]
    assert got["good-lib"][0] == {"id": "GHSA-1", "ids": ["GHSA-1", "CVE-1"], "title": "about Good_Lib", "malicious": False, "versions": [],
                                  "ranges": [{"from": "", "below": "1.2", "upto": ""}, {"from": "2.0", "below": "", "upto": "2.1"}]}
    assert got["evil"][0]["malicious"] and got["evil"][0]["ranges"] == [{"from": "0", "below": "", "upto": ""}]
    (tmp_path / "bad.zip").write_bytes(b"no zip")
    with pytest.raises(feeds.FeedError):
        feeds.osv(tmp_path / "bad.zip", {"x"})


def test_an_entry_that_is_too_large_is_counted_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(feeds, "ENTRY_MAX", 10)
    assert feeds.osv(zipped(tmp_path / "x.zip", advisory("GHSA-1", "a", exact=["1"])), {"a"}) == ({}, 1)


def record(product="Tool", vendor="Maker", **version):
    return {"containers": {"cna": {"affected": [{"vendor": vendor, "product": product, "versions": [{"status": "affected", **version}, {"status": "unaffected", "version": "9"}]}]}}}


@pytest.mark.parametrize("version, ranges, exact", [
    ({"version": "2.0", "lessThan": "2.4"}, [{"from": "2.0", "below": "2.4", "upto": ""}], []), ({"version": "0", "lessThan": "2.4"}, [{"from": "", "below": "2.4", "upto": ""}], []),
    ({"version": "131.0.1", "lessThan": "131.0.1"}, [{"from": "", "below": "131.0.1", "upto": ""}], []), ({"version": "unspecified", "lessThanOrEqual": "3"}, [{"from": "", "below": "", "upto": "3"}], []),
    ({"version": "5", "lessThan": "*"}, [{"from": "5", "below": "", "upto": ""}], []), ({"version": "1.2.3"}, [], ["1.2.3"]), ({"version": "all versions"}, [], []), ({"version": "0", "lessThan": "*"}, [{"from": "0", "below": "", "upto": ""}], []),
    ({"version": "< 2.43.7"}, [{"from": "", "below": "2.43.7", "upto": ""}], []), ({"version": ">= 2.45.0-rc0, < 2.45.4"}, [{"from": "2.45.0-rc0", "below": "2.45.4", "upto": ""}], []), ({"version": "<=3.1"}, [{"from": "", "below": "", "upto": "3.1"}], []),
    ({"version": ">= 4"}, [{"from": "4", "below": "", "upto": ""}], []), ({"version": "= 1.5"}, [], ["1.5"]), ({"version": "> 1, < 2"}, [], []), ({"version": "< 2, < 3"}, [], []), ({"version": "< soon"}, [], []), ({"version": "< 2 or so"}, [], []), ({"version": "= 1, < 2"}, [], [])])
def test_a_cve_record(version, ranges, exact):
    assert feeds.cve_record(record(**version)) == [{"vendor": "Maker", "product": "Tool", "ranges": ranges, "versions": exact}]


# ---- the rules

@pytest.mark.parametrize("change, words", [
    ({"kind": "script"}, "not known"), ({"state": "maybe"}, "not known"), ({"urgent": "yes"}, "not known"), ({"title": ""}, "missing"), ({"close": "x" * 3000}, "too long"), ({"ids": [5]}, "missing"),
    ({"ranges": [{"below": "odd"}]}, "compared"), ({"ranges": [{"below": ""}]}, "compared"), ({"ranges": [{"over": "1"}]}, "compared"), ({"ranges": ["1"]}, "compared"), ({"ranges": []}, "needs a version"),
    ({"kind": "port", "name": "70000"}, "a port"), ({"kind": "port", "name": "x"}, "a port"), ({"links": ["http://x"]}, "https"), ({"command": "x"}, "field"), ({"name": None}, "missing")])
def test_a_rule_that_is_not_right_is_refused(change, words):
    with pytest.raises(RuleError, match=words):
        rule(**change)


def test_the_file_of_rules_comes_back_as_it_was_and_is_never_guessed(home):
    store = Store()
    assert store.path == home / "rules.json" and store.load() == []
    two = [rule(ids=["CVE-1"], links=["https://a"], urgent=True), rule(id="y", state="on", reason="é")]
    store.save(two)
    assert store.load() == two and [p.name for p in home.iterdir()] == ["rules.json"]
    text = store.path.read_text(encoding="utf-8")
    for bad in ("{", "[]", '{"rules": 5}', '{"rules": [5]}', text.replace('"y"', '"x"'), text.replace('"draft"', '"odd"')):
        store.path.write_text(bad, encoding="utf-8")
        with pytest.raises(RuleError):
            store.load()
        assert store.path.read_text(encoding="utf-8") == bad
    with pytest.raises(RuleError, match="written"):
        Store(store.path).save(two)


def test_what_a_new_look_does_to_the_rules():
    old = [rule(id="on", state="on", ids=["1"], reason="r"), rule(id="out", state="left out", ids=["1", "2"], reason="no"), rule(id="gone"), rule(id="on2", state="on"), rule(id="out2", state="left out"),
           rule(id="mine", source=rules.OWN), rule(id="again")]
    newer = [{"from": "", "below": "3.0", "upto": ""}]
    got = {r.id: r for r in rules.merge(old, [rule(id="on", ids=["1", "9"], ranges=newer), rule(id="out", ids=["1"]), rule(id="new"), rule(id="again", title="new words")])}
    assert set(got) == {"on", "out", "on2", "out2", "mine", "again", "new"} and got["again"].title == "new words"
    assert got["on"].state == "on" and got["on"].ranges == tuple(newer) and got["on"].reason == "r" and got["out"].state == "left out" and got["new"].state == "draft"
    assert rules.merge(old, [rule(id="out", ids=["1", "3"])])[1].state == "draft"                         # a weakness that was not known when it was left out


@pytest.mark.parametrize("wanted, installed, same", [("7-Zip", "7-Zip 26.01 (x64)", True), ("Git", "GitHub Desktop", False), ("Git", "Git", True), ("Firefox", "Mozilla Firefox", False),
                                                    ("Mozilla Firefox", "Mozilla Firefox (x64 en-US)", True), ("", "x", False), ("Tool Pro", "Tool", False)])
def test_program_names(wanted, installed, same):
    assert rules.same_name(wanted, installed) is same


def test_where_a_rule_applies(tmp_path, monkeypatch):
    pc = here(programs=[("Tool 1.5 (x64)", "1.5", ""), ("Tool Pro", "3.0", "")], python={"lib": "1.0"}, npm={"pkg": {"1.0", "3.0"}})
    old = [{"from": "", "below": "2.0", "upto": ""}]
    assert rules.applies(rule(), pc) == "Tool 1.5 (x64) 1.5" and rules.applies(rule(name="Other"), pc) == ""
    assert rules.applies(rule(kind="windows", name=WIN, ranges=[{"below": "10.0.26200.101"}]), pc) == "Windows 10.0.26200.100"
    assert rules.applies(rule(kind="windows", name=WIN, ranges=[{"below": "10.0.26200.100"}]), pc) == "" and rules.applies(rule(kind="windows", name="Windows 10", ranges=[{"below": "99"}]), pc) == ""
    assert rules.applies(rule(kind="python", name="lib", ranges=old), pc) == "lib 1.0" and rules.applies(rule(kind="python", name="lib", ranges=[], versions=["2"]), pc) == ""
    assert rules.applies(rule(kind="python", name="none", ranges=[]), pc) == "" and rules.applies(rule(kind="python", name="lib", ranges=[]), pc) == "lib 1.0"
    assert rules.applies(rule(kind="npm", name="pkg", ranges=old), pc) == "pkg 1.0" and rules.applies(rule(kind="npm", name="none", ranges=old), pc) == ""
    monkeypatch.setenv("SPOT", str(tmp_path))
    file = rule(kind="file", name=str(Path("$SPOT") / "*.js"), ranges=[])
    assert rules.applies(file, pc) == ""
    (tmp_path / "a.js").write_text("")
    (tmp_path / "b.js").write_text("")
    assert rules.applies(file, pc) == "a.js and 1 more"
    port = rule(kind="port", name="4444", ranges=[])
    assert rules.applies(port, pc, port=lambda n: n == 4444) == "port 4444 is open on this PC" and rules.applies(port, pc, port=lambda n: False) == ""


def test_a_port_is_really_looked_at():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        number = s.getsockname()[1]
        assert rules._port_answers(number)
    assert not rules._port_answers(number)


# ---- one look

class Web:
    """Stands in for the network: address -> data, FeedError or a function that writes the file."""

    def __init__(self, **more):
        self.asked = []
        self.pages = {feeds.CISA: cisa_data(("CVE-2020-0001", "Nobody", "Nothing", "2020-01-01")), feeds.MICROSOFT: {"value": [{"ID": "2026-Jan", "InitialReleaseDate": "2026-01-13"}]},
                      "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Jan": month_data([("CVE-2026-0010", "10.0.26200.50", "5001", False)]), **more}

    def __call__(self, url, target, limit):
        self.asked.append(url)
        page = self.pages.get(url, feeds.FeedError("not found"))
        if isinstance(page, Exception):
            raise page
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        page(target) if callable(page) else Path(target).write_text(json.dumps(page), encoding="utf-8")
        return target


def look(pc, web):
    said = []
    return research.look(pc, say=said.append, fetch=web, now=NOW), {r.id: r for r in Store().load()}


def test_an_up_to_date_pc_gives_no_draft(home):
    got, found = look(here(), Web())
    assert not found and got["missed"] == [] and got["drafts"] == 0 and "2026-Jan compared with " + WIN in got["seen"][1]
    assert research.last_look() == json.loads((home / "last_look.json").read_text(encoding="utf-8")) == got


def test_windows_that_lacks_updates():
    web = Web(**{"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Jan": month_data([("CVE-2026-0010", "10.0.26200.200", "5001", False), ("CVE-2026-0011", "10.0.26200.300", "5002", False),
                                                                                       ("CVE-2026-0012", "10.0.26200.90", "5000", True)]),
                 feeds.CISA: cisa_data(("CVE-2026-0011", "Microsoft", "Windows", "2026-01-14"))})
    _got, found = look(here(), web)
    r = found[f"microsoft:{WIN}"]
    assert r.kind == "windows" and r.ranges[0]["below"] == "10.0.26200.300" and r.urgent and set(r.ids) == {"CVE-2026-0010", "CVE-2026-0011"} and "KB5002" in r.close
    assert "2 weakness(es), 1 of them used in attacks: CVE-2026-0011" in r.title and r.state == "on" and r.links == ("https://support.microsoft.com/help/5002",)
    assert rules.applies(r, here()) and not rules.applies(r, here(windows="10.0.26200.300"))


def test_a_microsoft_program_and_one_without_versions():
    web = Web(**{"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Jan": month_data([("CVE-2026-0020", "144.0.2", "Release Notes", False)], "Microsoft Edge (Chromium-based)")})
    got, found = look(here(programs=[("Microsoft Edge", "143.0.1", "Microsoft Corporation"), ("Microsoft Edge WebView2 Runtime", "144.0.2", "Microsoft Corporation")]), web)
    r = found["microsoft:Microsoft Edge"]
    assert r.close == "Update Microsoft Edge to 144.0.2 or newer." and not r.urgent and r.links == ("https://msrc.microsoft.com/update-guide",)
    assert any(WIN in m and "no entry with a version" in m for m in got["missed"])


def test_a_program_on_the_cisa_list():
    rows = [("CVE-2026-0001", "Maker", "Tool", "2026-01-02"), ("CVE-2025-0002", "Maker", "Tool", "2025-01-02"), ("CVE-2025-0003", "Other Firm", "Tool", "2025-01-02"), ("CVE-2026-0004", "Microsoft", "Tool", "2026-01-01")]
    web = Web(**{feeds.CISA: cisa_data(*rows), feeds.cve_url("CVE-2026-0001"): record(version="0", lessThan="2.4"), feeds.cve_url("CVE-2025-0002"): record(version="0", lessThan="1.1")})
    pc = here(programs=[("Tool 2.0 (x64)", "2.0", "Maker Inc."), ("Unrelated", "1", "X"), ("Tool", "1.0", "Microsoft Corporation")])
    got, found = look(pc, web)
    r = found["cisa:Tool 2.0 (x64)"]
    assert r.urgent and r.ids == ("CVE-2026-0001",) and r.ranges == ({"from": "", "below": "2.4", "upto": ""},) and "to 2.4 or newer" in r.close
    assert feeds.cve_url("CVE-2025-0003") not in web.asked and feeds.cve_url("CVE-2026-0004") not in web.asked                    # another maker's, and Microsoft's own
    assert (got["found"], got["urgent"], got["on"], got["drafts"]) == (1, 1, 1, 0)
    newer = here(programs=[("Tool 2.5 (x64)", "2.5", "Maker Inc.")])
    got, found = look(newer, web)
    assert got["found"] == 0 and not rules.applies(found["cisa:Tool 2.0 (x64)"], newer)                                   # updated: quiet, and it would tell when the old one came back


@pytest.mark.parametrize("version, hit", [("24.22.0", True), ("24.22.1", False), ("22.23.0", True), ("22.23.4", False)])
def test_a_part_inside_a_program_is_that_program(version, hit):
    both = {"containers": {"cna": {"affected": [{"vendor": "Google", "product": "Brotli", "versions": [{"status": "affected", "version": "0", "lessThan": "99"}]},
                                                {"vendor": "nodejs", "product": "node", "versions": [{"status": "affected", "version": "24.0.0", "lessThan": "24.22.1"}, {"status": "affected", "version": "22.0.0", "lessThan": "22.23.4"}]}]}}}
    web = Web(**{feeds.CISA: cisa_data(("CVE-2026-0001", "Google", "Brotli", "2026-01-02")), feeds.cve_url("CVE-2026-0001"): both})
    got, found = look(here(programs=[("Node.js", version, "Node.js Foundation"), ("Other", "1", "X")]), web)
    assert bool(found) is hit and got["unsure"] == [] and (not hit or found["cisa:Node.js"].urgent)


def test_a_part_whose_record_does_not_name_the_program_is_told_not_guessed():
    rows = [("CVE-2026-0001", "Google", "Brotli", "2026-01-02"), ("CVE-2014-0160", "OpenSSL", "OpenSSL", "2022-05-04"), ("CVE-2026-0003", "Maker", "Brotlinger", "2026-01-02")]
    web = Web(**{feeds.CISA: cisa_data(*rows), **{feeds.cve_url(c): record("Brotli", "Google", version="0", lessThan="99") for c in ("CVE-2026-0001", "CVE-2014-0160")}})
    got, found = look(here(programs=[("Node.js", "24.24.0", "Node.js Foundation")]), web)
    assert not found and len(got["unsure"]) == 1 and "Node.js 24.24.0 contains Brotli" in got["unsure"][0] and "CVE-2026-0001" in got["unsure"][0]      # versions of the part say nothing; an old one is no news


@pytest.mark.parametrize("version, goal", [("24.24.0", ""), ("24.22.1", ""), ("24.22.0", "24.22.1"), ("22.23.4", ""), ("22.1.0", "22.23.4"), ("20.19.0", "22.23.4"), ("25.9.0", "26.12.1"), ("26.12.0", "26.12.1"), ("26.12.1", ""), ("27.0.0", "")])
def test_a_known_answer_is_used_when_the_record_does_not_say_it(version, goal):
    """The real list: Node.js has the fix for its Brotli in these versions, and the CVE record names Brotli alone."""
    web = Web(**{feeds.CISA: cisa_data(("CVE-2026-111497", "Google", "Brotli", "2026-10-22"))})
    got, found = look(here(programs=[("Node.js", version, "Node.js Foundation")]), web)
    assert got["unsure"] == [] and got["missed"] == [] and bool(found) is bool(goal) and feeds.cve_url("CVE-2026-111497") not in web.asked
    assert not goal or (found["cisa:Node.js"].urgent and f"Update Node.js to {goal} or newer." == found["cisa:Node.js"].close)
    assert any(x.startswith("known answers: ") and "CVE-2026-111497" in x and "Node.js" in x for x in got["seen"])


@pytest.mark.parametrize("name, version, hits", [("Mozilla Firefox (x64 en-GB)", "146.0", 0), ("Mozilla Firefox (x64 en-GB)", "38.1.1", 0), ("Mozilla Firefox (x64 en-GB)", "38.1.0", 1), ("Mozilla Firefox (x64 en-GB)", "3.6.11", 3),
                                                 ("Mozilla Maintenance Service", "146.0", 0)])
def test_old_entries_that_name_no_version_are_answered(name, version, hits):
    rows = [("CVE-2015-4495", "Mozilla", "Firefox", "2022-05-25"), ("CVE-2013-1675", "Mozilla", "Firefox", "2022-03-03"), ("CVE-2010-3765", "Mozilla", "Multiple Products", "2025-10-06")]
    got, found = look(here(programs=[(name, version, "Mozilla")]), Web(**{feeds.CISA: cisa_data(*rows)}))
    assert got["unsure"] == [] and got["missed"] == [] and sum(len(r.ids) for r in found.values()) == hits
    assert "CVE-2010-3765" in next(x for x in got["seen"] if x.startswith("known answers"))


def test_a_known_answer_is_only_for_the_program_it_names():
    web = Web(**{feeds.CISA: cisa_data(("CVE-2026-111497", "Google", "Brotli", "2026-10-22")), feeds.cve_url("CVE-2026-111497"): record("Brotli", "Google", version="1.0.3", lessThan="1.0.10")})
    got, found = look(here(programs=[("Brotli", "1.0.9", "Google")]), web)
    assert found["cisa:Brotli"].close == "Update Brotli to 1.0.10 or newer." and not any("known answers" in x for x in got["seen"])


def test_a_weakness_that_windows_does_not_have_is_told_as_such_and_only_that_one():
    rows = [("CVE-2025-48384", "Git", "Git", "2025-08-25"), ("CVE-2026-0001", "Git", "Git", "2026-01-02")]
    web = Web(**{feeds.CISA: cisa_data(*rows), feeds.cve_url("CVE-2026-0001"): record("git", "git", version=">= 2.45.0, < 2.45.9")})
    got, found = look(here(programs=[("Git", "2.45.1", "The Git Development Community")]), web)
    assert found["cisa:Git"].ids == ("CVE-2026-0001",) and got["unsure"] == [] and any("CVE-2025-48384" in x and "not on Windows" in x for x in got["seen"])


def test_every_known_answer_in_the_file_can_be_used():
    import tomllib
    answers = tomllib.loads((ROOT / "bulletins" / "products.toml").read_text(encoding="utf-8"))["answer"]
    for a in answers:
        assert set(a) == {"cve", "program", "link"} | ({"fixed"} if "fixed" in a else {"windows"}) and a["link"].startswith("https://") and a["cve"].startswith("CVE-")
        assert a.get("windows", False) is False and a.get("fixed", ["1.0"]) == sorted(a.get("fixed", ["1.0"]), key=versions.key)


def test_no_known_answers_says_nothing_about_them():
    got, _found = look(here(programs=[("Tool", "1", "X")]), Web(**{feeds.CISA: cisa_data(("CVE-2026-0001", "Y", "Z", "2026-01-02"))}))
    assert not any("known answers" in x for x in got["seen"])


def test_a_package_that_shield_needs_is_not_to_be_removed(tmp_path):
    assert {"pillow", "pystray", "pytest"} <= research.needed() and research.needed(tmp_path / "none") == set()
    web = Web(**{feeds.OSV.format("PyPI"): lambda t: zipped(t, advisory("GHSA-5", "pillow", [{"introduced": "0"}]), advisory("GHSA-6", "other", [{"introduced": "0"}]))})
    _got, found = look(here(python={"pillow": "13.0.0", "other": "1"}), web)
    assert "Do not remove it, Shield needs it." in found["osv:PyPI:pillow"].close and "Remove it if you do not need it." in found["osv:PyPI:other"].close


def test_what_cannot_be_decided_is_said_not_guessed():
    rows = [("CVE-2026-0001", "Maker", "Tool", "2026-01-02"), ("CVE-2026-0002", "Maker", "Tool", "2026-01-02"), ("CVE-2026-0003", "Maker", "Multiple Products", "2026-01-02"), ("CVE-2020-0003", "Maker", "Multiple Products", "2020-01-02")]
    web = Web(**{feeds.CISA: cisa_data(*rows), feeds.cve_url("CVE-2026-0001"): record(version="see the notes")})
    got, found = look(here(programs=[("Tool", "2.0", "Maker")]), web)
    assert not found and len(got["unsure"]) == 3 and all("https://www.cve.org/CVERecord?id=CVE-2026-000" in u for u in got["unsure"])


def test_a_part_of_a_browser_is_the_browser():
    web = Web(**{feeds.CISA: cisa_data(("CVE-2026-0001", "Google", "Chromium V8", "2026-01-02")), feeds.cve_url("CVE-2026-0001"): record("Chrome", "Google", version="144.0.5", lessThan="144.0.5")})
    _got, found = look(here(programs=[("Google Chrome", "144.0.1", "Google LLC")]), web)
    assert found["cisa:Google Chrome"].ranges[0]["below"] == "144.0.5"


def test_old_entries_that_cannot_be_decided_are_one_line():
    rows = [("CVE-2010-0001", "Maker", "Tool", "2026-01-03"), ("CVE-2013-0002", "Maker", "Multiple Products", "2026-01-02"), ("CVE-2020-0003", "Maker", "Tool", "2026-01-02"), ("CVE-2021-0004", "Maker", "Tool", "2026-01-01")]
    got, found = look(here(programs=[("Tool", "2.0", "Maker")]), Web(**{feeds.CISA: cisa_data(*rows), feeds.cve_url("CVE-2010-0001"): record(version="see the notes")}))
    assert not found and len(got["unsure"]) == 2 and "CVE-2021-0004" in got["unsure"][0]                  # five years back is not old yet
    assert got["unsure"][1] == "Tool: 3 old entries give no version to compare: CVE-2020-0003, CVE-2013-0002, CVE-2010-0001"


def test_one_weakness_under_two_numbers_counts_once():
    e = lambda *ids: {"ids": list(ids)}                                                                       # noqa: E731
    assert research.together([e("GHSA-1", "CVE-2026-0001"), e("PYSEC-7", "CVE-2026-0001"), e("GHSA-2")]) == ["CVE-2026-0001", "GHSA-2"]
    assert research.together([e("GHSA-1"), e("PYSEC-1"), e("X", "GHSA-1", "PYSEC-1")]) == ["GHSA-1"]           # the third one joins the first two
    assert research.together([e("CVE-2025-9"), e("CVE-2026-10"), e("CVE-2026-9")]) == ["CVE-2026-10", "CVE-2026-9", "CVE-2025-9"] and research.together([]) == []
    web = Web(**{feeds.OSV.format("PyPI"): lambda t: zipped(t, advisory("GHSA-1", "lib", [{"introduced": "0"}, {"fixed": "2"}], aliases=["CVE-2026-0001"]),
                                                                                             advisory("PYSEC-1", "lib", [{"introduced": "0"}, {"fixed": "2"}], aliases=["CVE-2026-0001"]))})
    _got, found = look(here(python={"lib": "1.0"}), web)
    assert found["osv:PyPI:lib"].title == "lib 1.0 has 1 known weakness(es): CVE-2026-0001"


def test_only_json_is_asked_for(tmp_path):
    seen = []

    def opener(_url, headers, _timeout):
        seen.append(headers["Accept"])
        return Answer(b"{}", {})
    feeds.fetch(feeds.MICROSOFT, tmp_path / "x", 100, opener=opener)
    assert seen == ["application/json"]                                                                        # Microsoft sends XML when anything else is welcome too


def test_only_the_newest_records_are_asked_for():
    rows = [(f"CVE-2026-{n:04}", "Maker", "Tool", f"2026-01-{n:02}") for n in range(1, 20)]
    web = Web(**{feeds.CISA: cisa_data(*rows)})
    look(here(programs=[("Tool", "2.0", "Maker")]), web)
    asked = [u for u in web.asked if "cvelistV5" in u]
    assert len(asked) == research.RECORDS_PER_PROGRAM and "CVE-2026-0019" in asked[0]


def test_packages(tmp_path):
    entries = [advisory("GHSA-1", "Lib", [{"introduced": "0"}, {"fixed": "1.5"}], aliases=["CVE-2026-0001"]), advisory("GHSA-2", "lib", [{"introduced": "0"}, {"fixed": "1.10"}]),
               advisory("GHSA-3", "lib", [{"introduced": "5"}, {"fixed": "6"}]), advisory("MAL-9", "evil", exact=["6.6"]), advisory("GHSA-6", "both", [{"introduced": "0"}, {"fixed": "2"}], exact=["1.0"]), advisory("GHSA-5", "nofix", [{"introduced": "0"}])]
    web = Web(**{feeds.CISA: cisa_data(("CVE-2026-0001", "Someone", "Lib", "2026-01-01")), feeds.OSV.format("PyPI"): lambda t: zipped(t, *entries), feeds.OSV.format("npm"): lambda t: zipped(t, advisory("GHSA-7", "@a/b", [{"introduced": "0"}, {"fixed": "2.0.0"}]))})
    got, found = look(here(python={"lib": "1.0", "evil": "6.6", "nofix": "3", "fine": "1", "both": "1.0"}, npm={"@a/b": {"1.0.0", "2.0.0"}}), web)
    lib = found["osv:PyPI:lib"]
    assert lib.urgent and lib.ids == ("GHSA-1", "CVE-2026-0001", "GHSA-2") and lib.close == "Update lib to 1.10 or newer." and lib.title.endswith("has 2 known weakness(es), 1 of them used in attacks: CVE-2026-0001")
    evil = found["osv:PyPI:evil"]
    assert evil.urgent and evil.versions == ("6.6",) and "malicious" in evil.title and evil.close.startswith("Remove evil now")
    assert not found["osv:PyPI:nofix"].urgent and "no version with the fix" in found["osv:PyPI:nofix"].close and found["osv:PyPI:nofix"].title.endswith("weakness(es): GHSA-5") and rules.applies(found["osv:PyPI:nofix"], here(python={"nofix": "4"}))
    assert found["osv:PyPI:both"].versions == () and found["osv:PyPI:both"].ranges                      # the range says it already
    assert found["osv:npm:@a/b"].kind == "npm" and set(found) == {"osv:PyPI:both", "osv:PyPI:lib", "osv:PyPI:evil", "osv:PyPI:nofix", "osv:npm:@a/b"} and "5 packages compared" in got["seen"][3]


def test_without_packages_nothing_is_downloaded_for_them():
    web = Web()
    look(here(), web)
    assert not [u for u in web.asked if "osv-" in u]


def test_a_source_that_fails_keeps_its_drafts_and_is_named():
    Store().save([rule(id="microsoft:w", source="Microsoft"), rule(id="cisa:t", source="CISA"), rule(id="osv:PyPI:lib", source="OSV", kind="python", name="lib")])
    got, found = look(here(python={"lib": "9"}), Web(**{feeds.MICROSOFT: feeds.FeedError("no connection (URLError)"), feeds.OSV.format("PyPI"): lambda t: zipped(t)}))
    assert set(found) == {"microsoft:w"} and got["missed"] == ["Microsoft's monthly releases: no connection (URLError)"]
    got, found = look(here(python={"lib": "9"}), Web(**{feeds.CISA: feeds.FeedError("x"), feeds.OSV.format("PyPI"): feeds.FeedError("y")}))
    assert found == {} and len(got["missed"]) == 2


def test_a_part_of_the_pc_that_cannot_be_read_is_named_and_the_rest_goes_on():
    class Closed:
        python, npm, programs = {}, {}, []

        @property
        def windows(self):
            raise PermissionError
    got, _found = look(Closed(), Web())
    assert got["missed"] == ["Microsoft's monthly releases: PermissionError"] and len(got["seen"]) == 4


def test_three_numbers_are_named_and_the_others_counted():
    assert [research._names(["a", "b", "c", "d"][:n]) for n in (0, 1, 3, 4)] == ["", "a", "a, b, c", "a, b, c and 1 more"]
    e = lambda *ids: {"ids": list(ids)}                                                                       # noqa: E731
    assert research.together([e("GHSA-1", "PYSEC-1"), e("PYSEC-1", "CVE-2026-1"), e("GHSA-1")]) == ["CVE-2026-1"]        # joined twice, and still one


def test_the_oldest_of_two_installed_versions_counts():
    web = Web(**{"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Jan": month_data([("CVE-2026-0020", "144.0.2", "x", False)], "Microsoft Edge (Chromium-based)")})
    edge = lambda *vs: here(programs=[("Microsoft Edge", v, "Microsoft Corporation") for v in vs])            # noqa: E731
    assert "microsoft:Microsoft Edge" in look(edge("145.0", "143.0.1"), web)[1] and "microsoft:Microsoft Edge" in look(edge("odd", "143.0.1"), web)[1]
    got, _found = look(edge("145.0"), web)
    assert "2026-Jan compared with Microsoft Edge (Chromium-based)" in got["seen"][1] and "Microsoft: no entry with a version for " + WIN + " in 2026-Jan" in got["missed"]


def test_windows_without_a_known_number_of_the_update():
    web = Web(**{"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Jan": month_data([("CVE-2026-0010", "10.0.26200.200", "Release Notes", False)])})
    r = look(here(), web)[1][f"microsoft:{WIN}"]
    assert r.close == "Install the newest updates in Windows Settings, Windows Update, and restart." and r.title.endswith("lacks fixes for 1 weakness(es)")


@pytest.mark.parametrize("year, told", [("2024", 0), ("2025", 1), ("2026", 1)])
def test_an_entry_that_names_no_product_is_told_when_it_is_from_last_year_or_newer(year, told):
    got, _found = look(here(programs=[("Tool", "2.0", "Maker")]), Web(**{feeds.CISA: cisa_data((f"CVE-{year}-0003", "Maker", "Multiple Products", f"{year}-12-30"), ("CVE-2026-0009", "", "Multiple Products", "2026-01-02"))}))
    assert len(got["unsure"]) == told and "installed programs compared with the CISA list, 0 have a name on it" in got["seen"][2]


@pytest.mark.parametrize("year, told", [("2024", 0), ("2025", 1)])
def test_a_part_without_the_fix_of_its_program_is_told_when_it_is_from_last_year_or_newer(year, told):
    web = Web(**{feeds.CISA: cisa_data((f"CVE-{year}-0001", "Google", "Brotli", "2026-01-02")), feeds.cve_url(f"CVE-{year}-0001"): record("Brotli", "Google", version="0", lessThan="99")})
    assert len(look(here(programs=[("Node.js", "24.24.0", "Node.js Foundation")]), web)[0]["unsure"]) == told


def test_a_record_with_an_exact_version_or_with_one_that_cannot_be_read():
    rows = [("CVE-2026-0001", "Maker", "Tool", "2026-01-02"), ("CVE-2026-0002", "Maker", "Tool", "2026-01-01")]
    web = Web(**{feeds.CISA: cisa_data(*rows), feeds.cve_url("CVE-2026-0001"): record(version="2.0"), feeds.cve_url("CVE-2026-0002"): record(version="0", lessThan="2.4")})
    r = look(here(programs=[("Tool", "2.0", "Maker")]), web)[1]["cisa:Tool"]
    assert r.ids == ("CVE-2026-0001", "CVE-2026-0002") and r.ranges == ({"from": "2.0", "below": "", "upto": "2.0"}, {"from": "", "below": "2.4", "upto": ""}) and r.title == "Tool 2.0 has 2 weakness(es) used in attacks: CVE-2026-0001, CVE-2026-0002"
    web.pages[feeds.cve_url("CVE-2026-0002")] = record(version="3.0")
    r = look(here(programs=[("Tool", "2.0", "Maker")]), web)[1]["cisa:Tool"]
    assert r.ids == ("CVE-2026-0001",) and r.close == "Update Tool to the newest version, or remove it."


def test_versions_outside_the_ranges_and_entries_that_cannot_be_read():
    entries = [advisory("GHSA-1", "lib", [{"introduced": "0"}, {"fixed": "2"}, {"introduced": "5"}, {"fixed": "6"}], exact=["7.7"]), *(advisory(f"MAL-{n}", "evil", [{"introduced": "0"}]) for n in range(1, 5)), advisory("GHSA-9", "evil", [{"introduced": "0"}])]
    web = Web(**{feeds.OSV.format("npm"): lambda t: zipped(t, *entries, extra=[("GHSA-4.json", '{"package": {"name": "lib"} broken')])})
    got, found = look(here(npm={"lib": {"1.0", "7.7", "4.0"}, "evil": {"1"}}), web)
    lib, evil = found["osv:npm:lib"], found["osv:npm:evil"]
    assert lib.versions == ("7.7",) and lib.ranges == ({"from": "", "below": "2", "upto": ""},) and lib.close == "Update lib to 2 or newer." and lib.links == ("https://osv.dev/vulnerability/GHSA-1",)
    assert evil.urgent and [x.rsplit("/", 1)[1][:4] for x in evil.links] == ["MAL-"] * 3 and evil.title.endswith("and 1 more") and "npm packages: 1 entries could not be read" in got["missed"]


@pytest.mark.parametrize("away, stays", [(feeds.MICROSOFT, "microsoft:w"), (feeds.CISA, "cisa:t"), (feeds.OSV.format("npm"), "osv:npm:lib")])
def test_only_what_a_source_that_was_away_said_before_stays(away, stays):
    """What was not switched on yet and is not said any more goes away, unless nobody could ask."""
    Store().save([rule(id="microsoft:w", source="Microsoft", state="draft"), rule(id="cisa:t", source="CISA", state="draft"), rule(id="osv:npm:lib", source="OSV", kind="npm", name="lib", state="draft")])
    web = Web(**{feeds.OSV.format("npm"): lambda t: zipped(t)})
    web.pages[away] = feeds.FeedError("no connection")
    got, found = look(here(npm={"lib": {"9"}}), web)
    assert set(found) == {stays} and len(got["missed"]) == 1 and got["complete"] == ""


def test_damaged_rules_stop_the_look_before_anything_is_downloaded(home):
    home.mkdir(parents=True)
    (home / "rules.json").write_text("{", encoding="utf-8")
    web = Web()
    with pytest.raises(RuleError):
        look(here(), web)
    assert not web.asked


@pytest.mark.parametrize("text", ["{", "[]", "{}", '{"when": "x", "seen": [], "missed": [], "unsure": []}', '{"when": "2026-01-01T00:00:00+00:00", "seen": 1, "missed": [], "unsure": []}'])
def test_a_damaged_note_of_the_last_look_counts_as_none(home, text):
    home.mkdir(parents=True)
    (home / "last_look.json").write_text(text, encoding="utf-8")
    assert research.last_look() == {}


# ---- the command

def test_a_check_of_ones_own(capsys):
    assert cli.main(["add", "--program", "7-Zip", "--below", "26.01", "--title", "Archives can run code", "--link", "https://example.com/a", "--urgent"]) == 0
    assert cli.main(["add", "--program", "7-Zip", "--below", "26.01", "--title", "Archives can run code"]) == 1
    assert cli.main(["add", "--python", "Bad_Lib", "--version", "1.2", "--title", "Malicious"]) == 0 and cli.main(["add", "--port", "4444", "--title", "x"]) == 0
    assert cli.main(["add", "--file", "%APPDATA%\\x\\*.js", "--title", "x", "--close", "Delete it."]) == 0 and cli.main(["add", "--npm", "a", "--upto", "3", "--from", "2", "--title", "x"]) == 0
    a, b, c, d, e = Store().load()
    assert a.urgent and a.close == "Update 7-Zip to 26.01 or newer." and a.source == rules.OWN and a.state == "on" and b.name == "bad-lib" and b.versions == ("1.2",) and c.kind == "port"
    assert d.close == "Delete it." and e.ranges == ({"from": "2", "below": "", "upto": "3"},)
    assert cli.main(["add", "--program", "X", "--title", "no version"]) == 1 and "needs a version" in capsys.readouterr().err and len(Store().load()) == 5
    assert cli.main(["list"]) == 0 and "FAIL  you" in capsys.readouterr().out


def test_the_look_as_a_command(monkeypatch, capsys):
    monkeypatch.setattr(cli, "lockfiles", lambda: [])
    monkeypatch.setattr(research, "look", lambda *a, **k: {"seen": ["s"], "missed": ["m"], "unsure": ["u"], "drafts": 0, "on": 9, "found": 3, "urgent": 1})
    assert cli.main([]) == 0
    assert capsys.readouterr().out.splitlines() == ["Compared: s", "NOT LOOKED AT: m", "Look at these yourself: u", "Done: 3 published weakness(es) concern this PC, 1 of them used in attacks: update these first. The card says what to do."]
    for found, words in ((2, "Done: 2 published weakness(es) concern this PC. The card says what to do."), (0, "Done: nothing published in these lists concerns this PC.")):
        monkeypatch.setattr(research, "look", lambda *a, n=found, **k: {"seen": [], "missed": [], "unsure": [], "drafts": 0, "on": 9, "found": n, "urgent": 0})
        assert cli.main([]) == 0 and capsys.readouterr().out.splitlines() == [words]

    def broken(*a, **k):
        raise RuleError("rules.json cannot be read")
    monkeypatch.setattr(research, "look", broken)
    assert cli.main([]) == 1 and "Not done" in capsys.readouterr().err


def test_lock_files_of_the_mcp_projects(tmp_path):
    (tmp_path / "p" / "node_modules").mkdir(parents=True)
    (tmp_path / "q").mkdir()
    (tmp_path / "q" / "package-lock.json").write_text("{}")
    lock = {"packages": {"": {"version": "0"}, "node_modules/a": {"version": "1"}, "node_modules/a/node_modules/@x/b": {"version": "2"}, "node_modules/c": {}}}
    (tmp_path / "p" / ".mcp.json").write_text("{}")
    (tmp_path / "p" / "package-lock.json").write_text(json.dumps(lock))
    files = cli.lockfiles({"mcp_project_roots": [str(tmp_path), str(tmp_path / "none")]})
    assert files == [tmp_path / "p" / "package-lock.json"]
    folder = tmp_path / "roam" / "npm" / "node_modules" / "@y" / "z"
    folder.mkdir(parents=True)
    (folder / "package.json").write_text('{"name": "@y/z", "version": "7"}')
    assert inventory.Inventory(files, {"APPDATA": str(tmp_path / "roam")}).npm == {"a": {"1"}, "@x/b": {"2"}, "@y/z": {"7"}}
    assert inventory.Inventory().python["pytest"] and inventory.windows_name(19045, "22H2", "AMD64") == "Windows 10 Version 22H2 for x64-based Systems"
    assert inventory.windows_name(22000, "21H2", "ARM64").startswith("Windows 11 Version 21H2 for ARM64") and inventory.windows_name(21999, "x", "x").startswith("Windows 10")


# ---- the check

def saved(*found, days=0, missed=()):
    Store().save(list(found))
    when = (datetime.now().astimezone() - timedelta(days=days)).isoformat(timespec="seconds")
    (Store().path.parent / "last_look.json").write_text(json.dumps({"when": when, "seen": ["s"], "missed": list(missed), "unsure": ["u"]}), encoding="utf-8")


@pytest.fixture
def pc(monkeypatch):
    box = types.SimpleNamespace(now=here(programs=[("Tool", "1.0", "")]))
    monkeypatch.setattr(ck, "_inventory", lambda config: box.now)
    return box


def test_the_check_before_the_first_look(pc):
    r = ck.run({})
    assert r.status == "SKIP" and ck.ACTION in r.details[0]
    Store().save([rule(state="on")])
    assert ck.run({}).status == "WARN"                                                     # a check of one's own works without a look, and the reminder comes too


@pytest.mark.parametrize("found, days, missed, status, words", [
    ([], 0, (), "PASS", "0 check(s) on"), ([{"state": "on"}], 0, (), "WARN", "1 published"), ([{"state": "on", "urgent": True}], 0, (), "FAIL", "1 used in attacks"),
    ([{"state": "on", "name": "Other"}], 0, (), "PASS", "1 check(s) on"), ([{}], 0, (), "WARN", "1 new check(s)"), ([{"state": "left out"}], 0, (), "PASS", "0 check(s) on"),
    ([], 30, (), "WARN", "another look"), ([], 29, (), "PASS", ""), ([], 0, ("CISA: x",), "WARN", "another look")])
def test_what_the_card_says(pc, found, days, missed, status, words):
    saved(*[rule(**f) for f in found], days=days, missed=missed)
    r = ck.run({})
    assert r.status == status and words in r.message and r.severity == "HIGH" and (r.status == "PASS") == (not r.remediation)


NO_FIX = {"kind": "python", "name": "pillow", "state": "on", "source": "OSV", "ranges": [{"from": "0", "below": "", "upto": "13.0.0"}]}


@pytest.mark.parametrize("change, days, status, words", [
    ({}, 0, "PASS", "Nothing to do now: 1 known weakness(es) without a fix yet (pillow)"), ({}, 6, "PASS", "Nothing to do now"), ({}, 7, "WARN", "another look"),
    ({"urgent": True}, 0, "FAIL", "1 used in attacks"), ({"name": "other"}, 0, "WARN", "1 published"), ({"source": rules.OWN}, 0, "WARN", "1 published"),
    ({"ranges": [{"from": "0", "below": "13.1.0", "upto": ""}]}, 0, "WARN", "1 published")])
def test_a_weakness_without_a_fix_in_a_package_shield_needs_is_named_but_no_warning(pc, change, days, status, words):
    pc.now = here(python={"pillow": "13.0.0", "other": "1"})
    saved(rule(**{**NO_FIX, **change}), days=days)
    r = ck.run({})
    assert r.status == status and words in r.message and (ck.review_label() == "") == (words != "1 published" and status != "FAIL")
    assert any("no fix yet: " in d and "pillow 13.0.0" in d for d in r.details) is (not change)
    assert days < 7 or any("7 days ago. There may be a fix for pillow now" in d for d in r.details)


def test_no_fix_yet_does_not_hide_another_weakness_and_follows_the_reminder_setting(pc):
    pc.now = here(python={"pillow": "13.0.0"}, programs=[("Tool", "1.0", "")])
    saved(rule(**NO_FIX), rule(id="y", state="on"), days=8)
    r = ck.run({})
    assert r.status == "WARN" and r.message.startswith("1 published") and "pillow" not in r.remediation and any("no fix yet" in d for d in r.details)
    saved(rule(**NO_FIX), days=8)
    assert ck.run({"checks": {ck.CHECK_ID: {"remind_days": 0}}}).status == "PASS"
    saved(rule(**NO_FIX), days=3)
    r = ck.run({"checks": {ck.CHECK_ID: {"remind_days": 3}}})
    assert r.status == "WARN" and any("3 days ago. There may be a fix for pillow now" in d for d in r.details)
    pc.now = here(npm={"pillow": {"13.0.0"}})
    saved(rule(**{**NO_FIX, "kind": "npm"}))                                               # another package with the same name
    assert ck.run({}).status == "WARN"


@pytest.fixture
def quiet(monkeypatch):
    """What the look by itself would start."""
    ran = []
    monkeypatch.setattr(ck, "popen_hidden", None)                                            # nothing real from here
    real = ck.look_by_itself
    monkeypatch.setattr(ck, "look_by_itself", lambda cfg, last: real(cfg, last, start=lambda args, **kw: ran.append((args, kw))))
    return ran


def daily(days=1, **more):
    return {"checks": {ck.CHECK_ID: {"look_every_days": days, **more}}}


def test_shield_looks_by_itself_only_when_the_owner_wants_that(pc, quiet):
    saved(days=40)
    for off in ({}, daily(0), daily(-1), daily(True), daily("1"), daily(None)):
        ck.run(off)
    assert quiet == [] and not (Store().path.parent / "auto_look.started").exists()
    r = ck.run(daily())
    args, how = quiet[0]
    assert args[1:] == ["-B", "-m", "bulletins", "auto"] and how["cwd"] == str(ROOT) and how["stdout"] == subprocess.DEVNULL
    assert "Shield looks by itself every 1 day(s); a look has just started in the background" in r.details
    r = ck.run(daily())
    assert len(quiet) == 1 and "Shield looks by itself every 1 day(s)" in r.details                    # not again at each scan


def test_when_a_look_by_itself_is_due(pc, quiet):
    saved(days=1)
    ck.run(daily(2))
    assert quiet == []
    ck.run(daily(1))
    assert len(quiet) == 1
    mark, now = Store().path.parent / "auto_look.started", datetime.now().timestamp()
    for age, count in ((ck.TRY_AGAIN - 60, 1), (ck.TRY_AGAIN + 60, 2)):
        ck.os.utime(mark, (now - age, now - age))
        ck.run(daily(1))
        assert len(quiet) == count
    saved(days=0)
    ck.os.utime(mark, (now - 99999, now - 99999))
    ck.run(daily(1))
    assert len(quiet) == 2                                                                             # done today
    saved(days=0, missed=["CISA: no connection"])
    ck.run(daily(1))
    assert len(quiet) == 3                                                                             # a source is missing: again, but not at once
    ck.os.utime(mark, (now + 99999, now + 99999))                                                      # the clock was set back: a mark from the future does not stop it for ever
    ck.run(daily(1))
    assert len(quiet) == 4


def test_the_first_look_can_start_by_itself(pc, quiet):
    r = ck.run(daily())
    assert r.status == "SKIP" and len(quiet) == 1 and "started by itself" in r.details[0]


def test_a_look_that_cannot_start_is_no_all_clear(pc, monkeypatch):
    import process_utils
    saved(days=5)
    seen = process_utils.start_looking()

    def broken(*a, **k):
        raise PermissionError
    then = datetime(2026, 1, 2).timestamp()
    assert ck.look_by_itself({**ck.DEFAULTS, "look_every_days": 1}, research.last_look(), start=lambda *a, **k: None, now=lambda: then) is True
    assert (Store().path.parent / "auto_look.started").stat().st_mtime == then
    assert ck.look_by_itself({**ck.DEFAULTS, "look_every_days": 1}, research.last_look(), start=broken) is False and seen == ["the look at the bulletins could not be started"]


@pytest.mark.parametrize("complete, status", [(0, "PASS"), (6, "PASS"), (7, "WARN"), (None, "WARN")])
def test_a_source_that_was_away_is_a_note_for_a_week_when_shield_tries_again_by_itself(pc, quiet, complete, status):
    saved(missed=["CISA: no connection"])
    path = Store().path.parent / "last_look.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if complete is not None:
        data["complete"] = (datetime.now().astimezone() - timedelta(days=complete)).isoformat(timespec="seconds")
    path.write_text(json.dumps(data), encoding="utf-8")
    r = ck.run(daily())
    assert r.status == status and any("Not looked at last time: CISA: no connection" in d for d in r.details) and any("tries again by itself" in d for d in r.details) is (status == "PASS")
    assert ck.run({}).status == "WARN"                                                                  # nobody tries again: the owner is told


def test_offline_changes_nothing_when_nobody_pressed_the_button(home, monkeypatch, capsys):
    got, _ = look(here(), Web())
    assert got["complete"] == got["when"]
    text = (home / "last_look.json").read_text(encoding="utf-8")

    def away(url, target, limit, **k):
        raise feeds.FeedError("no connection (URLError)")
    got = research.look(here(python={"a": "1"}), say=lambda t: None, fetch=away, now=NOW, by_itself=True)
    assert got["offline"] and (home / "last_look.json").read_text(encoding="utf-8") == text
    got = research.look(here(python={"a": "1"}), say=lambda t: None, fetch=away, now=NOW + timedelta(days=1))   # with the button, it is said
    assert got["missed"] and got["complete"] == json.loads(text)["when"] and got["when"] != got["complete"]
    got = research.look(here(), say=lambda t: None, fetch=Web(), now=NOW + timedelta(days=2), by_itself=True)       # online again
    assert "offline" not in got and research.last_look()["complete"] == got["when"] == (NOW + timedelta(days=2)).isoformat(timespec="seconds")
    asked = []
    monkeypatch.setattr(cli, "lockfiles", lambda: [])
    monkeypatch.setattr(cli.research, "look", lambda here, **k: asked.append(k["by_itself"]) or {"offline": True})
    assert cli.main(["auto"]) == 0 and "nothing was changed" in capsys.readouterr().out and cli.main([]) == 0 and asked == [True, False]


def test_the_card_says_who_stands_in_the_way_of_an_update_and_gives_the_command(pc):
    dists = [types.SimpleNamespace(metadata={"Name": n}, version=v, requires=r) for n, v, r in (("cryptography", "46.0.5", None), ("msal", "1.34.0", ["cryptography<49"]))]
    pc.now = here(python={"cryptography": "46.0.5", "msal": "1.34.0"}, programs=[("Tool", "1.0", "")])
    pc.now.python_uses = upgrade.uses(dists)
    crypto = rule(id="c", kind="python", name="cryptography", state="on", close="Update cryptography.", ranges=[{"from": "", "below": "50.0.0", "upto": ""}], links=["https://osv.dev/x"])
    saved(rule(state="on", close="Update Tool."), crypto)
    r = ck.run({})
    assert r.status == "WARN" and any("msal 1.34.0 accepts only cryptography <49" in d for d in r.details) and "[~] t (found: Tool 1.0). Update Tool." in r.details
    tool, first, command, back, program = r.remediation.split("\n")
    assert program.endswith('winget upgrade --name "Tool" --exact')
    assert tool == "Update Tool." and first.startswith("Update cryptography. msal 1.34.0") and first.endswith(" https://osv.dev/x")
    assert command.endswith('"cryptography>=50.0.0" msal') and back.endswith("cryptography==46.0.5 msal==1.34.0")


def test_no_fix_yet_and_no_look_so_far_asks_for_the_first_look(pc):
    pc.now = here(python={"pillow": "13.0.0"})
    Store().save([rule(**NO_FIX)])
    r = ck.run({})
    assert r.status == "WARN" and any("have not been looked at yet" in d for d in r.details)


def test_the_reminder_can_be_switched_off_and_a_damaged_file_is_an_error(pc):
    saved(days=400)
    assert ck.run({"checks": {ck.CHECK_ID: {"remind_days": 0}}}).status == "PASS"
    Store().path.write_text("{", encoding="utf-8")
    assert ck.run({}).status == "ERROR"
    with pytest.raises(review.ReviewError):
        ck.review_items({})


def test_a_scan_reads_only_what_it_needs_and_no_network(pc, monkeypatch):
    class Careful:
        python, python_uses = {"lib": "1"}, {}

        def __getattr__(self, name):
            raise AssertionError(f"read {name}")
    pc.now = Careful()
    monkeypatch.setattr(feeds, "fetch", lambda *a, **k: pytest.fail("network"))
    saved(rule(state="on", kind="python", name="lib"))
    assert ck.run({}).status == "WARN"
    source = (ROOT / "checks" / "check_security_bulletins.py").read_text(encoding="utf-8")
    assert "feeds" not in source.replace("from bulletins import inventory, research, rules, upgrade", "")


def test_a_part_that_cannot_be_read_is_told_to_the_engine(monkeypatch, pc):
    import process_utils

    tried = []

    class Closed:
        @property
        def programs(self):
            tried.append(1)
            raise PermissionError
    pc.now = Closed()
    saved(rule(state="on"), rule(id="y", state="on"))
    missed = process_utils.start_looking()
    assert ck.run({}).status == "PASS" and missed == ["the installed programs: not readable"] and len(tried) == 1            # the engine makes a WARN of it
    saved(rule())
    assert ck.run({}).status == "WARN" and len(ck.review_items({})) == 1                                                      # it could not be looked at, so the draft stays


def test_the_button_is_there_only_when_there_is_something_to_decide(pc):
    for found, label in (([], ""), ([{"state": "on"}], "Leave one out..."), ([{"state": "on", "name": "Other"}], ""), ([{}], "Check and accept..."), ([{}, {"id": "y", "state": "on"}], "Check and accept..."),
                         ([{"name": "Other"}], ""), ([{"name": "Other", "source": rules.OWN}], "Check and accept...")):
        saved(*[rule(**f) for f in found])
        r = ck.run({})
        assert ck.review_label() == label, found
        assert bool(ck.review_items({})) is bool(label) and (r.status == "WARN") is bool(label)                  # an old draft for something that is gone or updated is not asked about


def test_what_is_used_in_attacks_comes_first(pc):
    saved(rule(id="a", state="on", title="plain"), rule(id="b", state="on", title="bad", urgent=True), rule(id="c", title="plain draft"), rule(id="d", title="bad draft", urgent=True))
    r = ck.run({})
    assert [d[:4] for d in r.details[:4]] == ["[!] ", "[~] ", "[!] ", "[~] "] and "bad (found" in r.details[0] and "bad draft" in r.details[2] and r.status == "FAIL"


def test_switching_on_and_leaving_out(pc):
    saved(rule(ids=["CVE-1"], links=["https://a"]), rule(id="hit", state="on"), rule(id="quiet", state="on", name="Other"))
    draft, hit = ck.review_items({})
    assert draft.key == "x" and not draft.why_not and dict(draft.facts)["On this PC"] == "Tool 1.0" and "CVE-1" in draft.text and "https://a" in draft.text and "Update." in draft.text
    assert hit.key == "hit" and hit.why_not and hit.refuse
    assert ck.review_accept({}, draft, "") is True and ck.review_accept({}, draft, "") is False
    with pytest.raises(review.ReviewError, match="reason"):
        ck.review_refuse({}, hit, "  ")
    assert ck.review_refuse({}, hit, " not  true ") is True
    now = {r.id: (r.state, r.reason) for r in Store().load()}
    assert now == {"x": ("on", ""), "hit": ("left out", "not true"), "quiet": ("on", "")}
    assert ck.review_accept({}, review.Item("nothing", "", (), ""), "") is False
    Store().path.write_text("{", encoding="utf-8")
    with pytest.raises(review.ReviewError):
        ck.review_accept({}, draft, "")


@pytest.mark.parametrize("answer, ok, last", [
    (types.SimpleNamespace(returncode=0, stdout="Looking at x...\nCompared: a\nDone: 1\n", stderr=""), True, "Done: 1"), (types.SimpleNamespace(returncode=1, stdout="", stderr="a\nNot done: b\n"), False, "Not done: b"),
    (types.SimpleNamespace(returncode=0, stdout="", stderr=""), False, "without a message"), (types.SimpleNamespace(returncode=1, stdout="Compared: a\n", stderr=""), False, "without a message"), (OSError("x"), False, "could not be started"), (subprocess.TimeoutExpired("x", 1), False, "stopped after 30")])
def test_the_button_runs_the_command_in_its_own_process(answer, ok, last):
    ran = []

    def run(args, **kw):
        ran.append((args, kw))
        if isinstance(answer, Exception):
            raise answer
        return answer
    got, lines = ck.action({}, run)
    assert got is ok and last in lines[-1] and not any(x.startswith("Looking") for x in lines) and ran[0][0][1:] == ["-B", "-m", "bulletins"] and ran[0][1]["cwd"] == str(ROOT)


def test_nothing_personal_is_in_the_shipped_files():
    text = (ROOT / "bulletins" / "products.toml").read_text(encoding="utf-8")
    assert "Microsoft Edge" in text and "Users" not in text
    assert "USERPROFILE" in (ROOT / "bulletins" / "rules.py").read_text(encoding="utf-8")


# ---- what a rule must look like, value by value

@pytest.mark.parametrize("change, says", [
    ({"id": ""}, "missing or too long"), ({"name": ""}, "missing or too long"), ({"title": ""}, "missing or too long"), ({"close": ""}, "missing or too long"), ({"title": 5}, "missing or too long"),
    ({"reason": "x" * (rules.TEXT_MAX + 1)}, "missing or too long"), ({"ids": [5]}, "missing or too long"), ({"kind": "odd"}, "kind or state"), ({"state": "odd"}, "kind or state"), ({"urgent": 1}, "kind or state"), ({"more": 1}, "a field that is not known"),
    ({"ranges": ["1.0"]}, "cannot be compared"), ({"ranges": [{"from": "1", "to": "2"}]}, "cannot be compared"), ({"ranges": [{"from": 1}]}, "cannot be compared"), ({"ranges": [{"from": "", "below": "", "upto": ""}]}, "cannot be compared"),
    ({"ranges": [{"below": "odd"}]}, "cannot be compared"), ({"ranges": []}, "needs a version"), ({"kind": "port", "name": "0"}, "1 to 65535"), ({"kind": "port", "name": "65536"}, "1 to 65535"), ({"kind": "port", "name": "x"}, "1 to 65535"),
    ({"good": ["1"]}, "a setting is written"), ({"kind": "setting", "name": "HKLM\\a|b"}, "a setting is written"), ({"kind": "setting", "name": "HKLM", "good": ["1"]}, "a setting is written"), ({"missing": "odd"}, "a setting is written"),
    ({"links": ["http://x"]}, "https"), ({"links": ["https://x", "ftp://x"]}, "https")])
def test_a_rule_that_is_not_right_is_refused_with_the_reason(change, says):
    with pytest.raises(RuleError, match=says):
        rule(**change)


@pytest.mark.parametrize("change", [{}, {"title": "x" * rules.TEXT_MAX}, {"ranges": [{"below": "2.0"}]}, {"ranges": [], "versions": ["1"]}, {"kind": "port", "name": "1", "ranges": []}, {"kind": "port", "name": "65535", "ranges": []},
                                    {"kind": "setting", "name": "HKLM\\a\\b|c", "good": ["1", "2"], "ranges": []}, {"links": ["https://x"]}, {"urgent": True}])
def test_a_rule_at_the_limits_is_taken(change):
    assert rule(**change).name


def test_what_the_feeds_leave_out():
    data = month_data([("CVE-1", "10.0.1.5", "5001", True)])
    data["Vulnerability"] += [{"CVE": "CVE-2", "Remediations": None, "Threats": None}, {"CVE": "CVE-3", "Remediations": [{"ProductID": None, "FixedBuild": "1"}]}]
    assert [e["cve"] for e in feeds.microsoft(data, {WIN: 0})[WIN]] == ["CVE-1"]
    for empty in ({"containers": {"cna": {}}}, {"containers": {"cna": {"affected": None}}}):
        assert feeds.cve_record(empty) == []
    several = {"containers": {"cna": {"affected": [{"vendor": None, "product": "P", "versions": [{"status": "unaffected", "version": "3"}, {"status": "affected", "version": "2"}, {"status": "affected", "version": None}]}]}}}
    assert feeds.cve_record(several) == [{"vendor": "", "product": "P", "ranges": [], "versions": ["2"]}]
