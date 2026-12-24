"""ai_block (cutting AI services off from the network), elevate and the check ai_service_block. No test changes a firewall rule."""
import importlib.util
import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

import ai_block as ab
import elevate

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_ai_service_block", ROOT / "checks" / "check_ai_service_block.py")
ck = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ck)

SVC = ab.Service("tool", "Tool", ports=(11434,), programs=("%HOME_X%\\Tool\\*.exe",), processes=("tool.exe",))


def as_windows(rule, **change):
    """The parts Windows would keep for a rule of ours."""
    have = {"Action": ["Block"], "Active": ["TRUE"], "Dir": [rule.direction.capitalize()], "Name": [rule.name]}
    have.update({"Protocol": ["6"], "LPort": [str(rule.port)]} if rule.port else {"App": [rule.program]})
    have.update(change)
    return {k: v for k, v in have.items() if v is not None}


@pytest.fixture
def programs(tmp_path):
    folder = tmp_path / "a [b]" / "Tool"
    folder.mkdir(parents=True)
    for name in ("tool.exe", "tool app.exe", "readme.txt"):
        (folder / name).write_text("x")
    return ab.programs_of(SVC, {"home_x": str(tmp_path / "a [b]")})


# ---- the list and the setting

def test_the_list_of_services_is_well_formed():
    services = ab.load_services()
    ids = [s.id for s in services]
    assert "ollama" in ids and len(set(ids)) == len(ids) and "claude" not in " ".join(ids)
    for s in services:
        assert s.name and (s.ports or s.programs or s.packages or s.sites) and all(0 < p < 65536 for p in s.ports)
        assert not ab.UNSAFE.search(s.id + s.name) and "," not in s.id


def test_ollama_is_blocked_by_default():
    assert ab.wanted({"checks": {ab.CHECK_ID: {}}}) == ["ollama"]
    assert json.loads((ROOT / "config.json").read_text(encoding="utf-8-sig"))["checks"][ab.CHECK_ID]["enabled"] is True


@pytest.mark.parametrize("config", [{}, {"checks": None}, {"checks": {ab.CHECK_ID: 5}}, {"checks": {ab.CHECK_ID: {"block": "ollama"}}}, {"checks": {ab.CHECK_ID: {"block": []}}}])
def test_a_missing_or_damaged_setting_blocks_nothing(config):
    assert ab.wanted(config) == []


def test_the_setting_changes_only_when_it_has_to():
    config = {"checks": {ab.CHECK_ID: {"block": ["ollama"]}}}
    assert ab.set_wanted(config, "ollama", True) is False
    assert ab.set_wanted(config, "jan", True) is True and ab.wanted(config) == ["ollama", "jan"]
    assert ab.set_wanted(config, "ollama", False) is True and ab.wanted(config) == ["jan"]
    empty = {}
    assert ab.set_wanted(empty, "jan", True) and ab.wanted(empty) == ["jan"]


# ---- programs and rules

def test_programs_are_found_in_a_folder_with_brackets(programs):
    assert [os.path.basename(p) for p in programs] == ["tool app.exe", "tool.exe"]
    assert ab.programs_of(SVC, {}) == [] and ab._expand("%NOT_SET%\\x.exe", {}) == ""
    folder = Path(programs[0]).parent
    (folder / "folder.exe").mkdir()
    assert len(ab.programs_of(SVC, {"HOME_X": str(folder.parent)})) == 2


def test_programs_of_a_store_app(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "X.exe").write_text("x")
    app = ab.Service("x", "X", packages=("Pub.X_",), package_programs=("*.exe", "app\\*.exe"))
    assert ab.programs_of(app, {}, [str(tmp_path)]) == [str(tmp_path / "app" / "X.exe")]
    assert ab.package_folders(()) == []


def test_a_rule_for_the_port_and_two_for_each_program(programs):
    rules = ab.rules_for(SVC, programs)
    assert [(r.direction, r.port, os.path.basename(r.program)) for r in rules] == [
        ("in", 11434, ""), ("in", 0, "tool app.exe"), ("out", 0, "tool app.exe"), ("in", 0, "tool.exe"), ("out", 0, "tool.exe")]
    assert len({r.name for r in rules}) == 5 and all(r.name.startswith("EverydayAI-Shield block: tool, ") for r in rules)
    assert str(rules[0]) == "incoming: TCP port 11434" and str(rules[2]).startswith("outgoing: ")


def test_the_name_belongs_to_the_file_and_not_to_its_place_in_the_list(programs):
    assert set(ab.rules_for(SVC, programs[1:])) < set(ab.rules_for(SVC, programs))


def test_a_rule_text_of_windows():
    got = ab.parse_rule(r"v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|Profile=Public|LPort=11434|App=C:\a=b\x.exe|Name=N|")
    assert got["Profile"] == ["Domain", "Public"] and got["App"] == [r"C:\a=b\x.exe"] and "v2.33" not in got


PORT = ab.Rule("n", "in", port=11434)
PROG = ab.Rule("n", "out", program=os.path.join(os.sep, "x", "tool.exe"))


@pytest.mark.parametrize("rule", [PORT, PROG])
@pytest.mark.parametrize("change, good", [
    ({}, True), ({"Profile": ["Domain", "Private", "Public"]}, True), ({"Desc": ["x"], "Edge": ["FALSE"]}, True),
    ({"Action": ["Allow"]}, False), ({"Active": ["FALSE"]}, False), ({"Dir": ["Sideways"]}, False), ({"Profile": ["Public"]}, False),
    ({"RA4": ["10.0.0.1"]}, False), ({"Svc": ["x"]}, False), ({"PFN": ["x"]}, False)])
def test_what_counts_as_blocked(rule, change, good):
    assert ab.does(rule, as_windows(rule, **change)) is good


def test_a_port_rule_and_a_program_rule_are_not_mixed_up():
    assert not ab.does(PORT, as_windows(PORT, LPort=["11435"])) and not ab.does(PORT, as_windows(PORT, Protocol=["17"])) and not ab.does(PORT, as_windows(PORT, App=["x"]))
    assert not ab.does(PROG, as_windows(PROG, App=["/y/tool.exe"])) and not ab.does(PROG, as_windows(PROG, LPort=["1"])) and not ab.does(PROG, as_windows(PROG, Protocol=["6"]))
    assert not ab.does(PROG, as_windows(PROG, App=None))


# ---- wanted against there

def test_the_states(programs):
    rules = ab.rules_for(SVC, programs)
    have = [as_windows(r) for r in rules]
    foreign = [as_windows(PORT, Name=["Something else"]), {"Name": ["EverydayAI-Shield block: tool2, port 1 in"]}, {}]
    assert ab.look(SVC, False, foreign, programs).state == "off"
    assert ab.look(SVC, True, foreign, programs).state == "apply" and len(ab.look(SVC, True, foreign, programs).add) == 5
    assert ab.look(SVC, True, have + foreign, programs).state == "blocked"
    assert ab.look(SVC, True, [], []).state == "absent"
    gone = ab.look(SVC, False, have + foreign, programs)
    assert gone.state == "remove" and set(gone.remove) == {r.name for r in rules} and not gone.add
    one_off = ab.look(SVC, True, [as_windows(rules[0], Active=["FALSE"]), *have[1:]], programs)
    assert one_off.state == "apply" and one_off.add == (rules[0],) and one_off.remove == (rules[0].name,)
    old = ab.look(SVC, True, have, programs[1:])
    assert old.state == "apply" and not old.add and len(old.remove) == 2
    assert set(ab.STATUS) == {"off", "apply", "blocked", "absent", "remove"}


def test_look_all_uses_the_setting(monkeypatch, programs):
    monkeypatch.setattr(ab, "programs_of", lambda s: programs)
    looks = ab.look_all({"checks": {ab.CHECK_ID: {"block": ["tool"]}}}, [SVC, ab.Service("other", "Other", ports=(1,))], [])
    assert [one.state for one in looks] == ["apply", "off"]


# ---- the question and the command

def test_the_question_names_every_rule(programs):
    rules = ab.rules_for(SVC, programs)
    text = ab.preview(ab.look(SVC, True, [], programs))
    assert all(str(r) in text for r in rules) and "administrator rights" in text and "Undo" in text
    text = ab.preview(ab.look(SVC, False, [as_windows(rules[0])], programs))
    assert rules[0].name in text and "Undo" not in text and "will block" not in text


def test_the_command(programs):
    rules = ab.rules_for(SVC, programs)
    text = ab.command(ab.look(SVC, True, [as_windows(rules[0], Active=["FALSE"])], programs), "N")
    assert text.startswith('/d /s /c "') and text.endswith('"')
    parts = text[len('/d /s /c "'):-1].split(" & ")
    assert len(parts) == 10 and all(p.startswith('"N" advfirewall firewall ') for p in parts)
    assert [" delete rule " in p for p in parts] == [True] * 5 + [False] * 5
    assert parts[5] == f'"N" advfirewall firewall add rule name="{rules[0].name}" dir=in action=block protocol=TCP localport=11434 profile=any enable=yes'
    assert f'program="{programs[0]}"' in parts[6] and "protocol" not in parts[6]


def test_the_command_takes_out_what_is_not_needed_any_more(programs):
    have = [as_windows(r) for r in ab.rules_for(SVC, programs)]
    parts = ab.command(ab.look(SVC, True, have, programs[1:]), "N").split(" & ")
    assert len(parts) == 2 and all(" delete rule " in p and "tool app.exe" in p for p in parts)


@pytest.mark.parametrize("bad", ['a"b', "a%PATH%b", "a\nb"])
def test_a_character_that_would_change_the_command_is_refused(bad):
    with pytest.raises(ab.BlockError):
        ab.command(ab.look(SVC, True, [], [bad]), "N")
    with pytest.raises(ab.BlockError):
        ab.command(ab.look(SVC, False, [{"Name": [f"EverydayAI-Shield block: tool, {bad}"]}], []), "N")


def test_a_command_that_is_too_long_is_refused():
    with pytest.raises(ab.BlockError):
        ab.command(ab.look(SVC, True, [], [f"{i}{'x' * 200}.exe" for i in range(20)]), "N")


@pytest.mark.skipif(sys.platform != "win32", reason="cmd.exe")
def test_cmd_passes_every_word_on_as_written(tmp_path, programs):
    """The same command with a small program in the place of netsh: nothing is changed, the words are written down."""
    (tmp_path / "advfirewall").write_text("import sys, json\nopen('out.txt', 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n")
    one = ab.look(SVC, True, [], programs)
    from process_utils import run_hidden
    run_hidden(f'"{os.path.join(elevate.system_folder(), "cmd.exe")}" {ab.command(one, sys.executable)}', cwd=tmp_path, capture_output=True, timeout=60)
    lines = [json.loads(x) for x in (tmp_path / "out.txt").read_text().splitlines()]
    assert len(lines) == 10 and lines[5][:4] == ["firewall", "add", "rule", f"name={one.add[0].name}"]
    assert f"program={programs[0]}" in lines[6] and lines[6][-2:] == ["profile=any", "enable=yes"]


# ---- the yes, and the change

class Log:
    def __init__(self, exc=None):
        self.rows, self.exc = [], exc

    def record(self, *a, **k):
        if self.exc:
            raise self.exc
        self.rows.append((a, k))


def test_the_yes_is_written_down(programs):
    log = Log()
    ab.record_approval(ab.look(SVC, True, [], programs), log)
    ab.record_approval(ab.look(SVC, False, [], programs), log)
    assert [a for a, _k in log.rows] == [("EverydayAI-Shield", "block_ai_service:tool", "approved"), ("EverydayAI-Shield", "block_ai_service:tool", "revoked")]
    assert "5 to add" in log.rows[0][1]["scope"]


def test_no_record_no_change(programs):
    with pytest.raises(ab.BlockError, match="Nothing was changed"):
        ab.record_approval(ab.look(SVC, True, [], programs), Log(RuntimeError("damaged")))


@pytest.fixture
def system(monkeypatch):
    monkeypatch.setattr(elevate, "system_folder", lambda: "SYS")


def test_apply_waits_until_windows_has_the_rules(system, programs):
    todo, done = ab.look(SVC, True, [], programs), ab.look(SVC, True, [as_windows(r) for r in ab.rules_for(SVC, programs)], programs)
    ran, answers = [], [todo, todo, done]
    assert ab.apply(todo, run=lambda *a: ran.append(a), again=lambda: answers.pop(0), wait=lambda s: None) is done
    assert len(ran) == 1 and ran[0][0] == os.path.join("SYS", "cmd.exe") and os.path.join("SYS", "netsh.exe") in ran[0][1]


def test_apply_says_when_it_did_not_work(system, programs):
    todo = ab.look(SVC, True, [], programs)

    def fail(exc):
        def run(*_a):
            raise exc
        return run
    with pytest.raises(ab.BlockError, match="did not give"):
        ab.apply(todo, run=fail(elevate.Declined()))
    with pytest.raises(ab.BlockError, match="could not start"):
        ab.apply(todo, run=fail(OSError("x")))
    with pytest.raises(ab.BlockError, match="did not take over"):
        ab.apply(todo, run=lambda *a: 0, again=lambda: todo, wait=lambda s: None)


@pytest.mark.skipif(sys.platform == "win32", reason="the other half is Windows")
def test_elsewhere_nothing_is_started():
    with pytest.raises(OSError):
        elevate.run("x", "y")
    with pytest.raises(OSError):
        elevate.system_folder()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_reading_the_real_rules():
    assert all(int(number) in ab.NUMBERS for _browser, number in ab.read_pages())
    rules = ab.read_rules()
    assert len(rules) > 20 and all("Action" in r and "Dir" in r for r in rules)
    assert os.path.isfile(os.path.join(elevate.system_folder(), "netsh.exe"))
    assert ck.firewall_problem(0) == ck.firewall_problem(900)


# ---- the check

@pytest.fixture
def scan(monkeypatch, programs):
    box = types.SimpleNamespace(have=[], pages={}, programs=programs, problem="", running=set(), block=["tool"], services=[SVC])
    monkeypatch.setattr(ab, "load_services", lambda: box.services)
    monkeypatch.setattr(ab, "read_rules", lambda: box.have)
    monkeypatch.setattr(ab, "read_pages", lambda: box.pages)
    monkeypatch.setattr(ab, "programs_of", lambda s: box.programs)
    monkeypatch.setattr(ck, "firewall_problem", lambda age: box.problem)
    monkeypatch.setattr(ck, "running", lambda: box.running)
    box.run = lambda: ck.run({"checks": {ck.CHECK_ID: {"block": box.block}}})
    box.all = [as_windows(r) for r in ab.rules_for(SVC, programs)]
    return box


def test_blocked_is_a_pass(scan):
    scan.have = scan.all
    r = scan.run()
    assert (r.status, r.message, r.severity) == ("PASS", "Blocked: Tool", "MEDIUM") and len([d for d in r.details if d.startswith("rule: ")]) == 5


def test_missing_rules_are_a_warning_with_what_to_do(scan):
    r = scan.run()
    assert r.status == "WARN" and "5 rule(s) or site(s) are not right" in r.details[0] and "press Apply" in r.remediation


def test_a_changed_rule_is_a_warning(scan):
    scan.have = [dict(scan.all[0], Action=["Allow"]), *scan.all[1:]]
    assert scan.run().status == "WARN"


def test_left_over_rules_are_a_warning(scan):
    scan.have, scan.block = scan.all, []
    assert "still there" in scan.run().details[0]


def test_nothing_chosen_is_a_skip_and_not_installed_is_a_pass(scan):
    scan.block = []
    assert scan.run().status == "SKIP"
    scan.block, scan.programs = ["tool"], []
    r = scan.run()
    assert r.status == "PASS" and "not installed" in r.message


def test_a_blocked_service_that_runs_and_a_firewall_that_is_not_used(scan):
    scan.have, scan.running, scan.problem = scan.all, {"tool.exe"}, "Windows Firewall is switched off"
    r = scan.run()
    assert r.status == "WARN" and [d for d in r.details if d.startswith("[~]")] == ["[~] Windows Firewall is switched off", "[~] Tool is running although you blocked it"]


def test_another_program_that_runs_is_no_problem(scan):
    scan.have, scan.running = scan.all, {"notepad.exe"}
    assert scan.run().status == "PASS"


def test_an_unknown_name(scan):
    scan.block = ["nope"]
    r = scan.run()
    assert r.status == "WARN" and "nope is not in ai_services.toml" in r.details[0]


def test_rules_that_cannot_be_read_are_an_error(scan, monkeypatch):
    def fail():
        raise OSError("x")
    monkeypatch.setattr(ab, "read_rules", fail)
    assert scan.run().status == "ERROR"


@pytest.mark.parametrize("said, words", [
    ({"taken": [], "on": True, "state": 0}, ""), ({"taken": [0, 1], "on": True, "state": 2}, ""), ({"taken": [2], "on": True, "state": 0}, "taken over"),
    ({"taken": [], "on": False, "state": 0}, "switched off"), ({"taken": [], "on": True, "state": 1}, "group policy")])
def test_is_the_firewall_in_use(monkeypatch, said, words):
    asked = []
    monkeypatch.setattr(ck, "run_hidden", lambda *a, **k: asked.append(1) or types.SimpleNamespace(stdout=json.dumps(said)))
    monkeypatch.setattr(ck, "_firewall", {"at": None, "problem": ""})
    got = ck.firewall_problem(900)
    assert (words in got) if words else got == ""
    assert ck.firewall_problem(900) == got and len(asked) == 1
    ck.firewall_problem(0)
    assert len(asked) == 2


@pytest.mark.parametrize("answer", [OSError("x"), subprocess.TimeoutExpired("x", 1), types.SimpleNamespace(stdout=""), types.SimpleNamespace(stdout="{}")])
def test_no_answer_is_not_a_pass_and_is_asked_again(monkeypatch, answer):
    def ask(*_a, **_k):
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(ck, "run_hidden", ask)
    monkeypatch.setattr(ck, "_firewall", {"at": None, "problem": ""})
    assert "could not be asked" in ck.firewall_problem(900) and ck._firewall["at"] is None


def test_the_programs_that_run(monkeypatch):
    monkeypatch.setattr(ck, "run_hidden", lambda *a, **k: types.SimpleNamespace(stdout='"Ollama App.exe","12","Console","1","1,024 K"\n\n"x.exe","1"\n'))
    assert ck.running() == {"ollama app.exe", "x.exe"}

    def fail(*_a, **_k):
        raise OSError("x")
    monkeypatch.setattr(ck, "run_hidden", fail)
    assert ck.running() == set()


# ---- web sites in the browsers

WEB = ab.Service("web", "Web", sites=("example.com", "chat.example.org"))


def listed(service=WEB):
    return {(p.browser, p.number): p.site for p in ab.pages_for(service)}


def test_only_ollama_is_blocked_until_the_owner_chooses_more():
    config = {"checks": {ab.CHECK_ID: {}}}
    by_id = {one.service.id: one for one in ab.look_all(config, have=[], pages={})}
    assert by_id["chatgpt"].service.sites and by_id["gemini"].service.sites and by_id["chatgpt"].state == by_id["gemini"].state == "off"


def test_the_sites_are_plain_names_with_a_number_of_their_own():
    sites = [site for s in ab.load_services() for site in s.sites]
    numbers = [ab.Page("Edge", site).number for site in sites]
    assert len(set(numbers)) == len(sites) >= 3 and all(int(n) in ab.NUMBERS for n in numbers) and all(ab.SITE.fullmatch(s) for s in sites)


def test_what_is_missing_wrong_or_left_over():
    new = ab.look(WEB, True, [], [], {})
    assert new.state == "apply" and len(new.pages_add) == 4 and not new.done
    assert ab.look(WEB, True, [], [], listed()).state == "blocked" and ab.look(WEB, True, [], [], listed()).done
    first = ab.pages_for(WEB)[0]
    assert ab.look(WEB, True, [], [], {**listed(), (first.browser, first.number): "changed.example"}).pages_add == (first,)
    gone = ab.look(WEB, False, [], [], listed())
    assert gone.state == "remove" and len(gone.pages_remove) == 4 and not gone.pages_add
    assert ab.look(WEB, False, [], [], {("Chrome", "770000"): "of.somebody.else"}).done or ab.Page("Chrome", "example.com").number == "770000"


def test_the_question_names_every_site_and_what_the_browser_will_say():
    text = ab.preview(ab.look(WEB, True, [], [], {}))
    assert all(f"{b}: {s}" in text for b in ab.BROWSERS for s in WEB.sites) and "managed by your organization" in text and "Undo" in text and "firewall" not in text.lower()
    back = ab.preview(ab.look(WEB, False, [], [], listed()))
    assert "will open again" in back and "Undo" not in back


def test_the_command_touches_only_these_entries():
    add = ab.command(ab.look(WEB, True, [], [], {}), "netsh.exe", "C:\\S\\reg.exe")
    first = ab.pages_for(WEB)[0]
    assert f'"C:\\S\\reg.exe" add "HKLM\\{ab.BROWSERS["Chrome"]}" /v {first.number} /t REG_SZ /d "example.com" /f' in add and add.count(" add ") == 4 and "netsh" not in add
    away = ab.command(ab.look(WEB, False, [], [], listed()), "netsh.exe")
    assert away.count(f"/v {first.number} /f") == 2 and away.count(" delete ") == 4 and "/va" not in away


@pytest.mark.parametrize("site", ["*", "example", "example.com/path", 'a.com" & calc & "', "https://example.com", "A.com", ""])
def test_a_site_that_is_not_a_plain_name_is_refused(site):
    with pytest.raises(ab.BlockError, match="Nothing was changed"):
        ab.command(ab.look(ab.Service("w", "W", sites=(site,)), True, [], [], {}), "netsh.exe")


def test_rules_and_sites_of_one_service_go_together(system, programs):
    both = ab.Service("both", "Both", programs=SVC.programs, sites=("example.com",))
    todo = ab.look(both, True, [], programs, {})
    assert len(todo.add) == 4 and len(todo.pages_add) == 2 and "advfirewall" in ab.command(todo, "netsh.exe") and "URLBlocklist" in ab.command(todo, "netsh.exe")
    only_sites = ab.look(both, True, [], [], {})
    assert not only_sites.add and len(only_sites.pages_add) == 2                       # the program is not installed: the site is blocked all the same
    log = Log()
    ab.record_approval(todo, log)
    assert "4 to add" in log.rows[0][1]["scope"] and "2 to add" in log.rows[0][1]["scope"]
    ran = []
    ab.apply(todo, run=lambda *a: ran.append(a), again=lambda: ab.look(both, True, [as_windows(r) for r in ab.rules_for(both, programs)], programs, listed(both)))
    assert os.path.join("SYS", "reg.exe") in ran[0][1]
    with pytest.raises(ab.BlockError, match="did not take over"):
        ab.apply(todo, run=lambda *a: 0, again=lambda: ab.look(both, True, [as_windows(r) for r in ab.rules_for(both, programs)], programs, {}), wait=lambda s: None)


def test_the_card_for_a_web_site(scan):
    scan.services, scan.block, scan.programs, scan.problem = [WEB], ["web"], [], "Windows Firewall is switched off"
    r = scan.run()
    assert r.status == "WARN" and "4 rule(s) or site(s) are not right" in r.details[0]
    scan.pages = listed()
    r = scan.run()                                                                      # sites do not need the firewall
    assert (r.status, r.message) == ("PASS", "Blocked: Web") and "rule: Web, web site in Edge: example.com" in r.details
    scan.block = []
    r = scan.run()
    assert r.status == "WARN" and "4 rule(s) or site(s) are still there" in r.details[0]


def test_look_all_reads_the_browsers_lists(scan):
    scan.services, scan.pages, scan.programs = [WEB], listed(), []
    assert ab.look_all({"checks": {ab.CHECK_ID: {"block": ["web"]}}})[0].state == "blocked"


class FakeKey:
    def __init__(self, values):
        self.values = values

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_reading_takes_only_entries_with_a_number_of_shields_own(monkeypatch):
    lists = {ab.BROWSERS["Edge"]: [("1", "mine.example"), ("770001", "a.example"), ("notes", "x"), ("780000", "b.example"), ("769999", "c.example")]}

    def open_key(_root, path):
        if path not in lists:
            raise FileNotFoundError
        return FakeKey(lists[path])
    monkeypatch.setitem(sys.modules, "winreg", types.SimpleNamespace(HKEY_LOCAL_MACHINE=1, OpenKey=open_key, QueryInfoKey=lambda k: (0, len(k.values), 0),
                                                                     EnumValue=lambda k, i: (*k.values[i], 1)))
    assert ab.read_pages() == {("Edge", "770001"): "a.example"}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_windows_splits_the_command_as_meant(tmp_path):
    from process_utils import run_hidden
    script = "import sys; open('seen.txt', 'a').write(repr(sys.argv) + '\\n')"
    (tmp_path / "add").write_text(script, encoding="utf-8")                             # Python stands in for reg.exe, so nothing is changed
    run_hidden(f'"{os.path.join(elevate.system_folder(), "cmd.exe")}" {ab.command(ab.look(WEB, True, [], [], {}), "netsh.exe", sys.executable)}', cwd=tmp_path, timeout=60)
    rows = (tmp_path / "seen.txt").read_text(encoding="utf-8").splitlines()
    first = ab.pages_for(WEB)[0]
    assert len(rows) == 4 and eval(rows[0]) == ["add", "HKLM\\" + ab.BROWSERS["Chrome"], "/v", first.number, "/t", "REG_SZ", "/d", "example.com", "/f"]
