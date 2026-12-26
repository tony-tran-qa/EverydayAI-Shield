"""
Tests for checks/check_ai_binary_signatures.py and approve_binary_baseline.py. No PowerShell and no real program is touched: the verdict is a
pure function of what Windows reported, the collector is replaced by a fake, and files are tiny temporary ones.
"""

import json
import ntpath
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.support import ROOT, load, load_check


bs = load_check("ai_binary_signatures")

approve = load(ROOT / "approve_binary_baseline.py")

CN = "CN=Acme Software Inc., O=Acme Software Inc., L=Town, C=US"


def res(path, status="Valid", origin="watch", signer=CN, sha="aa" * 32, version="1.0.0", size=100, **extra):
    return {"path": path, "origin": origin, "status": status, "signer": signer, "sha256": sha, "version": version, "size": size, **extra}


def base_of(*rs):
    return {bs._key(r["path"]): bs.baseline_entry(r) for r in rs}


NODE, GIT, TOOL = "C:\\tools\\node.exe", "C:\\tools\\git.exe", "C:\\mine\\tool.exe"


# ---- small pure helpers --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("subject, name", [
    (CN, "Acme Software Inc."), ('CN="Acme, Inc.", O=Acme', "Acme, Inc."), ("O=NoCommonName, C=US", "O=NoCommonName, C=US"), ("", "")])
def test_signer_name_is_the_common_name(subject, name):
    assert bs.signer_name(subject) == name


def test_exe_paths_in_a_command_are_found_with_spaces_and_not_confused_by_quotes():
    text = r'& "C:\Program Files\Git\cmd\git.exe" status; D:\x\a b\tool.exe --flag; echo C:\Windows\System32\wsl.exe'
    assert bs.exe_paths_in(text) == [r"C:\Program Files\Git\cmd\git.exe", r"D:\x\a b\tool.exe", r"C:\Windows\System32\wsl.exe"]
    assert bs.exe_paths_in("python run.py") == [] and bs.exe_paths_in("") == [] and bs.exe_paths_in(None) == []


def test_candidates_put_watched_programs_first_dedupe_case_insensitively_and_cap():
    out = bs.candidates([NODE, GIT], [NODE.upper(), TOOL], 10)
    assert out == [(NODE, "watch"), (GIT, "watch"), (TOOL, "log")]
    assert bs.candidates([NODE, GIT], [TOOL], 2) == [(NODE, "watch"), (GIT, "watch")]
    assert bs.candidates([], [], 5) == []


# ---- the verdict -------------------------------------------------------------------------------------------------------------------

def test_everything_valid_and_matching_the_baseline_is_clean():
    rs = [res(NODE), res(GIT, sha="bb" * 32)]
    v = bs.evaluate(rs, base_of(*rs))
    assert v == {"fails": [], "warns": [], "notes": [], "ok": 2}


def test_a_changed_signature_is_a_fail_for_watched_and_log_programs():
    for origin in ("watch", "log"):
        v = bs.evaluate([res(NODE, "HashMismatch", origin=origin)], None)
        assert len(v["fails"]) == 1 and "changed after it was signed" in v["fails"][0] and v["fails"][0].startswith("[!]")


def test_not_trusted_fails_for_a_watched_program_but_only_warns_for_one_named_in_a_command():
    assert bs.evaluate([res(NODE, "NotTrusted")], None)["fails"]
    v = bs.evaluate([res(TOOL, "NotTrusted", origin="log")], None)
    assert not v["fails"] and v["warns"][0].startswith("[~]")


def test_unsigned_warns_for_watched_and_is_only_counted_for_log_programs():
    assert "not signed" in bs.evaluate([res(NODE, "NotSigned", signer="")], base_of(res(NODE, signer="")))["warns"][0]
    v = bs.evaluate([res(TOOL, "NotSigned", origin="log", signer=""), res(TOOL + "2", "NotSigned", origin="log", signer="")], None)
    assert v["warns"] == [] and v["notes"] == ["2 program(s) named by an assistant's commands are not signed (your own tools?); not warned about"]


def test_a_program_that_could_not_be_verified_warns_for_watched_only():
    assert "could not be verified (UnknownError)" in bs.evaluate([res(NODE, "UnknownError")], None)["warns"][0]
    assert bs.evaluate([res(TOOL, "UnknownError", origin="log")], None)["warns"] == []
    assert "could not be verified (Boom)" in bs.evaluate([res(NODE, "Error", error="Boom")], None)["warns"][0]


def test_no_baseline_yet_warns_once_even_when_every_signature_is_valid():
    v = bs.evaluate([res(NODE), res(GIT)], None)
    assert v["fails"] == [] and len(v["warns"]) == 1 and "No approved baseline yet" in v["warns"][0]
    assert bs.evaluate([res(TOOL, origin="log")], None)["warns"] == []          # nothing watched: nothing to baseline


def test_a_changed_file_is_judged_by_signer_then_version():
    old = res(NODE)
    signer_changed = res(NODE, sha="cc" * 32, signer="CN=Someone Else Ltd")
    v = bs.evaluate([signer_changed], base_of(old))
    assert len(v["fails"]) == 1 and "signer changed from Acme Software Inc. to Someone Else Ltd" in v["fails"][0]
    same_version = res(NODE, sha="cc" * 32)
    v = bs.evaluate([same_version], base_of(old))
    assert len(v["fails"]) == 1 and "content changed but the version stayed 1.0.0" in v["fails"][0]
    updated = res(NODE, sha="cc" * 32, version="1.1.0")
    v = bs.evaluate([updated], base_of(old))
    assert v["fails"] == [] and len(v["warns"]) == 1 and "updated 1.0.0 -> 1.1.0" in v["warns"][0]


def test_unsigned_then_still_unsigned_but_changed_with_the_same_version_fails():
    old = res(NODE, "NotSigned", signer="")
    v = bs.evaluate([res(NODE, "NotSigned", signer="", sha="dd" * 32)], base_of(old))
    assert any("content changed" in f for f in v["fails"])


def test_a_new_watched_program_and_a_vanished_one_warn():
    v = bs.evaluate([res(NODE), res(GIT)], base_of(res(NODE)))
    assert any("git.exe" in w and "not in the approved baseline" in w for w in v["warns"])
    v = bs.evaluate([res(NODE)], base_of(res(NODE), res(GIT)))
    assert any("git.exe" in w and "no longer found" in w for w in v["warns"])


def test_a_read_failure_is_not_taken_for_a_change_or_for_a_removal():
    v = bs.evaluate([res(NODE, "Error", error="X")], base_of(res(NODE)))
    assert v["fails"] == [] and len(v["warns"]) == 1 and "could not be verified" in v["warns"][0]


def test_baseline_paths_compare_case_insensitively_and_with_slashes_normalised():
    cur = res("C:\\Tools\\NODE.exe")
    assert bs.evaluate([cur], {bs._key("c:/tools/node.exe"): bs.baseline_entry(cur)}) == {"fails": [], "warns": [], "notes": [], "ok": 1}


# ---- finding programs and reading the log --------------------------------------------------------------------------------------------------

def test_find_watched_uses_path_then_extra_dirs_and_skips_missing_and_empty_stubs(tmp_path):
    (tmp_path / "bin").mkdir(); (tmp_path / "extra").mkdir()
    (tmp_path / "bin" / "node.exe").write_bytes(b"x")
    (tmp_path / "extra" / "claude.exe").write_bytes(b"x")
    (tmp_path / "extra" / "python.exe").write_bytes(b"")                          # a zero-byte app-execution alias
    cfg = {"watch": ["node.exe", "claude.exe", "python.exe", "git.exe"], "extra_dirs": [str(tmp_path / "extra")]}
    which = lambda name: str(tmp_path / "bin" / name) if name == "node.exe" else None   # noqa: E731
    found = bs.find_watched(cfg, which=which)
    assert [Path(p).name for p in found] == ["node.exe", "claude.exe"]


def test_find_watched_expands_environment_variables_in_extra_dirs(tmp_path, monkeypatch):
    (tmp_path / "d").mkdir(); (tmp_path / "d" / "claude.exe").write_bytes(b"x")
    monkeypatch.setenv("SHIELD_TEST_ROOT", str(tmp_path))
    found = bs.find_watched({"watch": ["claude.exe"], "extra_dirs": ["%SHIELD_TEST_ROOT%\\d" if os.name == "nt" else "$SHIELD_TEST_ROOT/d"]}, which=lambda n: None)
    assert [Path(p).name for p in found] == ["claude.exe"]


def write_day(folder, rows, name="ai-activity-2026-01-10.jsonl"):
    with open(Path(folder) / name, "w", encoding="utf-8") as fh:
        for i, (source, actor, command, ts) in enumerate(rows):
            fh.write(json.dumps({"record_id": f"r{i}", "ts": ts, "source": source, "actor": actor, "command": command, "tool_type": "pwsh.exe"}) + "\n")


def test_find_in_log_takes_existing_exe_paths_from_assistant_commands_only(tmp_path):
    real, other = tmp_path / "mytool.exe", tmp_path / "other.exe"
    real.write_bytes(b"x"); other.write_bytes(b"x")
    write_day(tmp_path, [("ps7", "claude dsk", f'& "{real}" --go', "2026-01-10T10:00:00+00:00"),
                         ("ps5", "unknown", f"{other} run", "2026-01-10T10:01:00+00:00"),                # not an assistant's command
                         ("ps7", "claude dsk", r"C:\no\such\thing.exe", "2026-01-10T10:02:00+00:00"),    # does not exist
                         ("mcpstate", "claude dsk", f"{other}", "2026-01-10T10:03:00+00:00")])           # not a command source
    found = bs.find_in_log({"use_activity_log": True, "activity_dir": str(tmp_path), "max_files": 2, "max_log_paths": 5}, exists=os.path.isfile)
    assert [Path(p).name for p in found] == ["mytool.exe"] or os.name != "nt"      # drive-letter paths only exist on Windows
    off = bs.find_in_log({"use_activity_log": False, "activity_dir": str(tmp_path), "max_files": 2, "max_log_paths": 5})
    assert off == [] and bs.find_in_log({"use_activity_log": True, "activity_dir": str(tmp_path / "no"), "max_files": 2, "max_log_paths": 5}) == []


def test_find_in_log_respects_the_cap_and_newest_first(tmp_path):
    rows = [("ps7", "claude dsk", f"C:\\p{i}\\a.exe", f"2026-01-10T10:0{i}:00+00:00") for i in range(5)]
    write_day(tmp_path, rows)
    found = bs.find_in_log({"use_activity_log": True, "activity_dir": str(tmp_path), "max_files": 2, "max_log_paths": 3}, exists=lambda p: True)
    assert found == [ntpath.normpath(f"C:\\p{i}\\a.exe") for i in (4, 3, 2)]


# ---- collecting and caching -------------------------------------------------------------------------------------------------------------

def test_collect_drops_psmodulepath_from_the_child_environment(monkeypatch):
    monkeypatch.setenv("PSModulePath", "C:\\Program Files\\PowerShell\\7\\Modules")
    seen = {}
    bs.collect([NODE], 1, run=lambda args, **kw: seen.update(kw) or SimpleNamespace(stdout="[]"))
    assert "PSModulePath" not in seen["env"] and all(k.upper() != "PSMODULEPATH" for k in seen["env"])


def test_collect_passes_paths_in_the_environment_and_keeps_the_command_fixed():
    calls = []

    def fake(args, **kw):
        calls.append((args, kw))
        return SimpleNamespace(stdout=json.dumps([{"path": NODE, "status": "Valid"}]), returncode=0)
    nasty = "C:\\a b\\x'; Remove-Item -Recurse C:\\;'.exe"
    out = bs.collect([NODE, nasty], 9, run=fake)
    args, kw = calls[0]
    assert out == {NODE: {"path": NODE, "status": "Valid"}} and args[4] is bs.SCRIPT and kw["timeout"] == 9
    assert kw["env"]["EVERYDAYAI_PATHS"].split("\n") == [NODE, nasty] and nasty not in " ".join(args)
    assert "PSModulePath" not in kw["env"] and "PSMODULEPATH" not in kw["env"]
    assert bs.collect([], 1, run=fake) == {} and len(calls) == 1
    assert bs.collect(["C:\\a\nb.exe"], 1, run=fake) == {} and len(calls) == 1                    # a line break could split one path into two
    odd = lambda *a, **k: SimpleNamespace(stdout=json.dumps([{"path": {"value": ["x"], "Count": 1}}, {"path": NODE, "status": "Valid"}, 5]))   # noqa: E731
    assert bs.collect([NODE], 1, run=odd) == {NODE: {"path": NODE, "status": "Valid"}}               # a wrapped path (PowerShell 5.1) is dropped, not a crash
    assert bs.collect([NODE], 1, run=lambda *a, **k: (_ for _ in ()).throw(TimeoutError())) is None
    assert bs.collect([NODE], 1, run=lambda *a, **k: SimpleNamespace(stdout="oops")) is None


def test_the_script_reads_its_paths_line_by_line_from_the_environment_and_not_as_json():
    assert "$env:EVERYDAYAI_PATHS -split" in bs.SCRIPT and "ConvertFrom-Json" not in bs.SCRIPT


def test_the_script_only_reads():
    verbs = {w.split("-")[0] for w in bs.SCRIPT.replace("(", " ").replace("{", " ").split() if "-" in w and w[0].isupper()}
    assert verbs <= {"Get", "Where", "ConvertTo"}, verbs
    for banned in ("Set-", "Remove-", "Start-", "Invoke-", "Out-File", "Add-Content", "New-"):
        assert banned not in bs.SCRIPT


class FakeStat:
    def __init__(self, size=1, mtime=1):
        self.st_size, self.st_mtime_ns = size, mtime


def test_unchanged_files_are_not_asked_again_and_changed_ones_are():
    cache, asked, files = {}, [], {"C:\\a\\x.exe": FakeStat()}
    collector = lambda paths, timeout: asked.append(list(paths)) or {p: {"path": p, "status": "Valid"} for p in paths}   # noqa: E731
    cands, cfg = [("C:\\a\\x.exe", "watch")], {**bs.DEFAULTS}
    stat = lambda p: files[p]                                                                                          # noqa: E731
    first = bs.verify(cands, cfg, collector, lambda: 100.0, stat, cache)
    assert first == [{"path": "C:\\a\\x.exe", "status": "Valid", "origin": "watch"}] and len(asked) == 1
    bs.verify(cands, cfg, collector, lambda: 200.0, stat, cache)
    assert len(asked) == 1                                                       # same size and time: remembered
    files["C:\\a\\x.exe"] = FakeStat(size=2)
    bs.verify(cands, cfg, collector, lambda: 201.0, stat, cache)
    assert len(asked) == 2                                                       # size changed
    files["C:\\a\\x.exe"] = FakeStat(size=2, mtime=9)
    bs.verify(cands, cfg, collector, lambda: 202.0, stat, cache)
    assert len(asked) == 3                                                       # modification time changed
    bs.verify(cands, cfg, collector, lambda: 202.0 + 21600, stat, cache)
    assert len(asked) == 4                                                       # too old
    bs.verify(cands, {**cfg, "max_cache_age_seconds": 0}, collector, lambda: 202.0 + 21601, stat, cache)
    bs.verify(cands, {**cfg, "max_cache_age_seconds": 0}, collector, lambda: 202.0 + 21601, stat, cache)
    assert len(asked) == 6                                                       # age 0: always ask


def test_a_failed_read_is_not_remembered_and_a_failed_query_is_none():
    cache, asked = {}, []
    def collector(paths, timeout):
        asked.append(1)
        return {p: {"path": p, "status": "Error", "error": "X"} for p in paths}
    cands, stat = [("C:\\a\\x.exe", "watch")], lambda p: FakeStat()
    r = bs.verify(cands, bs.DEFAULTS, collector, lambda: 1.0, stat, cache)
    assert r[0]["status"] == "Error" and cache == {}
    bs.verify(cands, bs.DEFAULTS, collector, lambda: 2.0, stat, cache)
    assert len(asked) == 2
    assert bs.verify(cands, bs.DEFAULTS, lambda p, t: None, lambda: 3.0, stat, {}) is None


def test_a_file_that_vanished_is_skipped_and_a_missing_answer_is_an_error_row():
    cands = [("C:\\gone\\x.exe", "watch"), ("C:\\a\\y.exe", "watch")]
    def stat(p):
        if "gone" in p:
            raise FileNotFoundError
        return FakeStat()
    r = bs.verify(cands, bs.DEFAULTS, lambda paths, t: {}, lambda: 1.0, stat, {})
    assert [x["path"] for x in r] == ["C:\\a\\y.exe"] and r[0]["status"] == "Error" and r[0]["error"] == "NoAnswer"


# ---- baseline files ---------------------------------------------------------------------------------------------------------------------

def test_the_baseline_records_only_valid_watched_programs_and_round_trips(tmp_path):
    config = {"binary_baseline_path": str(tmp_path / "b" / "binary_baseline.json")}
    rs = [res(NODE), res(GIT, "NotSigned", signer=""), res(TOOL, origin="log")]
    baseline = bs.build_baseline(rs)
    assert list(baseline["programs"]) == [ntpath.normpath(NODE)]
    path = bs.write_baseline(config, baseline)
    assert path.is_file() and not list(path.parent.glob("*.tmp"))
    read, problem = bs.read_baseline(config)
    assert problem == "" and read == {bs._key(NODE): bs.baseline_entry(res(NODE))}


def test_no_baseline_file_means_none_and_a_damaged_one_is_reported_and_kept(tmp_path):
    config = {"binary_baseline_path": str(tmp_path / "binary_baseline.json")}
    assert bs.read_baseline(config) == (None, "")
    (tmp_path / "binary_baseline.json").write_text("{ nope", encoding="utf-8")
    base, problem = bs.read_baseline(config)
    assert base is None and "could not be read" in problem and (tmp_path / "binary_baseline.json").read_text() == "{ nope"
    bs.write_baseline(config, bs.build_baseline([res(NODE)]))                      # approving replaces it, the damaged copy is kept
    assert [p.read_text() for p in tmp_path.glob("binary_baseline.json.bad-*")] == ["{ nope"] and bs.read_baseline(config)[1] == ""


def test_the_scan_never_writes_the_baseline(tmp_path, monkeypatch):
    config = {"binary_baseline_path": str(tmp_path / "binary_baseline.json"), "checks": {"ai_binary_signatures": {"use_activity_log": False}}}
    monkeypatch.setattr(bs, "IS_WINDOWS", True)
    monkeypatch.setattr(bs, "find_watched", lambda cfg: [NODE])
    monkeypatch.setattr(bs, "verify", lambda cands, cfg, collector=None: [res(NODE)])
    r = bs.run(config)
    assert r.status == "WARN" and "No approved baseline" in "".join(r.details) and not (tmp_path / "binary_baseline.json").exists()


# ---- the check as a whole ---------------------------------------------------------------------------------------------------------------------

@pytest.fixture
def windows(monkeypatch, tmp_path):
    monkeypatch.setattr(bs, "IS_WINDOWS", True)
    monkeypatch.setattr(bs, "find_in_log", lambda cfg: [])
    return {"binary_baseline_path": str(tmp_path / "binary_baseline.json"), "checks": {"ai_binary_signatures": {"severity": "MEDIUM"}}}


def test_run_pass_warn_fail_error_skip(windows, monkeypatch):
    monkeypatch.setattr(bs, "find_watched", lambda cfg: [NODE])
    rs = [res(NODE)]
    monkeypatch.setattr(bs, "verify", lambda cands, cfg, collector=None: rs)
    bs.write_baseline(windows, bs.build_baseline(rs))
    r = bs.run(windows)
    assert r.status == "PASS" and r.severity == "MEDIUM" and "1 validly signed" in r.message
    rs[:] = [res(NODE, sha="ee" * 32, version="2.0.0")]
    assert bs.run(windows).status == "WARN"
    rs[:] = [res(NODE, "HashMismatch")]
    r = bs.run(windows)
    assert r.status == "FAIL" and r.details[0].startswith("[!]") and "approve_binary_baseline.py" in r.remediation
    monkeypatch.setattr(bs, "verify", lambda cands, cfg, collector=None: None)
    assert bs.run(windows).status == "ERROR"
    monkeypatch.setattr(bs, "find_watched", lambda cfg: [])
    monkeypatch.setattr(bs, "verify", lambda cands, cfg, collector=None: [])
    assert bs.run(windows).status == "SKIP"
    monkeypatch.setattr(bs, "IS_WINDOWS", False)
    assert bs.run(windows).status == "SKIP"


def test_every_problem_line_starts_with_a_marker_the_history_understands(windows, monkeypatch):
    from history import MARKERS
    monkeypatch.setattr(bs, "find_watched", lambda cfg: [NODE, GIT])
    monkeypatch.setattr(bs, "verify", lambda cands, cfg, collector=None: [res(NODE, "HashMismatch"), res(GIT, "NotSigned", signer="")])
    r = bs.run(windows)
    problems = [d for d in r.details if d.startswith("[")]
    assert len(problems) == 3 and all(any(d.startswith(m) for m in MARKERS) for d in problems)


# ---- approve_binary_baseline.py -----------------------------------------------------------------------------------------------------------------

class FakeCheck:
    CHECK_ID = "ai_binary_signatures"
    baseline_entry = staticmethod(bs.baseline_entry)
    build_baseline = staticmethod(bs.build_baseline)
    def __init__(self, tmp, results):
        self.tmp, self.results, self.written, self.seen_cfg = tmp, results, [], None
    def baseline_path(self, config): return self.tmp / "binary_baseline.json"
    def gather(self, config):
        self.seen_cfg = config["checks"]["ai_binary_signatures"]
        return {}, self.results, []
    def write_baseline(self, config, baseline):
        self.written.append(baseline)
        return self.tmp / "binary_baseline.json"


@pytest.fixture
def cfgfile(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"checks": {}}), encoding="utf-8")
    return str(p)


def test_approve_dry_run_shows_and_writes_nothing(tmp_path, cfgfile, capsys):
    fake = FakeCheck(tmp_path, [res(NODE), res(GIT, "NotSigned", signer="")])
    assert approve.main(["--config", cfgfile, "--dry-run"], check=fake) == 0
    out = capsys.readouterr().out
    assert "+ C:\\tools\\node.exe" in out and "left out: C:\\tools\\git.exe (status NotSigned)" in out and fake.written == []
    assert fake.seen_cfg["max_cache_age_seconds"] == 0                          # approves what is on disk now


def test_approve_asks_first_and_cancels_on_anything_but_y(tmp_path, cfgfile):
    fake = FakeCheck(tmp_path, [res(NODE)])
    assert approve.main(["--config", cfgfile], check=fake, ask=lambda prompt: "n") == 1 and fake.written == []
    assert approve.main(["--config", cfgfile], check=fake, ask=lambda prompt: "y") == 0 and len(fake.written) == 1
    assert approve.main(["--config", cfgfile, "--yes"], check=fake, ask=lambda prompt: 1 / 0) == 0 and len(fake.written) == 2


def test_approve_records_nothing_unsigned_and_nothing_when_windows_cannot_be_asked(tmp_path, cfgfile):
    fake = FakeCheck(tmp_path, [res(NODE, "HashMismatch"), res(GIT, "NotTrusted")])
    assert approve.main(["--config", cfgfile, "--yes"], check=fake) == 1 and fake.written == []
    fake = FakeCheck(tmp_path, None)
    assert approve.main(["--config", cfgfile, "--yes"], check=fake) == 1 and fake.written == []


def test_the_baseline_folder_is_git_ignored():
    lines = [ln.strip() for ln in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert "baseline/" in lines


# ---- packaged (Store) apps and PATH independence --------------------------------------------------------------------------------------------

STORE = "C:\\Program Files\\WindowsApps\\PythonSoftwareFoundation.PythonManager_26.5_x64__abc\\python.exe"


def test_an_unsigned_file_of_a_store_app_is_a_note_not_a_warning_and_is_not_compared_with_the_baseline():
    v = bs.evaluate([res(STORE, "NotSigned", signer="")], base_of(res(NODE)))
    assert v["fails"] == [] and [w for w in v["warns"] if "python.exe" in w] == []
    assert any("packaged (Microsoft Store) app" in n for n in v["notes"])
    assert bs.is_packaged(STORE) and bs.is_packaged(STORE.lower()) and not bs.is_packaged("C:\\Python314\\python.exe")


def test_a_store_app_file_with_a_broken_signature_still_fails_and_an_unsigned_normal_program_still_warns():
    assert bs.evaluate([res(STORE, "HashMismatch")], None)["fails"]
    assert bs.evaluate([res(STORE, "NotTrusted")], None)["fails"]
    assert any("not signed" in w for w in bs.evaluate([res("C:\\Python314\\python.exe", "NotSigned", signer="")], None)["warns"])


def test_approved_programs_that_still_exist_are_always_verified_whatever_the_path_is():
    baseline = base_of(res(NODE), res(GIT))
    assert bs.baseline_programs(baseline, isfile=lambda p: "node" in p) == [bs._key(NODE)]
    assert bs.baseline_programs(None) == [] and bs.baseline_programs({}) == []


def test_gather_adds_the_baseline_programs_to_what_the_path_finds(tmp_path, monkeypatch):
    config = {"binary_baseline_path": str(tmp_path / "b.json"), "checks": {"ai_binary_signatures": {"use_activity_log": False}}}
    bs.write_baseline(config, bs.build_baseline([res(NODE), res(GIT)]))
    monkeypatch.setattr(bs, "find_watched", lambda cfg: [STORE])                    # this process's PATH only finds the Store python
    seen = {}
    monkeypatch.setattr(bs, "verify", lambda cands, cfg, collector=None: seen.setdefault("c", cands) and [])
    bs.gather(config, isfile=lambda p: True)
    assert [ntpath.basename(p) for p, _o in seen["c"]]  == ["python.exe", "git.exe", "node.exe"] and {o for _p, o in seen["c"]} == {"watch"}


# ---- every word of what the owner reads, and the limits ----------------------------------------------------------------------------------

def test_the_whole_answer_for_every_kind_of_problem():
    base = base_of(res(NODE), res(GIT), res(TOOL), res("C:\\old\\gone.exe"))
    was_unsigned = {**base, bs._key(NODE): {"sha256": "old"}, bs._key(GIT): {**base[bs._key(GIT)], "version": ""}}
    log = "C:\\log\\x.exe"
    said = bs.evaluate([res(NODE, sha="new", version=""), res(GIT, sha="new"), res(TOOL, "Unknown"), res(log, "NotTrusted", "log"), res(log, "Unknown", "log"), res(log, "NotSigned", "log")], was_unsigned)
    assert said["fails"] == [f"[!] node.exe: the signer changed from (unsigned) to Acme Software Inc. - {NODE}"]
    assert said["warns"] == [f"[~] tool.exe: could not be verified (Unknown) - {TOOL}", f"[~] x.exe: the signature does not chain to a trusted publisher - {log}",
                             "[~] git.exe: updated ? -> 1.0.0; run approve_binary_baseline.py after you checked it was your update", "[~] gone.exe: in the baseline but no longer found on this PC (removed or moved)"]
    assert said["ok"] == 2 and said["notes"] == ["1 program(s) named by an assistant's commands are not signed (your own tools?); not warned about"]
    other = bs.evaluate([res(NODE, "", error=""), res(GIT, sha="new", signer=""), res(TOOL, sha="new", version="")], {**base, bs._key(TOOL): {**base[bs._key(TOOL)], "version": ""}})
    assert other["fails"] == [f"[!] git.exe: the signer changed from Acme Software Inc. to (unsigned) - {GIT}", f"[!] tool.exe: the content changed but the version stayed (none) - {TOOL}"]
    assert other["warns"][0] == f"[~] node.exe: could not be verified (no result) - {NODE}" and bs.evaluate([res(NODE, "Error", error="Busy")], {})["warns"] == [f"[~] node.exe: could not be verified (Busy) - {NODE}"]
    assert bs.evaluate([res(NODE, sha="new", version="")], base)["warns"][0].startswith("[~] node.exe: updated 1.0.0 -> ?; ")


def test_which_commands_of_the_log_count(tmp_path):
    at = "2026-01-10T10:0{}:00+00:00".format
    write_day(tmp_path, [("proc", "claude dsk", "C:\\p\\a.exe x", at(1)), ("ps5", "claude dsk", "C:\\p\\b.exe; C:\\P\\A.exe", at(2)), ("ps7", "", "C:\\p\\c.exe", at(3)), ("ps7", "unknown", "C:\\p\\d.exe", at(4)),
                         ("mcpstate", "claude dsk", "C:\\p\\e.exe", at(5)), ("ps7", "claude dsk", "C:\\gone\\f.exe C:\\p\\g.exe", at(6))])
    cfg = {"use_activity_log": True, "activity_dir": str(tmp_path), "max_files": 2, "max_log_paths": 9}
    assert bs.find_in_log(cfg, exists=lambda p: "gone" not in p) == ["C:\\p\\g.exe", "C:\\p\\b.exe", "C:\\P\\A.exe"]
    assert bs.find_in_log({**cfg, "use_activity_log": False}, exists=lambda p: True) == [] == bs.find_in_log({**cfg, "max_files": "odd"}, exists=lambda p: True)


def test_a_kept_answer_and_a_new_one_come_back_in_the_same_order():
    cands, cache = [("C:\\a\\x.exe", "watch"), ("C:\\a\\y.exe", "log")], {}
    sizes = {"C:\\a\\x.exe": 1, "C:\\a\\y.exe": 1}

    def ask(now, collector):
        return bs.verify(cands, {**bs.DEFAULTS, "max_cache_age_seconds": 100, "query_timeout_seconds": 7}, collector, lambda: now, lambda p: FakeStat(sizes[p]), cache)
    asked = []

    def collector(paths, timeout):
        asked.append((paths, timeout))
        return {p: {"path": p, "status": "Valid", "n": len(asked)} for p in paths}
    ask(50.0, collector)
    sizes["C:\\a\\y.exe"] = 2
    assert [(r["path"][-5:], r["origin"], r["n"]) for r in ask(149.9, collector)] == [("x.exe", "watch", 1), ("y.exe", "log", 2)] and asked[1] == (["C:\\a\\y.exe"], 7.0)
    assert [r["n"] for r in ask(150.0, collector)] == [3, 2] and [r["n"] for r in ask(140.0, collector)] == [4, 4]          # 100 seconds old; and a clock that went back
    sizes["C:\\a\\x.exe"] = 9
    assert ask(141.0, lambda p, t: {})[0]["error"] == "NoAnswer" and "C:\\a\\x.exe" not in {k.replace("/", "\\") for k in cache} and [r["n"] for r in ask(142.0, collector)] == [5, 4]


@pytest.mark.parametrize("text, rows", [('note\n[{"path": "a"}]', [{"path": "a"}]), ("", None), (None, None), ("no list", None), ("[broken", None), ("[1]", [1])])
def test_what_powershell_printed(text, rows):
    assert bs.parse(text) == rows


def test_nothing_is_started_for_nothing_and_rows_without_a_path_are_left_out():
    def never(*a, **k):
        raise AssertionError("started")
    assert bs.collect([], 5, never) == {} == bs.collect(["C:\\a\nb.exe", "C:\\a\rb.exe"], 5, never)
    seen = {}
    got = bs.collect(["C:\\a.exe", "C:\\x\ny.exe"], 5, lambda cmd, **k: seen.update(k) or SimpleNamespace(stdout='[{"path": "C:\\\\a.exe"}, {"path": 5}, 7]'))
    assert got == {"C:\\a.exe": {"path": "C:\\a.exe"}} and seen["env"]["EVERYDAYAI_PATHS"] == "C:\\a.exe" and (seen["timeout"], seen["text"], seen["capture_output"]) == (5, True, True)
    assert bs.collect(["C:\\a.exe"], 5, lambda *a, **k: SimpleNamespace(stdout=None)) is None is bs.collect(["C:\\a.exe"], 5, never)


def test_where_the_approved_list_is_and_one_without_programs(tmp_path):
    assert bs.baseline_path({}) == bs.BASE_DIR / "baseline" / "binary_baseline.json" and bs.baseline_path({"binary_baseline_path": str(tmp_path / "x")}) == tmp_path / "x"
    for text in ('{"programs": []}', "{}", "[]"):
        (tmp_path / "x").write_text(text)
        assert bs.read_baseline({"binary_baseline_path": str(tmp_path / "x")})[0] is None and "could not be read" in bs.read_baseline({"binary_baseline_path": str(tmp_path / "x")})[1]


def test_a_long_list_is_cut_and_a_damaged_list_is_said(windows, monkeypatch):
    many = [f"C:\\t\\p{n}.exe" for n in range(21)]
    monkeypatch.setattr(bs, "find_watched", lambda cfg: many)
    monkeypatch.setattr(bs, "verify", lambda cands, cfg, collector=None: [res(p, "HashMismatch") for p in many[:bad]] + [res(TOOL, origin="log")])
    Path(windows["binary_baseline_path"]).write_text(json.dumps({"version": 1, "programs": {p: bs.baseline_entry(res(p)) for p in many[:20]}}))
    for bad, more in ((20, []), (21, ["... and 2 more"])):                         # the last one is also new: two lines
        r = bs.run(windows)
        assert r.status == "FAIL" and r.message.startswith(f"{bad} program(s)") and [d for d in r.details if d.startswith("...")] == more and len(r.details) == 20 + len(more) + 1
        assert r.details[-1] == f"{bad + 1} program(s) checked ({bad} watched, 1 named in assistant commands), 1 validly signed"
    Path(windows["binary_baseline_path"]).write_text("{ damaged")
    bad = 0
    r = bs.run(windows)
    assert r.status == "WARN" and r.message.startswith("1 item(s)") and r.details[0].startswith("[~] binary_baseline.json could not be read")
