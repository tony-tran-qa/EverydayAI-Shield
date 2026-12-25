"""Tests for the download_guard package. Pure logic: files, streams, clocks and PowerShell are all handed in as fakes."""
import io
import json
import zipfile
from pathlib import Path

import pytest


import download_guard as dg                                         # noqa: E402
from download_guard import detectors, enrich, model, policy as pol, sources, store as st    # noqa: E402

POLICY = pol.load()
NOW = 2_000_000_000.0
DAY = 86400


def ev(name="setup.exe", size=1000, mtime_ns=0, **facts):
    e = dg.FileEvent("C:\\Users\\x\\Downloads\\" + name, size, mtime_ns)
    e.facts.update(facts)
    return e


def web(**more):
    return {"has_mark": True, "zone_id": 3, "host_url": "https://example.org/a", "host": "example.org", "host_is_ip": False, **more}


def triage(event):
    return {f.rule_id: f for f in detectors.TypeTriage(POLICY).inspect(event)}


# ---- model -----------------------------------------------------------------------------------------------------------------

def test_sanitize_url_drops_query_fragment_and_credentials_and_keeps_port_and_ipv6():
    assert model.sanitize_url("https://user:pw@example.org:8443/a/b.exe?token=SECRET#frag") == "https://example.org:8443/a/b.exe"
    assert model.sanitize_url("http://[2001:db8::1]/x") == "http://[2001:db8::1]/x"
    assert model.sanitize_url("not a url") == "" and model.sanitize_url(None) == "" and model.sanitize_url("https:///x") == ""
    assert len(model.sanitize_url("https://example.org/" + "a" * 500)) == 200


def test_event_name_and_key_work_for_windows_and_posix_paths():
    assert dg.FileEvent("C:\\a\\B.exe", 1, 2).name == "B.exe" and dg.FileEvent("/a/B.exe", 1, 2).name == "B.exe"
    assert dg.FileEvent("C:\\A\\B.exe", 1, 2).key == dg.FileEvent("c:\\a\\b.EXE", 1, 2).key
    assert dg.FileEvent("C:\\a\\b.exe", 1, 2).key != dg.FileEvent("C:\\a\\b.exe", 1, 3).key


def test_severity_ranking_and_the_effective_findings_with_an_allow_list_hit():
    assert model.rank("HIGH") > model.rank("MEDIUM") > model.rank("LOW") > model.rank("INFO") == model.rank("nonsense") == 0
    bad, quiet = dg.Finding("T01", "HIGH", "t"), dg.Finding("D02", "INFO", "allowed", suppresses=True)
    v = dg.Verdict(ev(), [bad])
    assert v.severity == "HIGH"
    v.findings.append(quiet)
    assert v.severity == "INFO" and v.effective == [quiet]
    assert dg.Verdict(ev()).severity == "INFO"


def test_record_has_no_file_contents_no_query_and_a_version():
    e = ev(sha256="ab" * 32, **web(host_url=model.sanitize_url("https://x.org/f.exe?t=1")))
    rec = dg.Verdict(e, [dg.Finding("T01", "MEDIUM", "title", "detail")]).to_record("2026-12-22T10:00:00")
    assert rec["v"] == model.RECORD_VERSION == 2 and rec["severity"] == "MEDIUM" and rec["host_url"] == "https://x.org/f.exe"
    assert "t=1" not in json.dumps(rec) and rec["findings"][0]["rule"] == "T01" and rec["key"] == e.key
    json.dumps(rec)
    quiet = dg.Finding("D02", "INFO", "allowed", suppresses=True)
    silenced = dg.Verdict(e, [dg.Finding("T01", "HIGH", "t"), quiet]).to_record("2026-12-22T10:00:00")
    assert [f["rule"] for f in silenced["findings"]] == ["D02"] and silenced["severity"] == "INFO"


# ---- policy ----------------------------------------------------------------------------------------------------------------

def test_shipped_policy_loads_clean_and_classifies_extensions():
    assert POLICY.problems == [] and len(POLICY.rules) == 21
    assert POLICY.class_of("EXE") == "executable" and POLICY.class_of(".ps1") == "script" and POLICY.class_of("iso") == "diskimage"
    assert POLICY.class_of("txt") is None and POLICY.class_of("") is None
    assert "crdownload" in POLICY.partial and "pdf" in POLICY.decoys
    assert all(r.severity in model.SEVERITIES for r in POLICY.rules.values())


def test_the_shipped_severities_of_the_rules_that_decide_the_status():
    sev = {k: r.severity for k, r in POLICY.rules.items()}
    assert [sev[k] for k in ("T02", "T03", "T04", "S02", "D01")] == ["HIGH"] * 5
    assert [sev[k] for k in ("T01", "S01", "T05", "T06", "T07", "T08", "T10")] == ["MEDIUM"] * 7
    assert sev["T09"] == "LOW" and sev["S03"] == sev["D02"] == "INFO"


def test_override_changes_severity_and_switches_a_rule_off_and_reports_mistakes_without_failing():
    p = pol.load(overrides={"rules": {"T05": {"enabled": False}, "T06": {"severity": "low"}, "T99": {"enabled": False}, "T01": {"severity": "SEVERE"}},
                            "classes": {"script": ["ps1"], "nonsense": ["x"], "archive": "zip"}})
    assert p.rule("T05") is None and p.rule("T06").severity == "LOW" and p.rule("T01").severity == "MEDIUM"
    assert p.class_of("vbs") is None and p.class_of("ps1") == "script" and p.class_of("zip") == "archive"
    text = " | ".join(p.problems)
    assert "T99" in text and "SEVERE" in text and "nonsense" in text and "archive" in text


def test_a_missing_or_broken_policy_file_is_a_problem_not_an_exception(tmp_path):
    assert "unreadable" in pol.load(tmp_path / "nope.toml").problems[0]
    bad = tmp_path / "bad.toml"
    bad.write_text("this is [not toml", encoding="utf-8")
    assert "unreadable" in pol.load(bad).problems[0]
    odd = tmp_path / "odd.toml"
    odd.write_text('[rules.X1]\nseverity = "WHATEVER"\n', encoding="utf-8")
    p = pol.load(odd)
    assert p.rules["X1"].severity == "LOW" and any("WHATEVER" in x for x in p.problems)


# ---- the web mark ----------------------------------------------------------------------------------------------------------

def test_zone_identifier_parsing_ignores_junk_and_unknown_keys():
    text = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://a.example/page?x=1\r\nHostUrl=https://dl.example/f.exe?sig=9\r\nLastWriterPackageFamilyName=zzz\r\njunk\r\n"
    assert enrich.parse_zone_identifier(text) == {"ZoneId": "3", "ReferrerUrl": "https://a.example/page?x=1", "HostUrl": "https://dl.example/f.exe?sig=9"}
    assert enrich.parse_zone_identifier("") == {} == enrich.parse_zone_identifier(None)


def test_motw_reader_facts_zone_host_ip_and_no_mark():
    r = enrich.MotwReader(lambda p: "[ZoneTransfer]\nZoneId=3\nHostUrl=http://203.0.113.5:8080/a.exe?k=1\n")
    e = ev()
    r.enrich(e)
    assert e.facts["has_mark"] and e.facts["zone_id"] == 3 and e.facts["host"] == "203.0.113.5" and e.facts["host_is_ip"] is True
    assert e.facts["host_url"] == "http://203.0.113.5:8080/a.exe"
    e2 = ev()
    enrich.MotwReader(lambda p: None).enrich(e2)
    assert e2.facts == {"has_mark": False}
    e3 = ev()
    enrich.MotwReader(lambda p: "[ZoneTransfer]\nZoneId=abc\n").enrich(e3)
    assert e3.facts["has_mark"] and e3.facts["zone_id"] is None and not enrich.MotwReader.from_web(e3.facts)
    assert enrich.MotwReader.from_web({"zone_id": 4}) and not enrich.MotwReader.from_web({"zone_id": 2}) and not enrich.MotwReader.from_web({})


def test_motw_reader_ipv6_and_named_host():
    e = ev()
    enrich.MotwReader(lambda p: "ZoneId=3\nHostUrl=https://[2001:db8::1]/f\n").enrich(e)
    assert e.facts["host"] == "2001:db8::1" and e.facts["host_is_ip"]
    e = ev()
    enrich.MotwReader(lambda p: "ZoneId=3\nHostUrl=https://cdn.example.org/f\n").enrich(e)
    assert e.facts["host"] == "cdn.example.org" and not e.facts["host_is_ip"]


def test_read_zone_stream_is_none_off_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(enrich.os, "name", "posix")
    assert enrich.read_zone_stream(str(tmp_path / "x")) is None


# ---- the real type ---------------------------------------------------------------------------------------------------------

def _zip_bytes(*names):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in names:
            z.writestr(n, "x")
    return buf.getvalue()


def sniffed(name, data, size=None):
    e = ev(name, size=len(data) if size is None else size)
    enrich.TypeSniffer(lambda p: io.BytesIO(data)).enrich(e)
    return e.facts


@pytest.mark.parametrize("data, expected", [
    (b"MZ\x90\x00" + b"\0" * 20, "executable"), (b"\x7fELF" + b"\0" * 20, "executable"), (b"%PDF-1.7\n", "pdf"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00" + b"\0" * 8, "lnk"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 8, "ole2"),
    (b"7z\xbc\xaf\x27\x1c" + b"\0" * 8, "7z"), (b"Rar!\x1a\x07\x00" + b"\0" * 8, "rar"), (b"\x1f\x8b\x08" + b"\0" * 8, "gzip"),
    (b"MSCF\0\0\0\0", "cab"), (b"\x89PNG\r\n\x1a\n\0\0", "image"), (b"\xff\xd8\xff\xe0" + b"\0" * 8, "image"), (b"just text", ""), (b"", "")])
def test_magic_numbers(data, expected):
    assert sniffed("f.bin", data)["true_type"] == expected


def test_zip_contents_decide_ooxml_macro_and_jar():
    assert sniffed("a.docx", _zip_bytes("[Content_Types].xml", "word/document.xml"))["true_type"] == "ooxml"
    m = sniffed("a.docm", _zip_bytes("[Content_Types].xml", "word/vbaProject.bin"))
    assert m["true_type"] == "ooxml" and m["macro"] is True
    assert sniffed("a.jar", _zip_bytes("META-INF/MANIFEST.MF", "A.class"))["true_type"] == "jar"
    assert sniffed("a.zip", _zip_bytes("a.txt"))["true_type"] == "zip"
    assert sniffed("broken.zip", b"PK\x03\x04" + b"garbage" * 5)["true_type"] == "zip"


def test_a_huge_archive_is_not_opened_as_a_zip():
    data = _zip_bytes("[Content_Types].xml", "word/vbaProject.bin")
    e = ev("big.docm", size=len(data))
    enrich.TypeSniffer(lambda p: io.BytesIO(data), max_zip_bytes=len(data) - 1).enrich(e)
    assert e.facts["true_type"] == "zip" and e.facts["macro"] is False
    e = ev("ok.docm", size=len(data))
    enrich.TypeSniffer(lambda p: io.BytesIO(data), max_zip_bytes=len(data)).enrich(e)
    assert e.facts["true_type"] == "ooxml" and e.facts["macro"] is True


def test_iso_tag_at_its_offset_and_the_file_must_be_long_enough_to_have_it():
    data = b"\0" * 0x8001 + b"CD001" + b"\0" * 10
    assert sniffed("x.bin", data)["true_type"] == "iso"
    assert sniffed("x.bin", data, size=100)["true_type"] == ""


def test_extension_double_extension_bidi_and_unreadable_file():
    assert enrich.extension("a.b.EXE") == "exe" and enrich.extension("noext") == "" and enrich.extension(".gitignore") == "" and enrich.extension("a.exe. ") == "exe"
    f = sniffed("invoice\u202egpj.exe", b"MZ" + b"\0" * 10)
    assert f["bidi_name"] is True and f["ext"] == "exe"
    e = ev("gone.exe")

    def boom(path):
        raise PermissionError(13, "denied")
    enrich.TypeSniffer(boom).enrich(e)
    assert e.facts["true_type"] == "" and "PermissionError" in e.facts["errors"][0]


# ---- hash ------------------------------------------------------------------------------------------------------------------

def test_hash_budget_starts_over_on_every_poll():
    h = enrich.HashEnricher(max_file_bytes=1000, max_run_bytes=150, open_file=lambda p: io.BytesIO(b"abc"))
    first, second = ev("a.bin", size=100), ev("b.bin", size=100)
    h.begin([])
    h.enrich(first)
    h.begin([])
    h.enrich(second)
    assert "sha256" in first.facts and "sha256" in second.facts


def test_hash_value_budgets_and_unreadable_file():
    h = enrich.HashEnricher(max_file_bytes=100, max_run_bytes=150, open_file=lambda p: io.BytesIO(b"abc"))
    small = ev("a.bin", size=3)
    h.enrich(small)
    import hashlib
    assert small.facts["sha256"] == hashlib.sha256(b"abc").hexdigest()
    big = ev("b.bin", size=101)
    h.enrich(big)
    assert big.facts["hash_skipped"] == "file too large" and "sha256" not in big.facts
    a, b = ev("c.bin", size=80), ev("d.bin", size=80)
    h.begin([])                                         # a new poll resets the budget
    h.enrich(a)
    h.enrich(b)
    assert "sha256" in a.facts and b.facts["hash_skipped"] == "scan budget used"
    h.begin([])
    bad = ev("e.bin", size=5)
    enrich.HashEnricher(open_file=lambda p: (_ for _ in ()).throw(OSError(5, "io"))).enrich(bad)
    assert "sha256" not in bad.facts and "OSError" in bad.facts["errors"][0]


# ---- signature -------------------------------------------------------------------------------------------------------------

def test_signature_enricher_asks_once_for_web_programs_only_and_respects_the_batch_limit():
    calls = []

    def verifier(paths):
        calls.append(list(paths))
        return {p: ("Valid", "CN=Example Corp") for p in paths}
    s = enrich.SignatureEnricher(POLICY, verifier, max_batch=2)
    exe1, exe2, exe3 = (ev(f"p{i}.exe", **web(ext="exe", true_type="executable")) for i in (1, 2, 3))
    local = ev("local.exe", ext="exe", true_type="executable", has_mark=False)
    doc = ev("a.pdf", **web(ext="pdf", true_type="pdf"))
    renamed = ev("pic.jpg", **web(ext="jpg", true_type="executable"))
    s.begin([exe1, exe2, exe3, local, doc])
    assert len(calls) == 1 and calls[0] == [exe1.path, exe2.path]
    for e in (exe1, exe2, exe3, local, doc):
        s.enrich(e)
    assert exe1.facts["signature"] == "Valid" and exe1.facts["signer"] == "CN=Example Corp"
    assert "signature" not in exe3.facts and "signature" not in local.facts and "signature" not in doc.facts
    assert s.wanted(renamed)
    s.begin([doc])
    assert len(calls) == 1                                # nothing wanted: no call at all


def test_only_web_programs_are_sent_for_a_signature_check_even_when_a_local_one_comes_first():
    sent = []
    s = enrich.SignatureEnricher(POLICY, lambda paths: sent.extend(paths) or {}, max_batch=10)
    local = ev("local.exe", ext="exe", true_type="executable", has_mark=False)
    intranet = ev("lan.exe", has_mark=True, zone_id=1, ext="exe", true_type="executable")
    from_web = ev("web.exe", **web(ext="exe", true_type="executable"))
    s.begin([local, intranet, from_web])
    assert sent == [from_web.path]


def test_powershell_verifier_one_call_paths_in_environment_psmodulepath_dropped_and_failures_are_empty(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"], seen["env"] = cmd, kw["env"]
        out = json.dumps([{"path": "C:\\a.exe", "status": "NotSigned", "signer": ""}, {"path": "C:\\b.exe", "status": "Valid", "signer": "CN=X"}])
        return type("R", (), {"stdout": "noise\n" + out})()
    monkeypatch.setenv("PSModulePath", "C:\\ps7")
    got = enrich.powershell_verifier(run=run)(["C:\\a.exe", "C:\\b.exe"])
    assert got == {"C:\\a.exe": ("NotSigned", ""), "C:\\b.exe": ("Valid", "CN=X")}
    assert seen["env"]["DG_PATHS"] == "C:\\a.exe\nC:\\b.exe" and "PSModulePath" not in seen["env"] and "PSMODULEPATH" not in seen["env"]
    assert "C:\\a.exe" not in " ".join(seen["cmd"]) and seen["cmd"][0] == "powershell.exe"
    assert enrich.powershell_verifier(run=lambda *a, **k: (_ for _ in ()).throw(OSError()))(["x"]) == {}
    assert enrich.powershell_verifier(run=lambda *a, **k: type("R", (), {"stdout": "not json"})())(["x"]) == {}
    assert "Get-AuthenticodeSignature" in enrich.SIGNATURE_SCRIPT and not any(w in enrich.SIGNATURE_SCRIPT for w in ("Set-", "Remove-", "Invoke-", "Start-"))


# ---- the rules -------------------------------------------------------------------------------------------------------------

def test_exe_from_web_with_each_signature_state():
    base = web(ext="exe", true_type="executable")
    assert set(triage(ev(**base))) == {"T01"}
    assert set(triage(ev(**base, signature="Valid", signer="CN=Acme"))) == {"S03"}
    assert set(triage(ev(**base, signature="NotSigned"))) == {"S01"}
    assert set(triage(ev(**base, signature="HashMismatch"))) == {"S02"}
    assert "HashMismatch" in triage(ev(**base, signature="HashMismatch"))["S02"].detail
    assert triage(ev(**base, signature="Valid", signer="CN=Acme"))["S03"].severity == "INFO"


def test_class_rules_from_the_web_and_a_non_web_zone_does_nothing():
    cases = {"run.ps1": "T05", "link.lnk": "T06", "image.iso": "T07", "book.docm": "T08"}
    for name, rule in cases.items():
        assert rule in triage(ev(name, **web(ext=name.rsplit(".", 1)[1], true_type=""))), name
    intranet = dict(web(ext="exe", true_type="executable"), zone_id=1)
    assert triage(ev(**intranet)) == {}
    assert triage(ev("notes.txt", **web(ext="txt", true_type=""))) == {}


def test_macro_inside_a_docx_named_file_is_caught_by_content_not_extension():
    assert "T08" in triage(ev("sneaky.docx", **web(ext="docx", true_type="ooxml", macro=True)))
    assert "T08" not in triage(ev("plain.docx", **web(ext="docx", true_type="ooxml", macro=False)))


def test_a_program_renamed_to_a_document_is_flagged_even_without_a_web_mark():
    t = triage(ev("report.pdf", has_mark=False, ext="pdf", true_type="executable"))
    assert "T02" in t and t["T02"].severity == "HIGH" and "executable" in t["T02"].detail
    assert "T02" in triage(ev("photo.jpg", has_mark=False, ext="jpg", true_type="lnk"))
    assert "T02" not in triage(ev("real.pdf", has_mark=False, ext="pdf", true_type="pdf"))
    assert "T02" not in triage(ev("archive.zip", has_mark=False, ext="zip", true_type="zip"))


def test_double_extension_and_hidden_direction_character():
    assert "T03" in triage(ev("invoice.pdf.exe", has_mark=False, ext="exe", true_type="executable"))
    assert "T03" in triage(ev("photo.jpg.lnk", has_mark=False, ext="lnk", true_type="lnk"))
    assert "T03" not in triage(ev("my.report.exe", has_mark=False, ext="exe", true_type="executable"))
    assert "T03" not in triage(ev("setup.exe", has_mark=False, ext="exe", true_type="executable"))
    assert "T04" in triage(ev("a\u202egpj.exe", has_mark=False, ext="exe", true_type="executable", bidi_name=True))
    assert "T04" not in triage(ev("a.exe", has_mark=False, ext="exe", true_type="executable", bidi_name=False))


def test_missing_mark_is_a_low_note_only_for_risky_things():
    t = triage(ev("tool.exe", has_mark=False, ext="exe", true_type="executable"))
    assert set(t) == {"T09"} and t["T09"].severity == "LOW"
    assert triage(ev("x.ps1", has_mark=False, ext="ps1", true_type="")).keys() == {"T09"}
    assert triage(ev("readme.txt", has_mark=False, ext="txt", true_type="")) == {}
    assert triage(ev("x.exe", has_mark=True, zone_id=0, ext="exe", true_type="executable")) == {}


def test_direct_ip_download_is_flagged_only_with_a_web_mark():
    t = triage(ev("a.txt", **web(ext="txt", true_type="", host="203.0.113.5", host_is_ip=True)))
    assert set(t) == {"T10"} and "203.0.113.5" in t["T10"].detail


def test_a_switched_off_rule_produces_nothing():
    p = pol.load(overrides={"rules": {"T05": {"enabled": False}}})
    assert detectors.TypeTriage(p).inspect(ev("run.ps1", **web(ext="ps1", true_type=""))) == []


# ---- your own hash lists ---------------------------------------------------------------------------------------------------

def test_hash_list_parsing_comments_labels_and_bad_lines(tmp_path):
    good, other = "a" * 64, "B" * 64
    f = tmp_path / "bad.txt"
    f.write_text(f"# my list\n{good}  Evil Tool 1.0\n\n{other} # inline comment\nnot-a-hash\n{'c' * 63}\n", encoding="utf-8")
    entries, problems = detectors.load_hash_list(f)
    assert entries == {good: "Evil Tool 1.0", other.lower(): ""} and len(problems) == 2 and "line 5" in problems[0]
    assert detectors.load_hash_list("") == ({}, []) and "unreadable" in detectors.load_hash_list(tmp_path / "none")[1][0]


def test_known_bad_hash_is_high_and_allow_list_silences_the_file():
    digest = "d" * 64
    bad = detectors.LocalHashList(POLICY, bad={digest: "Evil"})
    f = bad.inspect(ev(sha256=digest))
    assert f[0].rule_id == "D01" and f[0].severity == "HIGH" and "Evil" in f[0].detail
    assert bad.inspect(ev(sha256="e" * 64)) == [] and bad.inspect(ev()) == []
    both = detectors.LocalHashList(POLICY, bad={digest: "Evil"}, allow={digest: "mine"})
    e = ev(**web(ext="exe", true_type="executable", signature="NotSigned", sha256=digest))
    v = dg.Verdict(e, detectors.TypeTriage(POLICY).inspect(e) + both.inspect(e))
    assert v.severity == "INFO" and [x.rule_id for x in v.effective] == ["D02"]


# ---- the source ------------------------------------------------------------------------------------------------------------

class FakeDisk:
    def __init__(self):
        self.tree = {}                                  # folder -> list of (path, is_dir, size, mtime_ns)
        self.looked = []

    def __call__(self, folder):
        self.looked.append(folder)
        return iter(self.tree.get(folder, []))


def mk_source(disk, **kw):
    kw.setdefault("clock", lambda: NOW)
    return sources.FolderSource(["D"], partial=POLICY.partial, lister=disk, **kw)


def entry(name, age_s, size=10, folder="D"):
    return (f"{folder}\\{name}", False, size, int((NOW - age_s) * 1e9))


def test_source_hands_out_each_file_once_and_again_when_it_changes():
    disk = FakeDisk()
    disk.tree["D"] = [entry("a.exe", 100), entry("b.exe", 200)]
    s = mk_source(disk)
    assert sorted(e.name for e in s.poll()) == ["a.exe", "b.exe"]
    assert s.poll() == []
    disk.tree["D"] = [entry("a.exe", 100, size=99), entry("b.exe", 200)]
    assert [e.name for e in s.poll()] == ["a.exe"]


def test_source_skips_old_unfinished_and_still_changing_files_and_picks_them_up_later():
    disk = FakeDisk()
    disk.tree["D"] = [entry("old.exe", 20 * DAY), entry("big.crdownload", 100), entry("x.PART", 100), entry("busy.exe", 3), entry("ok.exe", 100)]
    s = mk_source(disk, max_age_days=14, settle_seconds=10)
    assert [e.name for e in s.poll()] == ["ok.exe"]
    disk.tree["D"] = [entry("busy.exe", 30)]
    assert [e.name for e in s.poll()] == ["busy.exe"]


def test_a_file_dated_in_the_future_is_still_looked_at():
    disk = FakeDisk()
    disk.tree["D"] = [entry("future.exe", -3 * DAY), entry("busy.exe", 3)]
    assert [e.name for e in mk_source(disk, settle_seconds=10).poll()] == ["future.exe"]


def test_source_limits_files_newest_first_depth_entries_and_memory():
    disk = FakeDisk()
    disk.tree["D"] = [entry(f"f{i}.exe", 100 + i) for i in range(10)]
    assert [e.name for e in mk_source(disk, max_files=3).poll()] == ["f0.exe", "f1.exe", "f2.exe"]
    disk.tree["D"] = [("D\\sub", True, 0, 0), entry("top.exe", 100)]
    disk.tree["D\\sub"] = [("D\\sub\\deep", True, 0, 0), entry("in.exe", 100, folder="D\\sub")]
    disk.tree["D\\sub\\deep"] = [entry("deeper.exe", 100, folder="D\\sub\\deep")]
    assert sorted(e.name for e in mk_source(disk, depth=1).poll()) == ["in.exe", "top.exe"]
    assert sorted(e.name for e in mk_source(disk, depth=0).poll()) == ["top.exe"]
    assert sorted(e.name for e in mk_source(disk, depth=2).poll()) == ["deeper.exe", "in.exe", "top.exe"]
    disk.tree["D"] = [entry(f"g{i}.exe", 100 + i) for i in range(50)]
    assert len(mk_source(disk, max_entries=5, max_files=100).poll()) == 5
    s = mk_source(disk, max_remembered=4, max_files=100)
    s.poll()
    assert len(s._seen) == 4


def test_source_real_scan_dir_reads_a_folder_and_survives_a_missing_one(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"12345")
    (tmp_path / "sub").mkdir()
    rows = {Path(p).name: (is_dir, size) for p, is_dir, size, _m in sources.scan_dir(str(tmp_path))}
    assert rows == {"a.bin": (False, 5), "sub": (True, 0)} or rows["a.bin"] == (False, 5)
    assert list(sources.scan_dir(str(tmp_path / "nope"))) == []
    assert sources.default_folders({"USERPROFILE": "C:\\Users\\z"}) == [str(Path("C:\\Users\\z") / "Downloads")] or sources.default_folders({"USERPROFILE": "C:\\Users\\z"})[0].endswith("Downloads")
    assert sources.default_folders({}) == []


# ---- the store -------------------------------------------------------------------------------------------------------------

def test_store_append_recent_keys_and_a_torn_line(tmp_path):
    s = st.JsonlStore(tmp_path / "logs" / "dg.jsonl")
    for i in range(5):
        s.append({"key": f"k{i}", "n": i})
    assert [r["n"] for r in s.recent(3)] == [2, 3, 4] and s.keys() == {f"k{i}" for i in range(5)}
    with open(s.path, "a", encoding="utf-8") as fh:
        fh.write('{"key": "torn", "n"')
    assert len(s.recent(100)) == 5 and "torn" not in s.keys()


def test_store_rotates_by_size_keeps_n_backups_and_never_loses_the_newest(tmp_path):
    s = st.JsonlStore(tmp_path / "dg.jsonl", max_bytes=200, backups=2)
    for i in range(40):
        s.append({"key": f"k{i}", "pad": "x" * 40})
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["dg.jsonl", "dg.jsonl.1", "dg.jsonl.2"]
    assert all(p.stat().st_size <= 200 for p in tmp_path.iterdir())
    assert s.recent(1)[0]["key"] == "k39" and "k39" in s.keys()
    assert len(s.recent(5)) == 5 and [r["key"] for r in s.recent(5)][-1] == "k39"      # a short current file is topped up from older ones


# ---- the pipeline ----------------------------------------------------------------------------------------------------------

class ListSource:
    def __init__(self, *batches):
        self.batches = list(batches)

    def poll(self):
        return self.batches.pop(0) if self.batches else []


class MemStore:
    def __init__(self, fail=False):
        self.rows, self.fail = [], fail

    def append(self, r):
        if self.fail:
            raise OSError("disk full")
        self.rows.append(r)

    def recent(self, n):
        return self.rows[-n:]

    def keys(self):
        return {r["key"] for r in self.rows}


class Marker:
    def __init__(self, **facts):
        self.facts, self.began = facts, 0

    def begin(self, events):
        self.began += 1

    def enrich(self, event):
        event.facts.update(self.facts)


def mk_pipeline(events, store=None, enrichers=None, detectors_=None):
    store = store if store is not None else MemStore()
    return dg.Pipeline(ListSource(events), enrichers or [Marker(**web(ext="exe", true_type="executable"))],
                       detectors_ or [dg.TypeTriage(POLICY)], dg.AlertOnly(), store, clock=lambda: __import__("datetime").datetime(2026, 12, 22, 12, 0, 0)), store


def test_pipeline_flags_stores_once_and_returns_clean_files_too():
    p, store = mk_pipeline([ev("a.exe"), ev("b.exe")], enrichers=[Marker(has_mark=True, zone_id=0, ext="txt", true_type="")])
    out = p.run_once()
    assert len(out) == 2 and all(v.severity == "INFO" for v in out) and store.rows == []
    p, store = mk_pipeline([ev("a.exe")])
    out = p.run_once()
    assert out[0].severity == "MEDIUM" and len(store.rows) == 1 and store.rows[0]["ts"] == "2026-12-22T12:00:00"
    p.source.batches.append([ev("a.exe")])
    p.run_once()
    assert len(store.rows) == 1                                    # the same file is not stored twice


def test_pipeline_does_not_alert_again_after_a_restart_because_keys_come_from_the_store():
    old = ev("a.exe")
    store = MemStore()
    store.rows.append({"key": old.key})
    p, _ = mk_pipeline([ev("a.exe")], store=store)
    p.run_once()
    assert len(store.rows) == 1


def test_a_failing_enricher_detector_or_store_never_stops_the_scan():
    class Boom:
        def begin(self, events):
            raise RuntimeError("x")

        def enrich(self, event):
            raise ValueError("y")

        def inspect(self, event):
            raise KeyError("z")
    p, store = mk_pipeline([ev("a.exe"), ev("b.exe")], enrichers=[Boom(), Marker(**web(ext="exe", true_type="executable"))], detectors_=[Boom(), dg.TypeTriage(POLICY)])
    out = p.run_once()
    assert len(out) == 2 and all(v.severity == "MEDIUM" for v in out) and len(store.rows) == 2
    assert any("ValueError" in e for e in out[0].errors) and any("KeyError" in e for e in out[0].errors) and any("begin" in e for e in out[0].errors)
    p2, bad = mk_pipeline([ev("a.exe")], store=MemStore(fail=True))
    assert p2.run_once()[0].severity == "MEDIUM" and p2.store_errors == 1


def test_a_store_that_cannot_list_its_keys_does_not_stop_the_scan():
    class NoKeys(MemStore):
        def keys(self):
            raise OSError("unreadable")
    p, store = mk_pipeline([ev("a.exe")], store=NoKeys())
    assert p.run_once()[0].severity == "MEDIUM" and len(store.rows) == 1


def test_pipeline_calls_begin_once_per_enricher_per_poll_with_all_events():
    m = Marker()
    p, _ = mk_pipeline([ev("a.exe"), ev("b.exe")], enrichers=[m])
    p.run_once()
    assert m.began == 1


def test_end_to_end_with_real_parts_on_a_temp_folder(tmp_path):
    folder = tmp_path / "Downloads"
    folder.mkdir()
    (folder / "invoice.pdf.exe").write_bytes(b"MZ" + b"\0" * 50)
    (folder / "notes.txt").write_text("hello")
    import os
    old = NOW - 100
    for f in folder.iterdir():
        os.utime(f, (old, old))
    marks = {str(folder / "invoice.pdf.exe"): "[ZoneTransfer]\nZoneId=3\nHostUrl=http://198.51.100.7/x.exe?k=1\n"}
    store = st.JsonlStore(tmp_path / "dg.jsonl")
    pipe = dg.Pipeline(sources.FolderSource([str(folder)], partial=POLICY.partial, clock=lambda: NOW),
                       [enrich.MotwReader(lambda p: marks.get(p)), enrich.TypeSniffer(), enrich.HashEnricher()],
                       [dg.TypeTriage(POLICY)], dg.AlertOnly(), store)
    out = {v.event.name: v for v in pipe.run_once()}
    assert out["notes.txt"].severity == "INFO"
    bad = out["invoice.pdf.exe"]
    assert bad.severity == "HIGH" and {"T03", "T01", "T10"} <= {f.rule_id for f in bad.effective}
    rec = store.recent(1)[0]
    assert rec["host_url"] == "http://198.51.100.7/x.exe" and len(rec["sha256"]) == 64 and "k=1" not in json.dumps(rec)


def test_signature_check_sees_the_facts_of_the_earlier_enrichers(tmp_path):
    """Regression (found on a real scan): the signature enricher picks the web programs in begin(), so the web mark and the file type must
    already be read by then. With every begin() run before any enrich() it saw no facts and never asked for a signature."""
    import os
    folder = tmp_path / "Downloads"
    folder.mkdir()
    exe = folder / "setup.exe"
    exe.write_bytes(b"MZ" + b"\0" * 50)
    (folder / "notes.txt").write_text("hello")
    old = NOW - 100
    for f in folder.iterdir():
        os.utime(f, (old, old))
    marks = {str(exe): "[ZoneTransfer]\nZoneId=3\nHostUrl=https://cdn.example.test/setup.exe\n"}
    asked = []

    def verifier(paths):
        asked.extend(paths)
        return {p: ("NotSigned", "") for p in paths}

    pipe = dg.Pipeline(sources.FolderSource([str(folder)], partial=POLICY.partial, clock=lambda: NOW),
                       [enrich.MotwReader(lambda p: marks.get(p)), enrich.TypeSniffer(), enrich.HashEnricher(),
                        enrich.SignatureEnricher(POLICY, verifier)],
                       [dg.TypeTriage(POLICY)], dg.AlertOnly(), st.JsonlStore(tmp_path / "dg.jsonl"))
    out = {v.event.name: v for v in pipe.run_once()}
    assert asked == [str(exe)]
    assert "S01" in {f.rule_id for f in out["setup.exe"].effective}
    assert out["notes.txt"].severity == "INFO"


# ---------------------------------------------------------------- engines: eShield On-Demand (the Microsoft Defender scanner as engine)
from download_guard import engines as eng      # noqa: E402

CLEAN_TEXT = "Scan starting...\nScan finished.\nScanning C:\\x\\a.exe found no threats.\n"
THREAT_TEXT = "Scan starting...\nScan finished.\nScanning C:\\x\\a.exe found 1 threats.\nThreat                  : Virus:DOS/EICAR_Test_File\nResources: 1 total\n"


@pytest.mark.parametrize("code,text,expected", [
    (0, CLEAN_TEXT, ("clean", "")),
    (0, "", ("clean", "")),                                              # another language: the exit code alone says clean
    (0, "Der Scan ist beendet.", ("clean", "")),
    (2, THREAT_TEXT, ("threat", "Virus:DOS/EICAR_Test_File")),
    (2, "Scanning C:\\x\\a.exe found 1 threats.", ("threat", "")),
    (0, THREAT_TEXT, ("threat", "Virus:DOS/EICAR_Test_File")),            # a threat in the text wins over a clean exit code
    (2, "", ("unknown", "")),                                             # exit 2 alone is a threat or an error
    (2, "scan error 0x8050111c", ("unknown", "")),
    (None, "", ("unknown", "")),
    (1, "", ("unknown", "")),
    (0, CLEAN_TEXT + "found 1 threats", ("unknown", "")),                  # contradicting text is not trusted
])
def test_parse_scan_output(code, text, expected):
    assert eng.parse_scan_output(code, text) == expected


def test_parse_scan_output_threat_name_is_cut_to_80_characters_and_text_none_is_safe():
    assert len(eng.parse_scan_output(2, "found 1 threats\nThreat : " + "A" * 200)[1]) == 80
    assert eng.parse_scan_output(0, None) == ("clean", "")


def test_scan_command_is_a_list_with_detection_only_and_the_path_as_one_argument():
    argv = eng.scan_command("C:\\MpCmdRun.exe", "C:\\dl\\-Scan evil & calc.exe")
    assert argv == ["C:\\MpCmdRun.exe", "-Scan", "-ScanType", "3", "-File", "C:\\dl\\-Scan evil & calc.exe", "-DisableRemediation"]


def test_locate_prefers_the_newest_platform_folder_then_program_files():
    env = {"ProgramData": "/pd", "ProgramFiles": "/pf"}
    exists = lambda p: True                                                                   # noqa: E731
    listing = lambda d: ["4.18.2009.7-0", "4.18.26110.3-0", "4.18.999.0-0", "4.18.2111.1-0"]                  # noqa: E731
    assert eng.locate_mpcmdrun(env, listing, exists).replace("\\", "/") == "/pd/Microsoft/Windows Defender/Platform/4.18.26110.3-0/MpCmdRun.exe"
    only_pf = lambda p: p.replace("\\", "/").startswith("/pf")                                # noqa: E731
    assert eng.locate_mpcmdrun(env, listing, only_pf).replace("\\", "/") == "/pf/Windows Defender/MpCmdRun.exe"
    assert eng.locate_mpcmdrun(env, listing, lambda p: False) is None
    def boom(d): raise OSError("no folder")                                                    # noqa: E704
    assert eng.locate_mpcmdrun({"ProgramFiles": "/pf"}, boom, only_pf).replace("\\", "/") == "/pf/Windows Defender/MpCmdRun.exe"
    assert eng.locate_mpcmdrun({}, boom, lambda p: True) is None


class FakeRun:
    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, argv, timeout):
        self.calls.append((argv, timeout))
        return self.answers.pop(0) if self.answers else (0, CLEAN_TEXT)


def web_event(name="setup.exe", key_size=10, **facts):
    base = {"has_mark": True, "zone_id": 3, "ext": name.rsplit(".", 1)[-1], "true_type": ""}
    base.update(facts)
    return dg.FileEvent("C:\\dl\\" + name, key_size, 1, base)


def engine(run, mode_value="Normal", mode="auto", exe="C:\\MpCmdRun.exe", clock=None, **kw):
    probes = []
    e = eng.EShieldOnDemand(POLICY, run, lambda: exe, lambda: probes.append(1) or mode_value, mode=mode, clock=clock or (lambda: 0.0), **kw)
    e.probes = probes
    return e


def scan(e, events):
    e.begin(events)
    return [e.inspect(ev) for ev in events]


def test_on_demand_clean_file_gives_no_finding_and_threat_gives_e01_high():
    run = FakeRun([(0, CLEAN_TEXT), (2, THREAT_TEXT)])
    e = engine(run)
    out = scan(e, [web_event("a.exe"), web_event("b.exe")])
    assert out[0] == []
    assert [f.rule_id for f in out[1]] == ["E01"] and out[1][0].severity == "HIGH" and "EICAR_Test_File" in out[1][0].detail
    assert run.calls[0][0][-1] == "-DisableRemediation" and run.calls[0][0][5] == "C:\\dl\\a.exe" and run.calls[0][1] == 60.0


def test_on_demand_unreadable_answer_gives_e02_low_and_never_raises():
    e = engine(FakeRun([(2, ""), (None, ""), (None, CLEAN_TEXT)]))          # a run that did not finish gives no verdict, whatever text it left
    out = scan(e, [web_event("a.exe"), web_event("b.exe"), web_event("c.exe")])
    assert [[f.rule_id for f in x] for x in out] == [["E02"], ["E02"], ["E02"]] and out[0][0].severity == "LOW"

    def explode(argv, timeout):
        raise RuntimeError("boom")
    assert scan(engine(explode), [web_event("a.exe")]) == [[]]


@pytest.mark.parametrize("mode_value,mode,runs", [
    ("Normal", "auto", 1), ("Passive", "auto", 0), ("SxS Passive Mode", "auto", 0), ("", "auto", 0), ("EDR Block Mode", "auto", 0),
    ("SxS Passive Mode", "always", 1), ("Normal", "off", 0), ("Normal", "nonsense", 0),
])
def test_on_demand_runs_only_in_the_allowed_mode(mode_value, mode, runs):
    run = FakeRun([])
    scan(engine(run, mode_value=mode_value, mode=mode), [web_event("a.exe")])
    assert len(run.calls) == runs


def test_on_demand_always_mode_does_not_query_the_mode_and_off_does_nothing():
    e = engine(FakeRun([]), mode="always")
    scan(e, [web_event("a.exe")])
    assert e.probes == []
    e2 = engine(FakeRun([]), mode="off")
    scan(e2, [web_event("a.exe")])
    assert e2.probes == []


def test_on_demand_mode_is_asked_once_per_poll_and_only_when_a_file_is_worth_scanning():
    e = engine(FakeRun([]))
    scan(e, [web_event("a.exe"), web_event("b.exe")])
    assert len(e.probes) == 1
    e2 = engine(FakeRun([]))
    scan(e2, [web_event("notes.txt", ext="txt")])
    assert e2.probes == []


def test_on_demand_skips_files_it_should_not_scan():
    run = FakeRun([])
    e = engine(run, max_file_bytes=100, allow={"c" * 64: "ok"})
    events = [web_event("notes.txt", ext="txt"),                                   # not a risky class
              dg.FileEvent("C:\\dl\\local.exe", 10, 1, {"has_mark": False, "ext": "exe"}),    # no web mark
              web_event("big.exe", key_size=101),                                     # over the size limit
              web_event("known.exe", sha256="c" * 64),                                # on the allow list
              web_event("disguised.pdf", ext="pdf", true_type="executable")]          # the real type is a program
    out = scan(e, events)
    assert [len(c) for c in out] == [0, 0, 0, 0, 0] and len(run.calls) == 1
    assert run.calls[0][0][5].endswith("disguised.pdf")


def test_on_demand_budget_per_poll_resets_each_poll_and_a_file_is_scanned_once():
    run = FakeRun([])
    e = engine(run, max_scans=2)
    events = [web_event(f"f{i}.exe") for i in range(4)]
    scan(e, events)
    assert len(run.calls) == 2
    scan(e, events)                                                       # next poll: the two scanned are remembered, two more scan
    assert len(run.calls) == 4
    scan(e, events)
    assert len(run.calls) == 4


def test_on_demand_remembered_threat_is_reported_again_without_a_second_scan():
    run = FakeRun([(2, THREAT_TEXT)])
    e = engine(run)
    ev = web_event("a.exe")
    assert [f.rule_id for f in scan(e, [ev])[0]] == ["E01"]
    assert [f.rule_id for f in scan(e, [ev])[0]] == ["E01"] and len(run.calls) == 1


def test_on_demand_stops_when_the_time_for_one_poll_is_used_up():
    now = [0.0]

    def clock():
        return now[0]

    def slow(argv, timeout):
        now[0] += 100
        return 0, CLEAN_TEXT
    e = engine(slow, clock=clock, total_seconds=150, max_scans=10)
    events = [web_event(f"f{i}.exe") for i in range(5)]
    e.begin(events)
    for ev in events:
        e.inspect(ev)
    assert now[0] == 200            # two scans ran (100 s each); the third found the 150 s limit used up


def test_on_demand_not_installed_or_probe_failing_means_no_scan_and_no_error():
    run = FakeRun([])
    assert scan(engine(run, exe=None), [web_event("a.exe")]) == [[]] and run.calls == []

    def bad_probe():
        raise OSError("x")
    e = eng.EShieldOnDemand(POLICY, run, lambda: "C:\\MpCmdRun.exe", bad_probe)
    assert scan(e, [web_event("a.exe")]) == [[]] and run.calls == []


def test_on_demand_memory_is_bounded():
    e = engine(FakeRun([]), max_remembered=3, max_scans=100)
    events = [web_event(f"f{i}.exe") for i in range(6)]
    scan(e, events)
    assert len(e._done) == 3


def test_subprocess_runner_and_mode_probe_wrap_failures():
    class Done:
        def __init__(self, code, out, err=""):
            self.returncode, self.stdout, self.stderr = code, out, err
    assert eng.subprocess_runner(lambda *a, **k: Done(2, "out", "err"))(["x"], 5) == (2, "outerr")
    assert eng.subprocess_runner(lambda *a, **k: (_ for _ in ()).throw(OSError()))(["x"], 5) == (None, "")
    assert eng.powershell_mode_probe(lambda *a, **k: Done(0, "Normal\r\n"))() == "Normal"
    assert eng.powershell_mode_probe(lambda *a, **k: Done(1, "Normal"))() == ""
    assert eng.powershell_mode_probe(lambda *a, **k: Done(0, "  \n"))() == ""
    assert eng.powershell_mode_probe(lambda *a, **k: (_ for _ in ()).throw(OSError()))() == ""
    seen = []
    eng.powershell_mode_probe(lambda argv, **k: seen.append((argv, k)) or Done(0, "Normal"), timeout=7)()
    assert seen[0][0][-1] == eng.MODE_COMMAND == "(Get-MpComputerStatus).AMRunningMode" and seen[0][1]["timeout"] == 7


def test_pipeline_calls_begin_on_detectors_and_survives_a_failing_one(tmp_path):
    calls = []

    class Eng:
        def begin(self, events):
            calls.append(len(events))

        def inspect(self, event):
            return []

    class BadBegin(Eng):
        def begin(self, events):
            raise RuntimeError("x")

    class NoBegin:
        def inspect(self, event):
            return []
    pipe = dg.Pipeline(ListSource([web_event("a.exe")]), [], [BadBegin(), Eng(), NoBegin()], dg.AlertOnly(), st.JsonlStore(tmp_path / "x.jsonl"))
    assert len(pipe.run_once()) == 1 and calls == [1]


def test_on_demand_threat_flows_through_the_pipeline_as_a_high_verdict(tmp_path):
    ev = web_event("setup.exe")
    ev.facts["signature"], ev.facts["signer"] = "Valid", "CN=Someone"
    store = st.JsonlStore(tmp_path / "x.jsonl")
    pipe = dg.Pipeline(ListSource([ev]), [], [dg.TypeTriage(POLICY), engine(FakeRun([(2, THREAT_TEXT)]))], dg.AlertOnly(), store)
    verdict = pipe.run_once()[0]
    assert verdict.severity == "HIGH" and "E01" in {f.rule_id for f in verdict.effective}
    assert "E01" in json.dumps(store.recent(1)[0])


# ---------------------------------------------------------------- engines: ClamAV and YARA (two more programs behind the same shape)
CLAM_HIT = "C:\\dl\\a.exe: Win.Test.EICAR_HDB-1 FOUND\n"
CLAM_CLEAN = "C:\\dl\\a.exe: OK\n"


@pytest.mark.parametrize("code,text,expected", [
    (1, CLAM_HIT, ("threat", "Win.Test.EICAR_HDB-1")),
    (0, CLAM_CLEAN, ("clean", "")),
    (0, "", ("clean", "")),
    (1, "", ("unknown", "")),                                           # exit 1 alone is not a hit: an old database may also return nonzero
    (2, CLAM_HIT, ("unknown", "")),                                     # an error code with a hit line is not trusted
    (0, CLAM_HIT, ("unknown", "")),                                     # a clean code with a hit line contradicts itself
    (2, "ERROR: database too old", ("unknown", "")),
    (None, "", ("unknown", "")),
    (1, "C:\\other\\b.exe: Win.Bad FOUND\n", ("unknown", "")),          # a hit line for some other file is not this file's
    (1, "C:\\dl\\a.exe: " + "X" * 200 + " FOUND\n", ("threat", "X" * 80)),
    (1, CLAM_HIT.lower().replace("found", "FOUND").replace("c:\\dl\\a.exe", "C:\\DL\\A.EXE"), ("threat", "win.test.eicar_hdb-1")),
])
def test_parse_clamscan_output(code, text, expected):
    assert eng.parse_clamscan_output(code, text, "C:\\dl\\a.exe") == expected


def test_parse_clamscan_output_text_none_is_safe_and_the_path_is_optional():
    assert eng.parse_clamscan_output(0, None) == ("clean", "")
    assert eng.parse_clamscan_output(1, "x.exe: Bad FOUND") == ("threat", "Bad")


@pytest.mark.parametrize("code,text,expected", [
    (0, "", ("clean", "")),
    (0, "Evil_Rule C:\\dl\\a.exe\n", ("threat", "Evil_Rule")),
    (0, "Rule_A C:\\dl\\a.exe\nRule_B C:\\dl\\a.exe\nRule_A C:\\dl\\a.exe\n", ("threat", "Rule_A, Rule_B")),
    (1, "Evil_Rule C:\\dl\\a.exe\n", ("unknown", "")),                  # a nonzero code is an error, whatever the text says
    (None, "", ("unknown", "")),
    (0, "error: could not open file C:\\dl\\a.exe", ("clean", "")),      # the word 'error:' is not a rule name followed by the scanned path
    (0, "Evil_Rule C:\\dl\\other.exe\n", ("clean", "")),                # a match line for another file is not this file's
    (0, "Evil_Rule c:/DL/A.EXE\n", ("threat", "Evil_Rule")),             # same file, different case and slashes
])
def test_parse_yara_output(code, text, expected):
    assert eng.parse_yara_output(code, text, "C:\\dl\\a.exe") == expected


def test_parse_yara_output_names_are_capped_and_text_none_is_safe():
    many = "".join(f"R{i} C:\\dl\\a.exe\n" for i in range(9))
    kind, shown = eng.parse_yara_output(0, many, "C:\\dl\\a.exe")
    assert kind == "threat" and shown == "R0, R1, R2, R3, R4 (+4 more)"
    kind, shown = eng.parse_yara_output(0, "R" * 300 + " C:\\dl\\a.exe", "C:\\dl\\a.exe")
    assert len(shown) == 120
    assert eng.parse_yara_output(0, None, "x") == ("clean", "")


def test_clamscan_command_is_a_list_with_fixed_options_first_and_the_path_last():
    assert eng.clamscan_command("C:\\c\\clamscan.exe", "C:\\dl\\a b & c.exe") == [
        "C:\\c\\clamscan.exe", "--stdout", "--no-summary", "--fail-if-cvd-older-than=7", "C:\\dl\\a b & c.exe"]
    assert eng.clamscan_command("c", "p", max_db_age_days=0, database="D:\\db") == ["c", "--stdout", "--no-summary", "--database=D:\\db", "p"]
    assert "--fail-if-cvd-older-than=30" in eng.clamscan_command("c", "p", max_db_age_days="30")


def test_yara_command_never_loads_compiled_rules_and_keeps_the_path_as_one_argument():
    argv = eng.yara_command("C:\\y\\yara64.exe", "C:\\r\\rules.yar", "C:\\dl\\x y.exe")
    assert argv == ["C:\\y\\yara64.exe", "-w", "C:\\r\\rules.yar", "C:\\dl\\x y.exe"] and "-C" not in argv


def test_locate_clamscan_uses_a_configured_absolute_path_or_the_program_folders_and_never_the_path_variable():
    env = {"ProgramFiles": "/pf", "ProgramW6432": "/pw", "PATH": "/evil", "ProgramFiles(x86)": "/x86"}
    present = {"/pw/ClamAV/clamscan.exe", "/evil/clamscan.exe", "C:\\mine\\clamscan.exe", "clamscan.exe"}
    exists = lambda p: p.replace("\\", "/") in {x.replace("\\", "/") for x in present}         # noqa: E731
    assert eng.locate_clamscan("", env, exists).replace("\\", "/") == "/pw/ClamAV/clamscan.exe"        # first folder missing, second found
    assert eng.locate_clamscan("C:\\mine\\clamscan.exe", env, exists) == "C:\\mine\\clamscan.exe"
    assert eng.locate_clamscan("clamscan.exe", env, exists) is None                  # relative: never searched on PATH
    assert eng.locate_clamscan("C:\\gone\\clamscan.exe", env, exists) is None        # a wrong configured path does not fall back to another program
    assert eng.locate_clamscan("", {"PATH": "/evil"}, exists) is None
    assert eng.locate_clamscan("", env, lambda p: False) is None
    assert eng.locate_clamscan("", {"ProgramFiles(x86)": "/x86"}, lambda p: p.replace("\\", "/") == "/x86/ClamAV/clamscan.exe").replace("\\", "/") == "/x86/ClamAV/clamscan.exe"


def test_locate_yara_needs_an_absolute_existing_configured_path():
    assert eng.locate_yara("C:\\y\\yara64.exe", None, lambda p: True) == "C:\\y\\yara64.exe"
    assert eng.locate_yara("", None, lambda p: True) is None
    assert eng.locate_yara("yara64.exe", None, lambda p: True) is None
    assert eng.locate_yara("C:\\y\\yara64.exe", None, lambda p: False) is None


def clam(run, exe="C:\\c\\clamscan.exe", mode="auto", clock=None, **kw):
    return eng.ClamAvEngine(POLICY, run, lambda: exe, mode=mode, clock=clock or (lambda: 0.0), **kw)


def yara(run, exe="C:\\y\\yara64.exe", rules="C:\\r\\rules.yar", mode="auto", clock=None, rules_exist=lambda p: True, **kw):
    return eng.YaraEngine(POLICY, run, lambda: exe, rules, mode=mode, clock=clock or (lambda: 0.0), rules_exist=rules_exist, **kw)


def test_clamav_hit_is_e03_high_with_the_signature_name_and_a_clean_file_gives_nothing():
    run = FakeRun([(0, "C:\\dl\\a.exe: OK\n"), (1, "C:\\dl\\b.exe: Win.Test.EICAR_HDB-1 FOUND\n")])
    out = scan(clam(run), [web_event("a.exe"), web_event("b.exe")])
    assert out[0] == [] and [f.rule_id for f in out[1]] == ["E03"] and out[1][0].severity == "HIGH"
    assert "ClamAV names it: Win.Test.EICAR_HDB-1." in out[1][0].detail
    assert run.calls[0][0] == ["C:\\c\\clamscan.exe", "--stdout", "--no-summary", "--fail-if-cvd-older-than=7", "C:\\dl\\a.exe"] and run.calls[0][1] == 120.0


def test_clamav_failure_or_old_database_is_e04_low_never_clean_and_never_raises():
    out = scan(clam(FakeRun([(2, "ERROR: database too old"), (None, ""), (1, "")]), max_scans=5), [web_event("a.exe"), web_event("b.exe"), web_event("c.exe")])
    assert [[f.rule_id for f in x] for x in out] == [["E04"], ["E04"], ["E04"]] and out[0][0].severity == "LOW"

    def explode(argv, timeout):
        raise RuntimeError("boom")
    assert scan(clam(explode), [web_event("a.exe")]) == [[]]


def test_yara_match_is_e05_medium_with_rule_names_and_failure_is_e06_low():
    run = FakeRun([(0, ""), (0, "Susp_Packer C:\\dl\\b.exe\n"), (1, "error: rules file")])
    out = scan(yara(run), [web_event("a.exe"), web_event("b.exe"), web_event("c.exe")])
    assert out[0] == [] and [f.rule_id for f in out[1]] == ["E05"] and out[1][0].severity == "MEDIUM" and "Susp_Packer" in out[1][0].detail
    assert [f.rule_id for f in out[2]] == ["E06"] and out[2][0].severity == "LOW"
    assert run.calls[0][0] == ["C:\\y\\yara64.exe", "-w", "C:\\r\\rules.yar", "C:\\dl\\a.exe"] and run.calls[0][1] == 30.0


@pytest.mark.parametrize("make", [clam, yara])
def test_new_engines_run_only_in_auto_mode(make):
    for mode, runs in (("auto", 1), ("off", 0), ("always", 0), ("nonsense", 0), ("", 0)):
        run = FakeRun([])
        scan(make(run, mode=mode), [web_event("a.exe")])
        assert len(run.calls) == runs, mode


@pytest.mark.parametrize("make", [clam, yara])
def test_new_engines_do_nothing_when_the_program_is_missing_or_the_locator_fails(make):
    run = FakeRun([])
    assert scan(make(run, exe=None), [web_event("a.exe")]) == [[]] and run.calls == []

    def bad():
        raise OSError("x")
    e = eng.ClamAvEngine(POLICY, run, bad) if make is clam else eng.YaraEngine(POLICY, run, bad, "C:\\r\\rules.yar")
    assert scan(e, [web_event("a.exe")]) == [[]] and run.calls == []


def test_yara_needs_an_absolute_rules_file_that_exists():
    for rules, exists, runs in (("C:\\r\\rules.yar", True, 1), ("C:\\r\\rules.yar", False, 0), ("rules.yar", True, 0), ("", True, 0)):
        run = FakeRun([])
        scan(yara(run, rules=rules, rules_exist=lambda p, e=exists: e), [web_event("a.exe")])
        assert len(run.calls) == runs, (rules, exists)


@pytest.mark.parametrize("make", [clam, yara])
def test_new_engines_skip_files_they_should_not_scan_and_paths_that_look_like_options(make):
    run = FakeRun([])
    e = make(run, max_file_bytes=100, allow={"c" * 64: "ok"})
    events = [web_event("notes.txt", ext="txt"),
              dg.FileEvent("C:\\dl\\local.exe", 10, 1, {"has_mark": False, "ext": "exe"}),
              web_event("big.exe", key_size=101),
              web_event("known.exe", sha256="c" * 64),
              dg.FileEvent("--database=C:\\evil", 10, 1, {"has_mark": True, "zone_id": 3, "ext": "exe"}),    # starts with '-': could be read as an option
              web_event("disguised.pdf", ext="pdf", true_type="executable")]
    out = scan(e, events)
    assert [len(c) for c in out] == [0] * 6 and len(run.calls) == 1 and run.calls[0][0][-1].endswith("disguised.pdf")


@pytest.mark.parametrize("make,limits", [(clam, {"max_scans": 2}), (yara, {"max_scans": 2})])
def test_new_engines_budget_resets_each_poll_a_file_is_scanned_once_and_a_hit_is_remembered(make, limits):
    run = FakeRun([])
    e = make(run, **limits)
    events = [web_event(f"f{i}.exe") for i in range(4)]
    scan(e, events)
    assert len(run.calls) == 2
    scan(e, events)
    assert len(run.calls) == 4
    scan(e, events)
    assert len(run.calls) == 4


def test_new_engines_remembered_hit_is_reported_again_without_a_second_scan_and_memory_is_bounded():
    run = FakeRun([(1, "C:\\dl\\a.exe: Bad.Sig FOUND\n")])
    e = clam(run)
    ev = web_event("a.exe")
    assert [f.rule_id for f in scan(e, [ev])[0]] == ["E03"] and [f.rule_id for f in scan(e, [ev])[0]] == ["E03"] and len(run.calls) == 1
    e2 = yara(FakeRun([]), max_remembered=3, max_scans=100)
    scan(e2, [web_event(f"m{i}.exe") for i in range(10)])
    assert len(e2._done) == 3


@pytest.mark.parametrize("make", [clam, yara])
def test_new_engines_stop_when_the_time_for_one_poll_is_used_up(make):
    now = [0.0]

    def slow(argv, timeout):
        now[0] += 100
        return 0, ""
    e = make(slow, clock=lambda: now[0], total_seconds=150, max_scans=10)
    events = [web_event(f"f{i}.exe") for i in range(5)]
    e.begin(events)
    for ev in events:
        e.inspect(ev)
    assert now[0] == 200


def test_clamav_passes_its_own_database_age_limit_and_database_folder_to_every_scan():
    run = FakeRun([])
    scan(clam(run, max_db_age_days=3, database="D:\\db"), [web_event("a.exe")])
    assert run.calls[0][0] == ["C:\\c\\clamscan.exe", "--stdout", "--no-summary", "--fail-if-cvd-older-than=3", "--database=D:\\db", "C:\\dl\\a.exe"]


def test_the_new_engines_use_their_own_defaults_small_budget_for_clamav():
    c, y = clam(FakeRun([])), yara(FakeRun([]))
    assert (c.max_scans, c.timeout, c.total, c.max_bytes, c.max_db_age_days) == (2, 120.0, 240.0, 100 << 20, 7)
    assert (y.max_scans, y.timeout, y.total, y.max_bytes) == (5, 30.0, 90.0, 100 << 20)


def test_the_shipped_severities_of_the_new_engine_rules():
    sev = {r: POLICY.rule(r).severity for r in ("E03", "E04", "E05", "E06")}
    assert sev == {"E03": "HIGH", "E04": "LOW", "E05": "MEDIUM", "E06": "LOW"}


@pytest.mark.parametrize("make", [clam, yara])
def test_new_engines_limits_are_inclusive_a_file_of_exactly_the_size_limit_is_scanned_and_the_time_limit_stops_at_equal(make):
    run = FakeRun([])
    scan(make(run, max_file_bytes=100), [web_event("edge.exe", key_size=100), web_event("over.exe", key_size=101)])
    assert len(run.calls) == 1 and run.calls[0][0][-1].endswith("edge.exe")
    now = [0.0]

    def slow(argv, timeout):
        now[0] += 50
        return 0, ""
    calls = []
    e = make(lambda argv, timeout: calls.append(1) or slow(argv, timeout), clock=lambda: now[0], total_seconds=100, max_scans=10)
    events = [web_event(f"g{i}.exe") for i in range(4)]
    e.begin(events)
    for ev in events:
        e.inspect(ev)
    assert len(calls) == 2                    # after two scans exactly 100 s are used: the third does not start


@pytest.mark.parametrize("make", [clam, yara])
def test_new_engines_look_for_their_program_only_when_a_file_is_worth_scanning(make):
    looked = []
    run = FakeRun([])
    if make is clam:
        e = eng.ClamAvEngine(POLICY, run, lambda: looked.append(1) or "C:\\c\\clamscan.exe")
    else:
        e = eng.YaraEngine(POLICY, run, lambda: looked.append(1) or "C:\\y\\yara64.exe", "C:\\r\\rules.yar", rules_exist=lambda p: True)
    scan(e, [web_event("notes.txt", ext="txt")])
    assert looked == []
    scan(e, [web_event("a.exe")])
    assert looked == [1] and len(run.calls) == 1


def test_a_second_engine_in_the_same_pipeline_does_not_share_memory_or_budget_with_the_first():
    a, b = clam(FakeRun([])), yara(FakeRun([]))
    ev = web_event("a.exe")
    scan(a, [ev])
    assert a._done and not b._done


# ---------------------------------------------------------------- engines: the last small things

def test_the_newest_defender_is_taken_by_number_and_not_by_letters():
    exists = lambda p: "Platform" in p                                                     # noqa: E731
    found = lambda *names: eng.locate_mpcmdrun({"ProgramData": "/pd"}, lambda _p: list(names), exists).replace("\\", "/").split("/")[-2]      # noqa: E731
    assert found("4.18.9.0-0", "4.18.24090.11-0", "4.18.24090.9-1") == "4.18.24090.11-0" and found("4.18.1-1", "4.18.1-10", "odd") == "4.18.1-10"
    assert eng.locate_mpcmdrun({}, lambda _p: ["x"], lambda _p: True) is None


@pytest.mark.parametrize("out, err, text", [("a", "b", "ab"), (None, "b", "b"), ("a", None, "a"), (None, None, "")])
def test_what_a_scanner_says_on_both_ways_is_read(out, err, text):
    import types
    seen = {}
    assert eng.subprocess_runner(lambda argv, **k: seen.update(k) or types.SimpleNamespace(returncode=2, stdout=out, stderr=err))(["x"], 7) == (2, text)
    assert seen == {"capture_output": True, "text": True, "errors": "replace", "timeout": 7}


@pytest.mark.parametrize("code, out, mode", [(0, " Normal \nmore", "Normal"), (0, "", ""), (0, None, ""), (0, " \n", ""), (1, "Normal", "")])
def test_the_mode_of_defender(code, out, mode):
    import types
    assert eng.powershell_mode_probe(lambda argv, **k: types.SimpleNamespace(returncode=code, stdout=out))() == mode


def test_a_threat_without_a_name_is_still_a_threat_and_nothing_is_made_up():
    both = eng.parse_scan_output(2, "found 1 threat\nfound no threats")
    assert eng.parse_scan_output(2, "found 1 threat") == ("threat", "") and both == ("unknown", "") and eng.parse_scan_output(0, None) == ("clean", "")
    assert [e._threat_detail(n) for e in (clam(FakeRun([])), yara(FakeRun([]))) for n in ("", "X")] == ["", "ClamAV names it: X.", "", "Matching YARA rules: X."]
    assert eng._BudgetedEngine._threat_detail(None, "") == "" and eng._BudgetedEngine._threat_detail(None, "X") == "The scanner names it: X."


def test_what_does_not_fit_in_one_look_is_kept_for_the_next():
    e = clam(FakeRun([(0, "")] * 3), max_scans=1)
    files = [web_event("a.exe"), web_event("b.exe")]
    e.begin(files)
    assert [e.inspect(f) for f in files] == [[], []] and e.postponed == [files[1]]
    e.begin(files)
    assert e.postponed == [] and [e.inspect(f) for f in files] == [[], []] and e.postponed == []           # a is remembered, so b has its turn
