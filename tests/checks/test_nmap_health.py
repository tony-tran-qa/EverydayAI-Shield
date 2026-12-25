"""
Tests for nmap_health.py (parsing, verdict rules, baseline diff, CSV logging and pruning) and
checks/check_nmap_health.py. Nmap itself is never run: parsed results are stubbed.
"""

import os
import subprocess
import time
import types
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest

import nmap_health as nh
from tests.support import load_check

chk = load_check("nmap_health")

TODAY = date(2026, 12, 12)

HEARTBLEED = """
  VULNERABLE:
  The Heartbleed Bug is a serious vulnerability in OpenSSL
    State: VULNERABLE
    IDs:  CVE:CVE-2014-0160
"""
SLOWLORIS = """
  VULNERABLE:
  Slowloris DOS attack
    State: LIKELY VULNERABLE
    IDs:  CVE:CVE-2007-6750
"""
CIPHERS_OLD = """
  TLSv1.0:
    ciphers:
      TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C
    warnings:
      64-bit block cipher 3DES vulnerable to SWEET32 attack
  TLSv1.2:
    ciphers:
      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A
  least strength: C
"""
CIPHERS_GOOD = """
  TLSv1.2:
    ciphers:
      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A
  TLSv1.3:
    ciphers:
      TLS_AKE_WITH_AES_128_GCM_SHA256 (ecdh_x25519) - A
  least strength: A
"""


def sev(findings):
    return sorted(x.severity for x in findings)


def info(scripts, tunnel=None):
    return {"state": "open", "service": {"tunnel": tunnel} if tunnel else {}, "scripts": scripts}


SEVERAL = """
  VULNERABLE:
  Anonymous Diffie-Hellman Key Exchange
    State: VULNERABLE
      Transport Layer Security services that use it are open to eavesdropping.
    References:
      https://www.example.com/

  Logjam
    State: LIKELY VULNERABLE
    IDs:  CVE:CVE-2015-4000  BID:74733
  NOT VULNERABLE:
  A weakness this PC does not have
    State: NOT VULNERABLE
    IDs:  CVE:CVE-2000-0001
  Remote code
    State: VULNERABLE (Exploitable)
    IDs:  CVE:CVE-2017-0143
"""


class TestParsing:
    def test_each_weakness_in_an_answer_is_named_with_its_own_title_and_number(self):
        found = [(x.severity, x.port, x.check, x.message) for x in nh.parse_state(443, "ssl-dh-params", SEVERAL)]
        assert found == [("FAIL", "443", "ssl-dh-params", "Anonymous Diffie-Hellman Key Exchange"),
                         ("WARN", "443", "ssl-dh-params", "Logjam (CVE:CVE-2015-4000  BID:74733) - LIKELY VULNERABLE (heuristic check, not confirmed)"),
                         ("FAIL", "443", "ssl-dh-params", "Remote code (CVE:CVE-2017-0143)")]

    @pytest.mark.parametrize("out, found", [
        (HEARTBLEED, [("FAIL", "The Heartbleed Bug is a serious vulnerability in OpenSSL (CVE:CVE-2014-0160)")]), ("State: VULNERABLE", [("FAIL", "x")]), ("VULNERABLE:\nState: VULNERABLE", [("FAIL", "x")]),
        ("| Title\n|_  State: vulnerable", [("FAIL", "Title")]), ("State: NOT VULNERABLE", []), ("Title\n State: UNKNOWN (unable to test)", []), ("the state is vulnerable", []), ("", []), (None, [])])
    def test_states(self, out, found):
        assert [(x.severity, x.message) for x in nh.parse_state(1, "x", out)] == found

    @pytest.mark.parametrize("out, found", [
        (CIPHERS_GOOD, []), ("", []), (None, []),
        (CIPHERS_OLD, [("WARN", "TLSv1.0 enabled (deprecated by RFC 8996)"), ("WARN", "3DES cipher suites enabled (SWEET32)")]),
        ("| SSLv2:\n|   SSLv3:\n  TLSv1.0:\n  TLSv1.1:\n", [("FAIL", "SSLv2, SSLv3 enabled"), ("WARN", "TLSv1.0 and TLSv1.1 enabled (deprecated by RFC 8996)")]),
        ("warning: SSLv3: is not here", []),
        *((f"TLS_RSA_{name} - x", [("WARN", "weak cipher suite enabled (RC4/NULL/EXPORT/DES)")]) for name in ("WITH_RC4_128_SHA", "WITH_NULL_SHA", "WITH_DES_CBC_SHA", "WITH_DES40_CBC_SHA", "EXPORT_WITH_X")),
        *((f"least strength: {grade}", [("WARN", f"weakest cipher grade {grade}")]) for grade in "DEF"), *((f"least strength: {grade}", []) for grade in "ABC")])
    def test_ciphers(self, out, found):
        assert [(x.severity, x.message) for x in nh.parse_ciphers(1, out)] == found

    @pytest.mark.parametrize("days, said", [(-1, "certificate expired on {}"), (0, "certificate expires in 0 days ({})"), (nh.CERT_WARN_DAYS, "certificate expires in %d days ({})" % nh.CERT_WARN_DAYS), (nh.CERT_WARN_DAYS + 1, None)])
    def test_the_last_day_of_a_certificate(self, days, said):
        day = (TODAY + timedelta(days=days)).isoformat()
        assert [x.message for x in nh.parse_cert(1, f"Not valid after:  {day}T15:55:55", TODAY)] == ([said.format(day)] if said else [])

    @pytest.mark.parametrize("kind, bits, warns", [("rsa", 1024, True), ("RSA", 2047, True), ("rsa", 2048, False), ("ec", 256, False)])
    def test_the_length_of_a_key(self, kind, bits, warns):
        assert [x.message for x in nh.parse_cert(1, f"Public Key type: {kind}\nPublic Key bits: {bits}", TODAY)] == ([f"RSA key only {bits} bits"] if warns else [])
        assert nh.parse_cert(1, f"Public Key type: {kind}", TODAY) == nh.parse_cert(1, None, TODAY) == []

    @pytest.mark.parametrize("out, severity, says", [("CVE-2021-1111\t9.8\turl", "FAIL", "1 CVE match(es) by service version; highest CVE-2021-1111 CVSS 9.8"), ("CVE-2021-1111\t7.0", "FAIL", "CVSS 7.0"), ("CVE-2021-1111\t6.9", "WARN", "CVSS 6.9"),
                                                     ("CVE-2021-1111 5\nCVE-2020-2222 6.1\nCVE-2021-1111 5.5", "WARN", "2 CVE match(es) by service version; highest CVE-2020-2222 CVSS 6.1")])
    def test_known_weaknesses_of_a_version(self, out, severity, says):
        one, = nh.parse_vulners(1, out)
        assert one.severity == severity and says in one.message
        assert nh.parse_vulners(1, "") == nh.parse_vulners(1, None) == []

    def test_vulscan_matches_are_only_a_hint(self):
        one, = nh.parse_vulscan(1, "cve.csv:\n[CVE-2013-0001] thing\n[CVE-2013-0001] again\n[CVE-2014-0002] other\n")
        assert one.severity == "WARN" and one.message.startswith("2 possible CVE match(es)") and nh.parse_vulscan(1, None) == []

    def test_parse_xml(self, tmp_path):
        p = tmp_path / "a.xml"
        p.write_text('<nmaprun version="7.99"><host><address addr="127.0.0.1" addrtype="ipv4"/><ports>'
                     '<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/>'
                     '<script id="ssl-cert" output="x"/></port></ports><hostscript><script id="smb-vuln" output="y"/></hostscript></host></nmaprun>', encoding="utf-8")
        d = nh.parse_xml(p)
        assert d["version"] == "7.99" and d["hosts"][0]["hostscripts"] == {"smb-vuln": "y"}
        port = d["hosts"][0]["ports"][443]
        assert port["service"]["tunnel"] == "ssl" and "ssl-cert" in port["scripts"]
        assert nh.parse_xml(tmp_path / "missing.xml") is None


class TestVerdict:
    def test_required_script_error_is_inconclusive(self):
        f = nh.analyze_port(443, info({"ssl-heartbleed": "ERROR: Script execution failed"}), TODAY)
        assert sev(f) == ["INCONCLUSIVE"]

    def test_every_answer_goes_to_the_reader_that_understands_it(self):
        f = nh.analyze_port(443, info({"ssl-cert": "Not valid after:  2026-12-01T00:00:00", "ssl-enum-ciphers": "SSLv3:\n", "vulners": "CVE-2021-1111 9.8", "vulscan": "[CVE-2013-0001]", "http-x": HEARTBLEED}), TODAY)
        assert [(x.severity, x.check) for x in f] == [("WARN", "ssl-cert"), ("FAIL", "ssl-enum-ciphers"), ("FAIL", "vulners"), ("WARN", "vulscan"), ("FAIL", "http-x")]
        assert {x.port for x in f} == {"443"}

    def test_only_script_errors_are_put_together(self):
        F = nh.Finding
        mixed = [F("INFO", "1", "a", "script error: x"), F("INFO", "2", "a", "port closed"), F("INCONCLUSIVE", "3", "a", "script error: x"), F("INFO", "4", "b", "script error: y"), F("INFO", "5", "a", "script error: z")]
        assert [(x.severity, x.port, x.check) for x in nh.merge_info_errors(mixed)] == [("INFO", "2", "a"), ("INCONCLUSIVE", "3", "a"), ("INFO", "1,5", "a"), ("INFO", "4", "b")]

    def test_advisory_script_errors_are_info_and_merged(self):
        f = []
        for p in (135, 445):
            f += nh.analyze_port(p, info({"vulscan": "ERROR: Script execution failed (use -d to debug)"}), TODAY)
        merged = nh.merge_info_errors(f)
        assert len(merged) == 1 and merged[0].severity == "INFO"
        assert nh.compute_verdict(merged) == "PASS"

    def test_tls_port_without_cipher_result_is_inconclusive(self):
        assert sev(nh.analyze_port(443, info({}, tunnel="ssl"), TODAY, expect_tls=True)) == ["INCONCLUSIVE"]
        assert nh.analyze_port(443, info({}, tunnel="ssl"), TODAY) == nh.analyze_port(443, info({}), TODAY, expect_tls=True) == []

    def test_precedence_fail_over_inconclusive_over_warn(self):
        F, I, W = (nh.Finding(s, "", "c", "m") for s in ("FAIL", "INCONCLUSIVE", "WARN"))
        assert nh.compute_verdict([W, I, F]) == "FAIL"
        assert nh.compute_verdict([W, I]) == "INCONCLUSIVE"
        assert nh.compute_verdict([W]) == "WARN"
        assert nh.compute_verdict([]) == "PASS"


class TestBaseline:
    def test_no_baseline_warns(self):
        assert nh.diff_baseline(None, ["135"], [])[0].severity == "WARN"

    def test_new_port_warns_and_closed_port_is_info(self):
        base = {"loopback": ["135", "445"], "lan": ["135"]}
        out = nh.diff_baseline(base, ["135", "9999"], ["135"])
        assert [(x.severity, x.port) for x in out] == [("WARN", "9999"), ("INFO", "445")]

    def test_newly_lan_reachable_warns(self):
        out = nh.diff_baseline({"loopback": ["135"], "lan": []}, ["135"], ["135"])
        assert [x.severity for x in out] == ["WARN"] and "LAN" in out[0].message

    def test_dynamic_ports_compare_by_process(self):
        assert nh.port_key(51568, "SmartConnect") == nh.port_key(52000, "smartconnect") == "smartconnect@dyn"
        assert nh.port_key(135, "svchost") == "135"
        base = {"loopback": ["smartconnect@dyn"], "lan": []}
        assert nh.diff_baseline(base, [nh.port_key(60000, "SmartConnect")], []) == []


class TestLogging:
    def test_csv_header_once_and_roll(self, tmp_path):
        p = tmp_path / "runs_2026.csv"
        for i in range(3):
            nh.append_csv(p, ["a", "b"], [{"a": i, "b": "=x"}], max_bytes=20)
        assert p.exists()
        assert list(tmp_path.glob("runs_2026_part*.csv")), "file should roll when it passes max_bytes"
        text = p.read_text(encoding="utf-8-sig")
        assert text.count("a,b") == 1 and "'=x" in text  # header once per file; formula-like cell neutralised

    def test_prune_keeps_newest_raw_and_respects_max_files(self, tmp_path):
        raw = tmp_path / "raw"
        raw.mkdir()
        for i in range(15):
            (raw / f"run_20260101-0000{i:02d}.zip").write_bytes(b"x")
        (tmp_path / "latest.json").write_text("{}")
        nh.prune(tmp_path, max_files=40, keep_raw=10)
        assert len(list(raw.glob("*.zip"))) == 10
        assert (raw / "run_20260101-000014.zip").exists() and not (raw / "run_20260101-000000.zip").exists()
        nh.prune(tmp_path, max_files=5, keep_raw=10)
        assert nh.count_files(tmp_path) <= 5
        assert (tmp_path / "latest.json").exists()

    def test_the_newest_raw_result_stays_even_when_there_are_too_many_files(self, tmp_path):
        (tmp_path / "raw").mkdir()
        for name in ("raw/run_1.zip", "raw/run_2.zip", "a.csv", "b.csv"):
            (tmp_path / name).write_text("x")
        assert nh.prune(tmp_path, max_files=4) == [] and nh.count_files(tmp_path) == 4
        assert nh.prune(tmp_path, max_files=1) == ["log folder holds 3 files (limit 1); only CSV/JSON files remain - review manually"]
        assert (tmp_path / "raw/run_2.zip").exists() and not (tmp_path / "raw/run_1.zip").exists()


def stub_run_scan(monkeypatch, loopback=(135, 51568), lan=(135, 139), ips=("10.0.0.4",), hosts_per_scan=1):
    """Stub Nmap: discovery returns the given ports; deep scans return TLS data for port 51568."""
    calls = []

    def host(ports):
        return {"version": "7.99", "hosts": [{"addr": "x", "ports": ports, "hostscripts": {}} for _ in range(hosts_per_scan)]}

    def fake_run_nmap(nmap, args, xml_path, timeout):
        target = args[-1]
        calls.append((target, "discovery" if "-p-" in args else "deep"))
        if "-p-" in args:
            return host({p: info({}) for p in (loopback if target == "127.0.0.1" else lan)}), ""
        res = {}
        for p in map(int, args[args.index("-p") + 1].split(",")):
            if p == 51568:
                res[p] = info({"ssl-cert": "Not valid after:  2030-01-01T00:00:00", "ssl-enum-ciphers": CIPHERS_GOOD}, "ssl")
            else:
                res[p] = info({})
        return host(res), ""

    monkeypatch.setattr(nh, "find_nmap", lambda p=None: "nmap.exe")
    monkeypatch.setattr(nh, "run_nmap", fake_run_nmap)
    monkeypatch.setattr(nh, "local_ips", lambda: list(ips))
    monkeypatch.setattr(nh, "listener_names", lambda: {135: "svchost", 139: "System", 51568: "SmartConnect"})
    monkeypatch.setattr(nh, "nmap_version", lambda n: "7.99")
    return calls


def checks_of(r):
    return {(x["severity"], x["check"]) for x in r["findings"]}


class TestRunScan:
    def test_first_run_warns_for_missing_baseline_then_passes_after_approval(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch)
        r = nh.run_scan("quick", tmp_path)
        assert r["verdict"] == "WARN" and ("WARN", "baseline") in checks_of(r)
        assert (tmp_path / "latest.json").exists() and list(tmp_path.glob("runs_*.csv")) and list(tmp_path.glob("findings_*.csv"))
        assert list((tmp_path / "raw").glob("run_*.zip")) and not (tmp_path / "scan.lock").exists()
        nh.approve_baseline(tmp_path)
        assert nh.run_scan("quick", tmp_path)["verdict"] == "PASS"

    def test_lan_only_port_is_discovered_analyzed_and_flagged_when_new(self, monkeypatch, tmp_path):
        calls = stub_run_scan(monkeypatch, lan=(135,))
        nh.run_scan("quick", tmp_path)
        nh.approve_baseline(tmp_path)
        calls = stub_run_scan(monkeypatch, lan=(135, 139))
        r = nh.run_scan("quick", tmp_path)
        assert 139 in r["lan_ports"] and 139 not in r["loopback_ports"]
        assert ("10.0.0.4", "deep") in calls, "LAN-only ports get their own service/TLS scan"
        assert r["verdict"] == "WARN" and any("139" in x["message"] and "LAN" in x["message"] for x in r["findings"])

    def test_new_port_after_baseline_warns(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch)
        nh.run_scan("quick", tmp_path)
        nh.save_json(tmp_path / "baseline.json", {"loopback": ["135"], "lan": ["135"]})
        r = nh.run_scan("quick", tmp_path)
        assert r["verdict"] == "WARN" and any("139" in x["message"] or "smartconnect@dyn" in x["message"] or "51568" in x["message"]
                                              for x in r["findings"])

    def test_too_many_open_ports_is_flagged(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch, loopback=tuple(range(1000, 1050)), lan=())
        r = nh.run_scan("quick", tmp_path)
        assert ("WARN", "port_count") in checks_of(r) and r["open_port_count"] == 50

    def test_port_cap_makes_result_inconclusive(self, monkeypatch, tmp_path):
        monkeypatch.setattr(nh, "MAX_PORTS_ANALYZED", 10)
        stub_run_scan(monkeypatch, loopback=tuple(range(1000, 1020)), lan=())
        r = nh.run_scan("quick", tmp_path)
        assert ("INCONCLUSIVE", "port_cap") in checks_of(r) and r["verdict"] == "INCONCLUSIVE"

    def test_too_many_local_ips_is_flagged_and_capped(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch, ips=tuple(f"10.0.0.{i}" for i in range(1, 7)))
        r = nh.run_scan("quick", tmp_path)
        assert ("WARN", "local_ips") in checks_of(r)
        assert len([p for p in r["phases"] if p["name"].startswith("lan_discovery_")]) == nh.MAX_LOCAL_IPS

    def test_unexpected_host_count_is_flagged(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch, hosts_per_scan=2)
        assert ("WARN", "discovery") in checks_of(nh.run_scan("quick", tmp_path))

    def test_nmap_missing_is_inconclusive(self, monkeypatch, tmp_path):
        monkeypatch.setattr(nh, "find_nmap", lambda p=None: None)
        assert nh.run_scan("quick", tmp_path)["verdict"] == "INCONCLUSIVE"

    def test_second_scan_while_locked_is_refused(self, tmp_path):
        (tmp_path / "scan.lock").write_text("1")
        with pytest.raises(nh.ScanBusy):
            nh.run_scan("quick", tmp_path)

    @pytest.mark.parametrize("minutes, busy", [(44, True), (46, False)])
    def test_a_lock_that_a_stopped_scan_left_behind_ends(self, monkeypatch, tmp_path, minutes, busy):
        stub_run_scan(monkeypatch)
        lock = tmp_path / "scan.lock"
        lock.write_text("1")
        old = time.time() - minutes * 60
        os.utime(lock, (old, old))
        assert nh.scan_running(tmp_path) is busy
        if busy:
            assert nh.acquire_lock(tmp_path) is None and lock.read_text() == "1"
        else:
            assert nh.acquire_lock(tmp_path) == lock and lock.read_text() == str(os.getpid()) and nh.scan_running(tmp_path)

    def test_what_is_new_and_what_is_gone_since_you_approved_the_list(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch, loopback=(135, 445), lan=(135,))
        nh.save_json(tmp_path / "baseline.json", {"loopback": ["135", "3389"], "lan": ["135"], "approved": "2026-01-01"})
        r = nh.run_scan("quick", tmp_path)
        assert (r["new_ports"], r["closed_ports"], r["baseline_approved"]) == (["445"], ["3389"], "2026-01-01") and r["nmap_version"] == "7.99"

    def test_when_the_ports_could_not_be_listed_nothing_is_compared(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch)
        nh.save_json(tmp_path / "baseline.json", {"loopback": ["135"], "lan": []})
        monkeypatch.setattr(nh, "run_nmap", lambda *a: (None, "timeout"))
        r = nh.run_scan("quick", tmp_path)
        assert r["verdict"] == "INCONCLUSIVE" and r["closed_ports"] == r["new_ports"] == [] and [p["name"] for p in r["phases"]] == ["discovery"]

    def test_one_address_that_does_not_answer_spoils_only_its_own_part(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch, ips=("10.0.0.4", "10.0.0.5"))
        real = nh.run_nmap
        monkeypatch.setattr(nh, "run_nmap", lambda nmap, args, xml, limit: (None, "timeout") if args[-1] == "10.0.0.4" else real(nmap, args, xml, limit))
        r = nh.run_scan("quick", tmp_path)
        assert r["lan_ports"] == [135, 139] and [x["check"] for x in r["findings"] if x["severity"] == "INCONCLUSIVE"] == ["lan_discovery_10.0.0.4"]

    def test_a_pc_without_a_network_says_so(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch, loopback=(), ips=())
        r = nh.run_scan("quick", tmp_path)
        assert [x["message"] for x in r["findings"] if x["severity"] == "INFO"] == ["no LAN address found; LAN exposure not checked", "no open TCP ports found on this PC"]
        stub_run_scan(monkeypatch)
        assert not [x for x in nh.run_scan("quick", tmp_path)["findings"] if x["severity"] == "INFO"]

    def test_only_open_ports_are_judged_and_answers_about_the_whole_pc_count(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch, loopback=(135,), lan=())
        real = nh.run_nmap

        def answer(nmap, args, xml, limit):
            if "-p-" in args:
                return real(nmap, args, xml, limit)
            ports = {1: {**info({"http-x": HEARTBLEED}), "state": "closed"}, 2: info({"http-y": HEARTBLEED})}
            return {"hosts": [{"ports": ports, "hostscripts": {"smb-vuln": SLOWLORIS}}]}, ""
        monkeypatch.setattr(nh, "run_nmap", answer)
        found = lambda mode: sorted((x["port"], x["check"]) for x in nh.run_scan(mode, tmp_path, vulscan_path=str(tmp_path / "none"))["findings"] if x["check"] != "baseline")
        assert found("quick") == [("2", "http-y")] and found("full") == [("2", "http-y"), ("2", "http-y"), ("host", "smb-vuln")]

    @pytest.mark.parametrize("year, says", [(-2, True), (-1, False)])
    def test_an_old_list_of_weaknesses_is_said_in_the_full_scan(self, monkeypatch, tmp_path, year, says):
        stub_run_scan(monkeypatch)
        script = tmp_path / "vulscan.nse"
        script.write_text("")
        (tmp_path / "cve.csv").write_text(f"CVE-2001-0001;x\nCVE-{datetime.now().year + year}-0002;y\n")
        asked, real = [], nh.run_nmap
        monkeypatch.setattr(nh, "run_nmap", lambda nmap, args, xml, limit: asked.append(args) or real(nmap, args, xml, limit))
        stale = lambda mode: [x["message"] for x in nh.run_scan(mode, tmp_path / "log", vulscan_path=str(script))["findings"] if x["check"] == "vulscan"]
        assert bool(stale("full")) is says and stale("quick") == []
        assert any(f"{script},vulners,vuln and safe" in args for args in asked)

    def test_the_folder_of_the_log(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch)
        monkeypatch.setenv("NMAP_HEALTH_LOG_DIR", str(tmp_path / "env"))
        assert nh.run_scan()["log_dir"] == str(tmp_path / "env") and nh.run_scan(log_dir=tmp_path / "given")["log_dir"] == str(tmp_path / "given")

    def test_two_answers_for_one_address_are_odd_and_one_is_not(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch)
        assert ("WARN", "discovery") not in checks_of(nh.run_scan("quick", tmp_path))

    def test_full_mode_runs_vuln_phase_on_each_target(self, monkeypatch, tmp_path):
        stub_run_scan(monkeypatch)
        r = nh.run_scan("full", tmp_path)
        names = [p["name"] for p in r["phases"]]
        assert "vuln_loopback" in names and "vuln_10.0.0.4" in names

class TestShieldCheck:
    CFG = {"checks": {"nmap_health": {"severity": "HIGH", "min_interval_hours": 24, "log_dir": "X"}}}

    def latest(self, verdict, hours_old=1):
        return {"verdict": verdict, "counts": {"FAIL": int(verdict == "FAIL"), "WARN": int(verdict == "WARN"), "INCONCLUSIVE": 0},
                "started": (datetime.now() - timedelta(hours=hours_old)).isoformat(timespec="seconds"),
                "finished": "2026-12-12 14:00", "mode": "quick",
                "findings": [{"severity": verdict, "port": "1", "check": "c", "message": "m"}] if verdict != "PASS" else []}

    @pytest.fixture(autouse=True)
    def no_real_scans(self, monkeypatch):
        self.started = []
        monkeypatch.setattr(nh, "start_background", lambda mode, d: self.started.append(mode))
        monkeypatch.setattr(nh, "scan_running", lambda d: False)
        monkeypatch.setattr(nh, "find_nmap", lambda: "nmap.exe")

    def test_without_nmap_it_is_optional(self, monkeypatch):
        """A PC of somebody else: no warning about a program that he never had, and nothing is started."""
        monkeypatch.setattr(nh, "read_latest", lambda d: None)
        monkeypatch.setattr(nh, "find_nmap", lambda: None)
        r = chk.run(self.CFG)
        assert r.status == "SKIP" and "not installed" in r.message and self.started == []
        monkeypatch.setattr(nh, "read_latest", lambda d: self.latest("WARN"))
        assert chk.run(self.CFG).status == "WARN"                                  # a result that is there is shown

    @pytest.mark.parametrize("verdict,status", [("PASS", "PASS"), ("WARN", "WARN"), ("FAIL", "FAIL"), ("INCONCLUSIVE", "WARN")])
    def test_verdict_maps_to_status_without_rescanning_when_fresh(self, monkeypatch, verdict, status):
        monkeypatch.setattr(nh, "read_latest", lambda d: self.latest(verdict))
        r = chk.run(self.CFG)
        assert r.status == status and self.started == []
        assert r.message.endswith(f"({int(verdict == 'FAIL')} fail, {int(verdict == 'WARN')} warn, 0 inconclusive)") and bool(r.remediation) is (verdict != "PASS")

    def test_notes_are_left_out_of_the_card(self, monkeypatch):
        old = self.latest("WARN")
        old["findings"].append({"severity": "INFO", "port": "9", "check": "c", "message": "only a note"})
        monkeypatch.setattr(nh, "read_latest", lambda d: old)
        details = chk.run(self.CFG).details
        assert "[WARN] port 1 c: m" in details and not any("only a note" in d for d in details)

    @pytest.mark.parametrize("hours, starts", [(23.9, False), (24.1, True)])
    def test_when_a_new_scan_is_due(self, monkeypatch, hours, starts):
        monkeypatch.setattr(nh, "read_latest", lambda d: self.latest("PASS", hours_old=hours))
        details = chk.run(self.CFG).details
        assert bool(self.started) is starts and any("new background scan was started" in d for d in details) is starts

    def test_a_result_without_a_readable_time_is_due(self, monkeypatch):
        monkeypatch.setattr(nh, "read_latest", lambda d: {**self.latest("PASS"), "started": "?"})
        assert chk.run(self.CFG).details[0] == "Last scan: 2026-12-12 14:00" and self.started == ["quick"]

    def test_no_second_scan_while_one_is_running(self, monkeypatch):
        monkeypatch.setattr(nh, "read_latest", lambda d: None)
        monkeypatch.setattr(nh, "scan_running", lambda d: True)
        assert "already running" in chk.run(self.CFG).message and self.started == []

    def test_a_scan_that_cannot_be_started_is_an_error(self, monkeypatch):
        monkeypatch.setattr(nh, "read_latest", lambda d: None)
        monkeypatch.setattr(nh, "start_background", lambda mode, d: 1 / 0)
        assert chk.run(self.CFG).status == "ERROR"

    def test_stale_result_starts_background_scan_and_reports_old_result(self, monkeypatch):
        monkeypatch.setattr(nh, "read_latest", lambda d: self.latest("PASS", hours_old=30))
        r = chk.run(self.CFG)
        assert self.started == ["quick"] and r.status == "PASS"

    def test_no_result_yet_warns_and_starts_scan(self, monkeypatch):
        monkeypatch.setattr(nh, "read_latest", lambda d: None)
        r = chk.run(self.CFG)
        assert r.status == "WARN" and self.started == ["quick"] and "first scan started in the background" in r.message

    def test_auto_scan_off_never_starts(self, monkeypatch):
        monkeypatch.setattr(nh, "read_latest", lambda d: None)
        cfg = {"checks": {"nmap_health": {"auto_scan": False, "log_dir": "X"}}}
        r = chk.run(cfg)
        assert r.status == "SKIP" and "no scan has run yet" in r.message and self.started == []


class TestNewPorts:
    """A new port: explained when it is a known part of Windows, else one decision on the card."""

    @pytest.fixture
    def folder(self, tmp_path, monkeypatch):
        monkeypatch.setattr(nh, "scan_running", lambda d: False)
        self.genuine = ["spoolsv.exe"]
        monkeypatch.setattr(chk.port_owner, "Owners", lambda: types.SimpleNamespace(genuine_service=lambda name: name in self.genuine))
        nh.save_json(tmp_path / "baseline.json", {"approved": "x", "loopback": ["135"], "lan": ["135"]})
        return tmp_path

    def cfg(self, folder):
        return {"checks": {"nmap_health": {"log_dir": str(folder), "min_interval_hours": 24}}}

    def latest(self, folder, loopback, lan, extra=()):
        found = [*nh.diff_baseline(nh.load_json(folder / "baseline.json"), loopback, lan), *extra]
        counts = {k: sum(x.severity == k for x in found) for k in ("FAIL", "WARN", "INCONCLUSIVE")}
        nh.save_json(folder / "latest.json", {"verdict": nh.compute_verdict(found), "counts": counts, "started": datetime.now().isoformat(timespec="seconds"), "finished": "2026-12-24 14:08", "mode": "full",
                                              "loopback_keys": loopback, "lan_keys": lan, "findings": [vars(x) for x in found]})

    def test_the_print_spooler_of_windows_is_explained(self, folder):
        self.latest(folder, ["135", "spoolsv@dyn"], ["135", "spoolsv@dyn"])
        r = chk.run(self.cfg(folder))
        assert r.status == "PASS" and "0 warn" in r.message and any(d.startswith("[ok] port spoolsv@dyn: the print spooler") for d in r.details) and chk.review_label() == ""
        self.genuine.clear()                                                              # not the genuine program: a new port as any other
        r = chk.run(self.cfg(folder))
        assert r.status == "WARN" and "1 warn" in r.message and chk.review_label() == "Check and accept..."

    def test_a_new_port_is_accepted_with_a_reason_and_the_card_clears_without_a_new_scan(self, folder):
        self.latest(folder, ["135", "tool@dyn", "8080"], ["135", "tool@dyn"])
        r = chk.run(self.cfg(folder))
        assert r.status == "WARN" and "2 warn" in r.message and "Check and accept" in r.remediation and "--approve-baseline" not in r.remediation
        port, tool = chk.review_items(self.cfg(folder))
        assert port.title == "New: port 8080 is open" and dict(port.facts)["Reachable"] == "only from this PC"
        assert tool.title == "New: tool waits for connections" and dict(tool.facts)["Reachable"].startswith("from other devices")
        with pytest.raises(chk.review.ReviewError, match="reason"):
            chk.review_accept(self.cfg(folder), tool, " ")
        assert chk.review_accept(self.cfg(folder), tool, "my  tool") and not chk.review_accept(self.cfg(folder), tool, "again")
        r = chk.run(self.cfg(folder))
        assert r.status == "WARN" and "1 warn" in r.message and [i.key for i in chk.review_items(self.cfg(folder))] == ["8080"]
        assert chk.review_accept(self.cfg(folder), port, "x") and chk.run(self.cfg(folder)).status == "PASS"
        base = nh.load_json(folder / "baseline.json")
        assert base["loopback"] == ["135", "8080", "tool@dyn"] and base["lan"] == ["135", "tool@dyn"] and base["accepted"][0]["reason"] == "my tool" and base["approved"] == "x"

    def test_a_port_that_became_reachable_is_another_decision(self, folder):
        nh.save_json(folder / "baseline.json", {"loopback": ["135", "8080"], "lan": ["135"]})
        self.latest(folder, ["135", "8080"], ["135", "8080"])
        assert chk.run(self.cfg(folder)).status == "WARN"
        item, = chk.review_items(self.cfg(folder))
        assert "reachable from the LAN" in item.text and chk.review_accept(self.cfg(folder), item, "x") and chk.run(self.cfg(folder)).status == "PASS"

    def test_accepting_a_port_does_not_hide_anything_else(self, folder):
        self.latest(folder, ["135", "spoolsv@dyn"], ["135"], [nh.Finding("WARN", "443", "ssl-cert", "weak"), nh.Finding("FAIL", "443", "ssl-heartbleed", "bad")])
        r = chk.run(self.cfg(folder))
        assert r.status == "FAIL" and "1 fail, 1 warn" in r.message and chk.review_items(self.cfg(folder)) == []
        self.latest(folder, ["135", "spoolsv@dyn"], ["135"], [nh.Finding("WARN", "443", "ssl-cert", "weak")])
        assert chk.run(self.cfg(folder)).status == "WARN"
        self.latest(folder, ["135", "spoolsv@dyn"], ["135"], [nh.Finding("INCONCLUSIVE", "443", "ssl-cert", "no answer")])
        assert "INCONCLUSIVE" in chk.run(self.cfg(folder)).message

    def test_without_an_approved_list_the_whole_list_is_approved_first(self, folder):
        (folder / "baseline.json").unlink()
        self.latest(folder, ["135", "8080"], ["135"])
        r = chk.run(self.cfg(folder))
        assert r.status == "WARN" and "--approve-baseline" in r.remediation and chk.review_label() == "" and chk.review_items(self.cfg(folder)) == [] and nh.accept_port(folder, "8080", "x") is False
        assert chk.review_items({"checks": {"nmap_health": {"log_dir": str(folder / "none")}}}) == []

    def test_when_the_list_cannot_be_written_that_is_said(self, folder, monkeypatch):
        self.latest(folder, ["135", "8080"], ["135"])
        item, = chk.review_items(self.cfg(folder))
        monkeypatch.setattr(nh, "save_json", lambda *a: (_ for _ in ()).throw(PermissionError()))
        with pytest.raises(chk.review.ReviewError, match="PermissionError"):
            chk.review_accept(self.cfg(folder), item, "x")


# --- Asking the PC, and the command line -------------------------------------

def answers(monkeypatch, out="", **what):
    """The programs that are started give this answer."""
    asked = []

    def run(args, **k):
        asked.append((args, k))
        if "error" in what:
            raise what["error"]
        return types.SimpleNamespace(stdout=out, stderr="", returncode=0)
    monkeypatch.setattr("process_utils.run_program", run)
    return asked


class TestAskingThePC:
    def test_where_nmap_is(self, monkeypatch, tmp_path):
        given, usual = tmp_path / "a.exe", tmp_path / "b.exe"
        usual.write_text("")
        monkeypatch.setattr(nh, "NMAP_CANDIDATES", [str(usual)])
        assert nh.find_nmap() == nh.find_nmap(str(given)) == str(usual)
        given.write_text("")
        assert nh.find_nmap(str(given)) == str(given)
        monkeypatch.setattr(nh, "NMAP_CANDIDATES", ["", str(tmp_path)])
        monkeypatch.setattr(nh.shutil, "which", lambda name: f"found:{name}")
        assert nh.find_nmap() == "found:nmap"

    def test_one_scan(self, monkeypatch, tmp_path):
        xml = tmp_path / "x.xml"
        xml.write_text("<nmaprun version='1'/>")
        asked = answers(monkeypatch)
        assert nh.run_nmap("nmap.exe", ["-sT", "127.0.0.1"], xml, 7) == ({"version": "1", "hosts": []}, "")
        assert asked[0][0] == ["nmap.exe", "-sT", "127.0.0.1", "-oX", str(xml)] and asked[0][1]["timeout"] == 7
        answers(monkeypatch, error=subprocess.TimeoutExpired("nmap", 7))
        assert nh.run_nmap("nmap.exe", [], xml, 7) == (None, "timed out after 7s")
        answers(monkeypatch, error=OSError("no such program"))
        assert nh.run_nmap("nmap.exe", [], xml, 7) == (None, "no such program")

    @pytest.mark.parametrize("out, version", [("\nNmap version 7.99 ( https://nmap.org )", "7.99"), ("something else", "")])
    def test_the_version(self, monkeypatch, out, version):
        answers(monkeypatch, out)
        assert nh.nmap_version("nmap.exe") == version
        answers(monkeypatch, error=OSError())
        assert nh.nmap_version("nmap.exe") == ""

    @pytest.mark.parametrize("out, names", [('[{"port":135,"name":"svchost"},{"port":5,"name":null}]', {135: "svchost", 5: ""}), ('{"port":135,"name":"svchost"}', {135: "svchost"}), ("", {}), ("no JSON", {}), ('[{"name":"x"}]', {})])
    def test_which_program_waits_on_a_port(self, monkeypatch, out, names):
        answers(monkeypatch, out)
        assert nh.listener_names() == names
        answers(monkeypatch, error=OSError())
        assert nh.listener_names() == {}

    def test_the_addresses_of_this_pc(self, monkeypatch):
        host = [(0, 0, 0, "", (ip, 0)) for ip in ("127.0.1.1", "10.0.0.5", "169.254.3.3", "10.0.0.4", "10.0.0.5")]
        monkeypatch.setattr(nh.socket, "getaddrinfo", lambda *a: host)
        monkeypatch.setattr(nh, "lan_ip", lambda: "10.0.0.4")
        assert nh.local_ips() == ["10.0.0.4", "10.0.0.5"]
        monkeypatch.setattr(nh, "lan_ip", lambda: None)
        assert nh.local_ips() == ["10.0.0.5", "10.0.0.4"]
        monkeypatch.setattr(nh.socket, "getaddrinfo", lambda *a: (_ for _ in ()).throw(OSError()))
        assert nh.local_ips() == []

    @pytest.mark.parametrize("ip, found", [("10.0.0.4", "10.0.0.4"), ("127.0.0.1", None), (None, None)])
    def test_the_address_to_the_network(self, monkeypatch, ip, found):
        done = []

        def connect(_where):
            if ip is None:
                raise OSError("no network")
        monkeypatch.setattr(nh.socket, "socket", lambda *a: types.SimpleNamespace(connect=connect, getsockname=lambda: (ip, 5), close=lambda: done.append("closed")))
        assert nh.lan_ip() == found and done == ["closed"]

    @pytest.mark.parametrize("program, base_has_python, chosen", [("C:/py/Python.exe", True, "C:/py/Python.exe"), ("C:/Shield.exe", True, "base"), ("C:/Shield.exe", False, "path")])
    def test_which_python_runs_the_scan_in_the_background(self, monkeypatch, tmp_path, program, base_has_python, chosen):
        monkeypatch.setattr(nh.sys, "executable", program)
        monkeypatch.setattr(nh.sys, "base_prefix", str(tmp_path))
        monkeypatch.setattr(nh.shutil, "which", lambda name: "path")
        if base_has_python:
            (tmp_path / "python.exe").write_text("")
        assert Path(nh._python_exe()) == Path({"base": str(tmp_path / "python.exe")}.get(chosen, chosen))

    def test_the_scan_in_the_background(self, monkeypatch):
        started = []
        monkeypatch.setattr(nh, "popen_hidden", lambda args, **k: started.append((args, k)))
        nh.start_background("full", "L")
        args, how = started[0]
        assert args[1:] == [str(Path(nh.__file__).resolve()), "--mode", "full", "--log-dir", "L", "--quiet"] and how["stdout"] == how["stderr"] == how["stdin"] == subprocess.DEVNULL


class TestCommandLine:
    RESULT = {"verdict": "WARN", "counts": {"FAIL": 0, "WARN": 1, "INCONCLUSIVE": 0}, "mode": "quick", "finished": "F", "log_dir": "L", "notes": ["n1"], "run_id": "R", "loopback_keys": ["135"], "lan_keys": [],
              "findings": [{"severity": "INFO", "port": "", "check": "a", "message": "note"}, {"severity": "WARN", "port": "", "check": "b", "message": "m"}, {"severity": "WARN", "port": "5", "check": "c", "message": "k"}]}

    def test_the_report_names_the_findings_first(self):
        assert nh.report(self.RESULT).splitlines() == ["NMAP HEALTH VERDICT: WARN | 0 fail, 1 warn, 0 inconclusive | mode quick | F | log L", "  [WARN] port - b: m", "  [WARN] port 5 c: k", "  [info] a: note", "  [note] n1"]

    def test_before_the_first_scan(self, tmp_path, capsys):
        assert nh.main(["--approve-baseline", "--log-dir", str(tmp_path)]) == 5 and "run a scan first" in capsys.readouterr().out
        assert nh.main(["--show-latest", "--log-dir", str(tmp_path)]) == 5 and "No scan has been run yet" in capsys.readouterr().out
        nh.save_json(tmp_path / "latest.json", {"run_id": "R"})
        assert nh.approve_baseline(tmp_path) is None

    def test_the_last_scan_is_shown_and_approved(self, tmp_path, capsys, monkeypatch):
        nh.save_json(tmp_path / "latest.json", self.RESULT)
        monkeypatch.setenv("NMAP_HEALTH_LOG_DIR", str(tmp_path))
        assert nh.main(["--show-latest"]) == 1 and "[WARN] port 5 c: k" in capsys.readouterr().out
        assert nh.main(["--approve-baseline"]) == 0 and capsys.readouterr().out == "Baseline approved from run R: loopback ['135'] | lan []\n"
        kept = nh.load_json(tmp_path / "baseline.json")
        assert (kept["from_run"], kept["loopback"], kept["lan"]) == ("R", ["135"], [])

    @pytest.mark.parametrize("verdict, code", [("PASS", 0), ("WARN", 1), ("FAIL", 2), ("INCONCLUSIVE", 3)])
    def test_a_scan_ends_with_its_verdict(self, monkeypatch, tmp_path, capsys, verdict, code):
        asked = []
        monkeypatch.setattr(nh, "run_scan", lambda *a, **k: asked.append((a, k)) or {**self.RESULT, "verdict": verdict})
        assert nh.main(["--mode", "full", "--log-dir", str(tmp_path), "--nmap", "N", "--vulscan", "V", "--quiet"]) == code
        assert asked == [(("full", tmp_path, "N", "V"), {"quiet": True})] and verdict in capsys.readouterr().out

    def test_a_scan_while_another_one_runs(self, monkeypatch, tmp_path, capsys):
        (tmp_path / "scan.lock").write_text("1")
        assert nh.main(["--log-dir", str(tmp_path)]) == 4 and "Scan not started" in capsys.readouterr().out
