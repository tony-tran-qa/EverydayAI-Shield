"""
Tests for nmap_health.py (parsing, verdict rules, baseline diff, CSV logging and pruning) and
checks/check_nmap_health.py. Nmap itself is never run: parsed results are stubbed.
"""

import importlib.util
import sys
import types
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import nmap_health as nh  # noqa: E402

_spec = importlib.util.spec_from_file_location("check_nmap_health", ROOT / "checks" / "check_nmap_health.py")
chk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(chk)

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


class TestParsing:
    def test_heartbleed_vulnerable_is_fail(self):
        f = nh.parse_state(443, "ssl-heartbleed", HEARTBLEED)
        assert [x.severity for x in f] == ["FAIL"]
        assert "CVE-2014-0160" in f[0].message

    def test_likely_vulnerable_is_warn_not_fail(self):
        f = nh.parse_state(80, "http-slowloris-check", SLOWLORIS)
        assert [x.severity for x in f] == ["WARN"]

    def test_not_vulnerable_state_is_ignored(self):
        assert nh.parse_state(1, "x", "State: NOT VULNERABLE") == []

    def test_old_tls_and_3des_warn_good_tls_clean(self):
        msgs = [x.message for x in nh.parse_ciphers(1, CIPHERS_OLD)]
        assert any("TLSv1.0" in m for m in msgs) and any("3DES" in m for m in msgs)
        assert nh.parse_ciphers(1, CIPHERS_GOOD) == []

    def test_sslv3_is_fail(self):
        assert nh.parse_ciphers(1, "  SSLv3:\n    ciphers:\n      x - A\n")[0].severity == "FAIL"

    def test_cert_expiring_and_expired_and_fine(self):
        soon = "Not valid after:  2027-01-11T15:55:55"
        assert "30 days" in nh.parse_cert(1, soon, TODAY)[0].message
        assert "expired" in nh.parse_cert(1, "Not valid after:  2026-12-01T00:00:00", TODAY)[0].message
        assert nh.parse_cert(1, "Not valid after:  2030-01-01T00:00:00", TODAY) == []

    def test_vulners_severity_by_cvss(self):
        assert nh.parse_vulners(1, "CVE-2021-1111\t9.8\turl")[0].severity == "FAIL"
        assert nh.parse_vulners(1, "CVE-2021-1111\t5.0\turl")[0].severity == "WARN"
        assert nh.parse_vulners(1, "") == []

    def test_vulscan_matches_warn(self):
        assert nh.parse_vulscan(1, "cve.csv:\n[CVE-2013-0001] thing\n")[0].severity == "WARN"

    def test_parse_xml(self, tmp_path):
        p = tmp_path / "a.xml"
        p.write_text('<nmaprun version="7.99"><host><address addr="127.0.0.1" addrtype="ipv4"/><ports>'
                     '<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/>'
                     '<script id="ssl-cert" output="x"/></port></ports></host></nmaprun>', encoding="utf-8")
        d = nh.parse_xml(p)
        assert d["version"] == "7.99"
        port = d["hosts"][0]["ports"][443]
        assert port["service"]["tunnel"] == "ssl" and "ssl-cert" in port["scripts"]
        assert nh.parse_xml(tmp_path / "missing.xml") is None


class TestVerdict:
    def test_required_script_error_is_inconclusive(self):
        f = nh.analyze_port(443, info({"ssl-heartbleed": "ERROR: Script execution failed"}), TODAY)
        assert sev(f) == ["INCONCLUSIVE"]

    def test_advisory_script_errors_are_info_and_merged(self):
        f = []
        for p in (135, 445):
            f += nh.analyze_port(p, info({"vulscan": "ERROR: Script execution failed (use -d to debug)"}), TODAY)
        merged = nh.merge_info_errors(f)
        assert len(merged) == 1 and merged[0].severity == "INFO"
        assert nh.compute_verdict(merged) == "PASS"

    def test_tls_port_without_cipher_result_is_inconclusive(self):
        f = nh.analyze_port(443, info({}, tunnel="ssl"), TODAY, expect_tls=True)
        assert sev(f) == ["INCONCLUSIVE"]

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

    def test_full_mode_runs_vuln_phase_on_each_target(self, monkeypatch, tmp_path):
        calls = stub_run_scan(monkeypatch)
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

    @pytest.mark.parametrize("verdict,status", [("PASS", "PASS"), ("WARN", "WARN"), ("FAIL", "FAIL"), ("INCONCLUSIVE", "WARN")])
    def test_verdict_maps_to_status_without_rescanning_when_fresh(self, monkeypatch, verdict, status):
        monkeypatch.setattr(nh, "read_latest", lambda d: self.latest(verdict))
        r = chk.run(self.CFG)
        assert r.status == status and self.started == []

    def test_stale_result_starts_background_scan_and_reports_old_result(self, monkeypatch):
        monkeypatch.setattr(nh, "read_latest", lambda d: self.latest("PASS", hours_old=30))
        r = chk.run(self.CFG)
        assert self.started == ["quick"] and r.status == "PASS"

    def test_no_result_yet_warns_and_starts_scan(self, monkeypatch):
        monkeypatch.setattr(nh, "read_latest", lambda d: None)
        r = chk.run(self.CFG)
        assert r.status == "WARN" and self.started == ["quick"]

    def test_auto_scan_off_never_starts(self, monkeypatch):
        monkeypatch.setattr(nh, "read_latest", lambda d: None)
        cfg = {"checks": {"nmap_health": {"auto_scan": False, "log_dir": "X"}}}
        chk.run(cfg)
        assert self.started == []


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
