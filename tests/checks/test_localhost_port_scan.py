"""
Tests for checks/check_localhost_port_scan.py - netstat parsing, tunnel / all-interface
detection, Windows system-process allowances. netstat and tasklist are stubbed.
"""

import types

import pytest
from tests.support import load_check


lp = load_check("localhost_port_scan")

CONFIG = {"checks": {"localhost_port_scan": {"enabled": True, "severity": "HIGH"}}, "known_safe_ports": []}


def listener(port, pid="100", all_interfaces=False):
    addr = f"{'0.0.0.0' if all_interfaces else '127.0.0.1'}:{port}"
    return {"port": port, "pid": pid, "all_interfaces": all_interfaces, "addr": addr}


UNDER = lp.origins.under


def run_with(monkeypatch, listeners, procs=None, config=CONFIG, judged=None):
    """procs maps pid -> process name; unknown pids get 'unknown'."""
    procs = procs or {}
    monkeypatch.setattr(lp, "get_listening_ports", lambda: listeners)
    monkeypatch.setattr(lp, "process_names", lambda: procs)
    if lp.origins.under is UNDER:
        monkeypatch.setattr(lp.origins, "under", lambda _paths: {})
    monkeypatch.setattr(lp.port_owner, "Owners", lambda: types.SimpleNamespace(judge=lambda name, pid: (judged or {}).get(pid, ("ok", "")), file=lambda pid: f"C:\\{pid}.exe"))
    return lp.run(config)


class TestFindings:
    def test_clean_machine_passes(self, monkeypatch):
        r = run_with(monkeypatch, [listener(3000), listener(8080)])
        assert r.status == "PASS" and "2 listeners" in r.message

    @pytest.mark.parametrize("port", [4040, 4041])
    def test_ngrok_ports_fail(self, monkeypatch, port):
        r = run_with(monkeypatch, [listener(port)])
        assert r.status == "FAIL" and "ngrok" in r.remediation

    def test_ngrok_process_on_any_port_fails(self, monkeypatch):
        r = run_with(monkeypatch, [listener(9999, pid="7")], procs={"7": "ngrok.exe"})
        assert r.status == "FAIL"

    def test_unknown_service_on_all_interfaces_fails(self, monkeypatch):
        r = run_with(monkeypatch, [listener(9999, all_interfaces=True)], procs={"100": "evil.exe"})
        assert r.status == "FAIL"

    def test_dual_stack_listener_counted_once(self, monkeypatch):
        v4 = listener(9999, pid="55", all_interfaces=True)
        v6 = dict(v4, addr="[::]:9999")
        r = run_with(monkeypatch, [v4, v6], procs={"55": "evil.exe"})
        assert r.status == "FAIL" and "1 suspicious" in r.message
        assert len([d for d in r.details if d.startswith("Port 9999")]) == 1

    def test_dual_stack_keeps_exposed_flag_from_either_binding(self, monkeypatch):
        loopback = listener(9999, pid="55", all_interfaces=False)
        exposed = listener(9999, pid="55", all_interfaces=True)
        assert run_with(monkeypatch, [loopback, exposed], procs={"55": "x.exe"}).status == "FAIL"

    def test_same_port_different_pids_both_evaluated(self, monkeypatch):
        r = run_with(monkeypatch, [listener(9999, pid="1", all_interfaces=True), listener(9999, pid="2", all_interfaces=True)],
                     procs={"1": "a.exe", "2": "b.exe"})
        assert "2 suspicious" in r.message

    def test_fail_details_explain_why(self, monkeypatch):
        r = run_with(monkeypatch, [listener(9999, all_interfaces=True)], procs={"100": "evil.exe"})
        assert any(d.startswith("[!]") and "9999" in d and "0.0.0.0" in d for d in r.details)

    def test_warn_details_explain_why(self, monkeypatch):
        r = run_with(monkeypatch, [listener(8888)], procs={"100": "python.exe"})
        assert r.status == "WARN" and any(d.startswith("[~]") and "8888" in d for d in r.details)

    def test_all_interfaces_on_safe_port_ok(self, monkeypatch):
        assert run_with(monkeypatch, [listener(3000, all_interfaces=True)]).status == "PASS"

    def test_all_interfaces_on_low_port_not_flagged(self, monkeypatch):
        assert run_with(monkeypatch, [listener(1000, all_interfaces=True)]).status == "PASS"

    def test_windows_system_process_on_all_interfaces_ok(self, monkeypatch):
        r = run_with(monkeypatch, [listener(49700, pid="9", all_interfaces=True)], procs={"9": "svchost.exe"})
        assert r.status == "PASS"

    @pytest.mark.parametrize("answer, words", [(("wrong", "C:\\Users\\x\\svchost.exe"), "runs from C:\\Users\\x\\svchost.exe"), (("no service", ""), "is not one")])
    def test_the_name_of_a_windows_program_is_not_enough(self, monkeypatch, answer, words):
        two = [listener(49700, pid="9"), listener(135, pid="9"), listener(445, pid="4")]
        r = run_with(monkeypatch, two, procs={"9": "svchost.exe", "4": "System"}, judged={"9": answer, "4": ("wrong", "x")})
        assert r.status == "FAIL" and "1 suspicious" in r.message and any(words in d and "svchost.exe (PID 9, port 49700)" in d for d in r.details)      # once per program; System has no file

    def test_a_program_whose_file_is_hidden_is_no_finding(self, monkeypatch):
        assert run_with(monkeypatch, [listener(49700, pid="9")], procs={"9": "wininit.exe"}, judged={"9": ("unknown", "")}).status == "PASS"

    def test_a_name_that_only_contains_a_windows_name_is_not_trusted(self, monkeypatch):
        assert run_with(monkeypatch, [listener(49700, pid="9", all_interfaces=True)], procs={"9": "mysvchost.exe"}).status == "FAIL"

    def test_ai_tool_port_warns(self, monkeypatch):
        r = run_with(monkeypatch, [listener(8888)], procs={"100": "python.exe"})
        assert r.status == "WARN"

    def test_ephemeral_listener_from_unknown_process_warns(self, monkeypatch):
        r = run_with(monkeypatch, [listener(55555)], procs={"100": "mystery.exe"})
        assert r.status == "WARN"

    def test_ephemeral_listener_from_system_process_ok(self, monkeypatch):
        r = run_with(monkeypatch, [listener(55555)], procs={"100": "lsass.exe"})
        assert r.status == "PASS"

    def test_config_known_safe_ports_respected(self, monkeypatch):
        cfg = dict(CONFIG, known_safe_ports=[9999])
        r = run_with(monkeypatch, [listener(9999, all_interfaces=True)], procs={"100": "app.exe"}, config=cfg)
        assert r.status == "PASS"

    def test_enumeration_error_reported(self, monkeypatch):
        r = run_with(monkeypatch, [{"error": "netstat failed"}])
        assert r.status == "ERROR" and "netstat failed" in r.details[0]

    def test_fail_beats_warn(self, monkeypatch):
        r = run_with(monkeypatch, [listener(8888), listener(4040)])
        assert r.status == "FAIL"


NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1032
  TCP    127.0.0.1:5173         0.0.0.0:0              LISTENING       4488
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    [::1]:11434            [::]:0                 LISTENING       9001
  TCP    192.168.1.5:139        0.0.0.0:0              LISTENING       4
  TCP    127.0.0.1:50000        127.0.0.1:5173         ESTABLISHED     4488
  UDP    0.0.0.0:5353           *:*                                    1700
"""


class TestNetstatParsing:
    def _run(self, monkeypatch, stdout):
        class R:
            pass

        r = R()
        r.stdout, r.returncode = stdout, 0
        monkeypatch.setattr("process_utils.run_program", lambda *a, **k: r)
        return lp.get_listening_ports()

    def test_parses_localhost_and_wildcard_listeners(self, monkeypatch):
        ports = {l["port"]: l for l in self._run(monkeypatch, NETSTAT)}
        assert set(ports) == {135, 5173, 445, 11434}

    def test_flags_all_interface_bindings(self, monkeypatch):
        ports = {l["port"]: l for l in self._run(monkeypatch, NETSTAT)}
        assert ports[135]["all_interfaces"] and ports[445]["all_interfaces"]
        assert not ports[5173]["all_interfaces"] and not ports[11434]["all_interfaces"]

    def test_ignores_non_listening_and_lan_addresses(self, monkeypatch):
        ports = {l["port"] for l in self._run(monkeypatch, NETSTAT)}
        assert 139 not in ports and 50000 not in ports and 5353 not in ports

    def test_pid_captured(self, monkeypatch):
        ports = {l["port"]: l for l in self._run(monkeypatch, NETSTAT)}
        assert ports[5173]["pid"] == "4488"

    def test_failure_returns_error_entry(self, monkeypatch):
        def boom(*a, **k):
            raise OSError("no netstat")

        monkeypatch.setattr("process_utils.run_program", boom)
        assert "error" in lp.get_listening_ports()[0]


class TestProcessNames:
    def test_one_call_names_every_program(self, monkeypatch):
        asked = []
        said = '"node.exe","4488","Console","1","50,000 K"\n"a, b.exe","7","Services","0","1 K"\n\nodd line\n'
        monkeypatch.setattr("process_utils.run_program", lambda cmd, **k: asked.append(cmd) or types.SimpleNamespace(stdout=said, returncode=0))
        monkeypatch.setattr(lp, "could_not_look", asked.append)
        assert lp.process_names() == {"4488": "node.exe", "7": "a, b.exe"} and asked == [["tasklist", "/NH", "/FO", "CSV"]]

    @pytest.mark.parametrize("answer", ["", "INFO: No tasks are running.", None])
    def test_no_list_is_said(self, monkeypatch, answer):
        missed = []
        monkeypatch.setattr("process_utils.run_program", lambda *a, **k: types.SimpleNamespace(stdout=answer, returncode=1))
        monkeypatch.setattr(lp, "could_not_look", missed.append)
        assert lp.process_names() == {} and len(missed) == 1 and "names of the running programs" in missed[0]

    def test_a_program_that_ended_meanwhile_is_unknown(self, monkeypatch):
        assert any("Port 5555 (unknown, PID 100)" in d for d in run_with(monkeypatch, [listener(5555)], procs={}).details)


class TestVendorAndProcessRules:
    """Documented vendor ports are the preferred rule; process identity is the fallback."""

    PYCHARM_RULE = {"name": "pycharm64.exe", "path_contains": "JetBrains", "signer_contains": "JetBrains"}

    def _cfg(self, **extra):
        cfg = dict(CONFIG)
        cfg.update(extra)
        return cfg

    def _patch(self, monkeypatch, path="C:\\Program Files\\JetBrains\\PyCharm\\bin\\pycharm64.exe",
               signer=("Valid", "CN=JetBrains s.r.o., O=JetBrains s.r.o.")):
        monkeypatch.setattr(lp, "get_process_path", lambda pid: path)
        monkeypatch.setattr(lp, "get_signer", lambda p: signer)

    def test_documented_jetbrains_port_with_jetbrains_process_ok(self, monkeypatch):
        r = run_with(monkeypatch, [listener(63342, all_interfaces=True)], procs={"100": "pycharm64.exe"})
        assert r.status == "PASS"
        assert any("documented port 63342" in d for d in r.details)

    def test_documented_ipc_range_ok(self, monkeypatch):
        r = run_with(monkeypatch, [listener(6950, all_interfaces=True)], procs={"100": "pycharm64.exe"})
        assert r.status == "PASS"

    def test_documented_port_wrong_process_still_fails(self, monkeypatch):
        r = run_with(monkeypatch, [listener(63342, all_interfaces=True)], procs={"100": "evil.exe"})
        assert r.status == "FAIL"

    def test_vendor_process_on_undocumented_port_not_accepted_by_vendor_rule(self, monkeypatch):
        r = run_with(monkeypatch, [listener(63461, all_interfaces=True)], procs={"100": "pycharm64.exe"})
        assert r.status == "FAIL"

    def test_process_rule_accepts_verified_pycharm_on_dynamic_port(self, monkeypatch):
        self._patch(monkeypatch)
        r = run_with(monkeypatch, [listener(63461, all_interfaces=True)], procs={"100": "pycharm64.exe"},
                     config=self._cfg(allowed_processes=[self.PYCHARM_RULE]))
        assert r.status == "PASS"
        assert any("verified by process rule" in d for d in r.details)

    def test_process_rule_rejects_wrong_path(self, monkeypatch):
        self._patch(monkeypatch, path="C:\\Users\\x\\AppData\\Temp\\pycharm64.exe")
        r = run_with(monkeypatch, [listener(63461, all_interfaces=True)], procs={"100": "pycharm64.exe"},
                     config=self._cfg(allowed_processes=[self.PYCHARM_RULE]))
        assert r.status == "FAIL"

    @pytest.mark.parametrize("signer", [("NotSigned", None), ("HashMismatch", "CN=JetBrains s.r.o."),
                                        ("Valid", "CN=Someone Else"), (None, None)])
    def test_process_rule_rejects_bad_signature(self, monkeypatch, signer):
        self._patch(monkeypatch, signer=signer)
        r = run_with(monkeypatch, [listener(63461, all_interfaces=True)], procs={"100": "pycharm64.exe"},
                     config=self._cfg(allowed_processes=[self.PYCHARM_RULE]))
        assert r.status == "FAIL"

    def test_process_rule_unreadable_path_warns_not_passes(self, monkeypatch):
        monkeypatch.setattr(lp, "get_process_path", lambda pid: None)
        r = run_with(monkeypatch, [listener(63461, all_interfaces=True)], procs={"100": "pycharm64.exe"},
                     config=self._cfg(allowed_processes=[self.PYCHARM_RULE]))
        assert r.status == "WARN"
        assert any("could not be found out" in d for d in r.details)

    def test_process_name_must_match(self, monkeypatch):
        self._patch(monkeypatch)
        r = run_with(monkeypatch, [listener(63461, all_interfaces=True)], procs={"100": "notpycharm64.exe"},
                     config=self._cfg(allowed_processes=[self.PYCHARM_RULE]))
        assert r.status == "FAIL"

    def test_process_rule_without_path_or_signer_constraints_matches_by_name(self, monkeypatch):
        monkeypatch.setattr(lp, "get_process_path", lambda pid: "C:\\anywhere\\tool.exe")
        r = run_with(monkeypatch, [listener(50123, all_interfaces=True)], procs={"100": "tool.exe"},
                     config=self._cfg(allowed_processes=[{"name": "tool.exe"}]))
        assert r.status == "PASS"

    def test_process_rule_suppresses_ephemeral_warning(self, monkeypatch):
        self._patch(monkeypatch)
        r = run_with(monkeypatch, [listener(63461)], procs={"100": "pycharm64.exe"},
                     config=self._cfg(allowed_processes=[self.PYCHARM_RULE]))
        assert r.status == "PASS"

    def test_ngrok_is_never_excused_by_a_rule(self, monkeypatch):
        r = run_with(monkeypatch, [listener(4040, all_interfaces=True)], procs={"100": "ngrok.exe"},
                     config=self._cfg(allowed_processes=[{"name": "ngrok.exe"}]))
        assert r.status == "FAIL"

    def test_config_vendor_port_rules_extend_defaults(self, monkeypatch):
        rule = {"vendor": "Acme", "processes": ["acme.exe"], "ports": [[50500, 50510]], "source": "Acme docs"}
        r = run_with(monkeypatch, [listener(50505, all_interfaces=True)], procs={"100": "acme.exe"},
                     config=self._cfg(vendor_port_rules=[rule]))
        assert r.status == "PASS"

    def test_get_process_path_failure_returns_none(self, monkeypatch):
        monkeypatch.setattr("process_utils.run_program", lambda *a, **k: (_ for _ in ()).throw(OSError()))
        assert lp.get_process_path("1") is None

    def test_the_signature_is_asked_once_for_a_file(self, monkeypatch):
        asked = []
        monkeypatch.setattr(lp.publishers, "signatures", lambda paths: asked.append(paths) or {"C:\\x.exe": ("Valid", "CN=JetBrains s.r.o.")})
        assert lp.get_signer("C:\\x.exe") == ("Valid", "CN=JetBrains s.r.o.") and lp.get_signer("C:\\y.exe") == (None, None) and asked == [["C:\\x.exe"], ["C:\\y.exe"]]


class TestWhichPortsNeedALook:
    @pytest.mark.parametrize("port, open_to_all, status", [(1024, True, "PASS"), (1025, True, "FAIL"), (1025, False, "PASS"), (49152, False, "PASS"), (49153, False, "WARN"), (49153, True, "FAIL"), (3000, True, "PASS")])
    def test_the_limits(self, monkeypatch, port, open_to_all, status):
        r = run_with(monkeypatch, [listener(port, all_interfaces=open_to_all)], procs={"100": "tool.exe"})
        assert r.status == status and r.details[0] == "Total localhost listeners: 1" and any(d.startswith(f"Port {port} (tool.exe, PID 100)") for d in r.details)

    def test_the_name_of_a_known_ai_port_is_shown_and_only_of_those(self, monkeypatch):
        details = run_with(monkeypatch, [listener(4040), listener(5555)], procs={"100": "x.exe"}).details
        assert any(d.startswith("Port 4040 (x.exe, PID 100) [ngrok") for d in details) and "Port 5555 (x.exe, PID 100)" in details

    def test_a_listed_port_is_quiet_also_in_the_high_range(self, monkeypatch):
        assert run_with(monkeypatch, [listener(50000)], procs={"100": "tool.exe"}, config={**CONFIG, "known_safe_ports": [50000]}).status == "PASS"

    def test_a_program_that_could_not_be_checked_is_said_once(self, monkeypatch):
        monkeypatch.setattr(lp, "classify_listener", lambda *a, **k: ("unverified", "tool.exe could not be checked"))
        r = run_with(monkeypatch, [listener(50001, all_interfaces=True)], procs={"100": "tool.exe"})
        assert r.status == "WARN" and [d for d in r.details if d.startswith("[~]")] == ["[~] tool.exe could not be checked"]
        monkeypatch.setattr(lp, "classify_listener", lambda *a, **k: ("documented", "known"))
        r = run_with(monkeypatch, [listener(50001, all_interfaces=True)], procs={"100": "tool.exe"})
        assert r.status == "PASS" and "[ok] known" in r.details

    @pytest.mark.parametrize("out, code", [("", 0), ("  TCP    127.0.0.1:5000    0.0.0.0:0    LISTENING    7", 1), ("nothing", 0)])
    def test_no_list_of_ports_is_an_error(self, monkeypatch, out, code):
        monkeypatch.setattr("process_utils.run_program", lambda *a, **k: types.SimpleNamespace(returncode=code, stdout=out, stderr=""))
        assert lp.run(CONFIG).status == "ERROR"


def test_where_an_unexplained_program_comes_from_is_said_and_only_of_those(monkeypatch):
    asked = []
    monkeypatch.setattr(lp.origins, "under", lambda paths: asked.append(list(paths)) or {p: ["      a fact"] for p in paths})
    r = run_with(monkeypatch, [listener(50001, all_interfaces=True), listener(5555)], procs={"100": "tool.exe"})
    assert r.status == "FAIL" and asked == [["C:\\100.exe"]] and r.details[r.details.index("About C:\\100.exe:") + 1] == "      a fact"
    assert not [d for d in run_with(monkeypatch, [listener(5555)], procs={"100": "tool.exe"}).details if d.startswith("About")]
