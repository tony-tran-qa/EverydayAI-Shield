"""
Tests for checks/check_network_beaconing.py - suspicious-domain detection, known-safe
matching on domain boundaries (no lookalikes), netstat/tasklist parsing.
DNS, netstat and tasklist are stubbed.
"""


import pytest
from tests.support import load_check


nb = load_check("network_beaconing")

CONFIG = {"checks": {"network_beaconing": {"enabled": True, "severity": "HIGH"}},
          "known_ai_processes": ["node", "claude"], "suspicious_domains": []}


def conn(host_ip="52.1.2.3", proc="node.exe", port="443"):
    return {"process": proc, "pid": "10", "local": "10.0.0.5:50000",
            "remote_ip": host_ip, "remote_port": port, "remote_host": ""}


def run_with(monkeypatch, conns, hostnames=None, config=CONFIG, asked=None, notes=(), confirmed=True):
    """hostnames maps remote_ip -> reverse-DNS name; unmapped IPs resolve to themselves."""
    hostnames = hostnames or {}
    monkeypatch.setattr(nb, "get_ai_connections", lambda procs: conns)
    monkeypatch.setattr(nb.socket, "getaddrinfo", lambda *a, **k: (_ for _ in ()).throw(OSError("no name is known here")))
    monkeypatch.setattr(nb, "reverse_lookup", lambda ip: hostnames.get(ip, ip))
    monkeypatch.setattr(nb, "asked_names", lambda: dict(asked or {}))
    monkeypatch.setattr(nb, "product_notes", lambda: list(notes))
    monkeypatch.setattr(nb.process_facts, "facts", lambda pid: "facts of " + pid if confirmed is not None else None)
    monkeypatch.setattr(nb.permits, "confirmed", lambda note, facts: bool(confirmed) and facts == "facts of 10")
    return nb.run(config)


class TestIsKnownSafe:
    @pytest.mark.parametrize("host", [
        "api.anthropic.com", "anthropic.com", "claude.ai", "registry.npmjs.org",
        "ec2-1-2-3-4.compute-1.amazonaws.com", "localhost", "127.0.0.1", "GITHUB.COM", "github.com.",
    ])
    def test_real_and_subdomain_hosts_are_safe(self, host):
        assert nb.is_known_safe(host)

    @pytest.mark.parametrize("host", [
        "anthropic.com.evil.net", "notgithub.com", "evil-anthropic.com", "claude.ai.attacker.io",
        "pypi.org.example.ru", "example.com", "", None,
    ])
    def test_lookalikes_and_unknowns_are_not_safe(self, host):
        assert not nb.is_known_safe(host)


class TestRunFindings:
    def test_no_connections_passes(self, monkeypatch):
        assert run_with(monkeypatch, []).status == "PASS"

    def test_several_connections_to_one_place_are_one_line(self, monkeypatch):
        r = run_with(monkeypatch, [conn("1.1.1.1"), conn("1.1.1.1"), conn("4.4.4.4")], {"1.1.1.1": "api.anthropic.com"})
        assert r.status == "WARN" and "1 connection(s) to look at" in r.message and "Active AI process connections: 3" in r.details
        assert sum("api.anthropic.com" in d and d.endswith("(2 connections)") for d in r.details) == 1 and sum("4.4.4.4" in d and "connections)" not in d for d in r.details) >= 1
        r = run_with(monkeypatch, [conn("4.4.4.4"), conn("4.4.4.4")])
        assert "1 connection(s) to look at" in r.message

    def test_known_safe_host_passes(self, monkeypatch):
        r = run_with(monkeypatch, [conn("1.1.1.1")], {"1.1.1.1": "api.anthropic.com"})
        assert r.status == "PASS"

    @pytest.mark.parametrize("host", ["pastebin.com", "abc.ngrok-free.app", "webhook.site", "x.serveo.net"])
    def test_suspicious_domains_fail(self, monkeypatch, host):
        r = run_with(monkeypatch, [conn("2.2.2.2")], {"2.2.2.2": host})
        assert r.status == "FAIL" and "node.exe" in "\n".join(r.details)

    def test_config_suspicious_domain_honored(self, monkeypatch):
        cfg = dict(CONFIG, suspicious_domains=["evil-exfil.example"])
        r = run_with(monkeypatch, [conn("2.2.2.2")], {"2.2.2.2": "drop.evil-exfil.example"}, cfg)
        assert r.status == "FAIL"

    def test_what_shield_started_itself_is_known_and_a_listed_site_still_fails(self, monkeypatch):
        monkeypatch.setattr(nb, "own_processes", lambda: {"10"})
        r = run_with(monkeypatch, [conn("3.3.3.3", "pythonw.exe")])
        assert r.status == "PASS" and "    [ok] Shield itself, for a look you started" in r.details
        assert run_with(monkeypatch, [conn("3.3.3.3")], {"3.3.3.3": "cdn.some-vendor.net"}).status == "PASS"
        assert run_with(monkeypatch, [conn("2.2.2.2")], {"2.2.2.2": "pastebin.com"}).status == "FAIL"
        monkeypatch.setattr(nb, "own_processes", lambda: {"11"})
        assert run_with(monkeypatch, [conn("3.3.3.3", "pythonw.exe")]).status == "WARN"

    def test_unrecognized_hostname_warns(self, monkeypatch):
        r = run_with(monkeypatch, [conn("3.3.3.3")], {"3.3.3.3": "cdn.some-vendor.net"})
        assert r.status == "WARN"

    def test_raw_ip_warns(self, monkeypatch):
        r = run_with(monkeypatch, [conn("4.4.4.4")])
        assert r.status == "WARN" and any("raw IP" in d for d in r.details)

    def test_lookalike_of_safe_domain_warns_not_passes(self, monkeypatch):
        r = run_with(monkeypatch, [conn("5.5.5.5")], {"5.5.5.5": "anthropic.com.evil.net"})
        assert r.status == "WARN"

    def test_fail_beats_warn(self, monkeypatch):
        r = run_with(monkeypatch, [conn("4.4.4.4"), conn("2.2.2.2")], {"2.2.2.2": "pastebin.com"})
        assert r.status == "FAIL"

    def test_enumeration_error(self, monkeypatch):
        r = run_with(monkeypatch, [{"error": "netstat failed"}])
        assert r.status == "ERROR"


NETSTAT = """
  Proto  Local Address          Foreign Address        State           PID
  TCP    10.0.0.5:50001         52.1.2.3:443           ESTABLISHED     1234
  TCP    10.0.0.5:50002         52.9.9.9:443           ESTABLISHED     5678
  TCP    127.0.0.1:50003        127.0.0.1:5173         ESTABLISHED     1234
  TCP    10.0.0.5:50004         [2600:1::1]:443        CLOSE_WAIT      1234
  TCP    0.0.0.0:3000           0.0.0.0:0              LISTENING       1234
"""
TASKLIST = '"node.exe","1234","Console","1","50,000 K"\n"chrome.exe","5678","Console","1","90,000 K"\n'


class TestConnectionParsing:
    @pytest.fixture(autouse=True)
    def fake(self, monkeypatch):
        class R:
            def __init__(self, out):
                self.stdout, self.returncode = out, 0

        monkeypatch.setattr("process_utils.run_program",
                            lambda cmd, **k: R(NETSTAT if cmd[0] == "netstat" else TASKLIST))

    def test_keeps_only_ai_process_external_connections(self):
        conns = nb.get_ai_connections(["node"])
        assert {c["remote_ip"] for c in conns} == {"52.1.2.3", "2600:1::1"}

    def test_other_processes_dropped(self):
        assert all(c["process"] == "node.exe" for c in nb.get_ai_connections(["node"]))

    def test_localhost_and_listening_dropped(self):
        ips = {c["remote_ip"] for c in nb.get_ai_connections(["node"])}
        assert "127.0.0.1" not in ips and "0.0.0.0" not in ips

    def test_ports_and_pids_captured(self):
        c = [c for c in nb.get_ai_connections(["node"]) if c["remote_ip"] == "52.1.2.3"][0]
        assert c["remote_port"] == "443" and c["pid"] == "1234"

    def test_no_ai_processes_configured_matches_nothing(self):
        assert nb.get_ai_connections(["definitely-not-running"]) == []

    def test_failure_returns_error_entry(self, monkeypatch):
        def boom(*a, **k):
            raise OSError("denied")

        monkeypatch.setattr("process_utils.run_program", boom)
        assert "error" in nb.get_ai_connections(["node"])[0]


def test_reverse_lookup_falls_back_to_ip(monkeypatch):
    def boom(ip):
        raise OSError("no ptr")

    monkeypatch.setattr(nb.socket, "gethostbyaddr", boom)
    assert nb.reverse_lookup("9.9.9.9") == "9.9.9.9"


class TestRawIpAndExtraDomains:
    @pytest.fixture(autouse=True)
    def nothing_else_is_known(self, monkeypatch):
        monkeypatch.setattr(nb, "asked_names", dict)
        monkeypatch.setattr(nb, "product_notes", list)

    def _conn(self, ip="2607:6bc0::10"):
        return [{"process": "claude.exe", "pid": "1", "remote_ip": ip, "remote_port": 443}]

    def test_raw_ip_of_vendor_host_is_accepted(self, monkeypatch):
        monkeypatch.setattr(nb, "get_ai_connections", lambda procs: self._conn())
        monkeypatch.setattr(nb, "reverse_lookup", lambda ip: ip)
        monkeypatch.setattr(nb, "resolve_safe_ips", lambda: {"2607:6bc0::10"})
        r = nb.run({})
        assert r.status == "PASS"
        assert any("known AI vendor host" in d for d in r.details)

    def test_raw_ip_not_in_vendor_set_still_warns(self, monkeypatch):
        monkeypatch.setattr(nb, "get_ai_connections", lambda procs: self._conn("203.0.113.9"))
        monkeypatch.setattr(nb, "reverse_lookup", lambda ip: ip)
        monkeypatch.setattr(nb, "resolve_safe_ips", lambda: {"2607:6bc0::10"})
        assert nb.run({}).status == "WARN"

    def test_ipv6_spelling_differences_still_match(self, monkeypatch):
        monkeypatch.setattr(nb, "get_ai_connections", lambda procs: self._conn("2607:6BC0:0:0:0:0:0:10"))
        monkeypatch.setattr(nb, "reverse_lookup", lambda ip: ip)
        monkeypatch.setattr(nb, "resolve_safe_ips", lambda: {"2607:6bc0::10"})
        assert nb.run({}).status == "PASS"

    def test_vendor_ip_lookup_only_for_raw_ips(self, monkeypatch):
        calls = []
        monkeypatch.setattr(nb, "get_ai_connections", lambda procs: [
            {"process": "claude.exe", "pid": "1", "remote_ip": "1.2.3.4", "remote_port": 443}])
        monkeypatch.setattr(nb, "reverse_lookup", lambda ip: "api.anthropic.com")
        monkeypatch.setattr(nb, "resolve_safe_ips", lambda: calls.append(1) or set())
        assert nb.run({}).status == "PASS"
        assert calls == []

    def test_resolve_safe_ips_collects_and_normalizes(self, monkeypatch):
        monkeypatch.setattr(nb.socket, "getaddrinfo", lambda host, port: [
            (0, 0, 0, "", ("2607:6BC0:0:0:0:0:0:10", 443, 0, 0)), (0, 0, 0, "", ("160.79.104.10", 443))])
        assert nb.resolve_safe_ips() == {"2607:6bc0::10", "160.79.104.10"}

    def test_resolve_safe_ips_survives_dns_failure(self, monkeypatch):
        def boom(*a, **k):
            raise OSError("no dns")
        monkeypatch.setattr(nb.socket, "getaddrinfo", boom)
        assert nb.resolve_safe_ips() == set()

    def test_extra_domains_from_config_are_honored(self, monkeypatch):
        monkeypatch.setattr(nb, "get_ai_connections", lambda procs: [
            {"process": "claude.exe", "pid": "1", "remote_ip": "54.1.1.1", "remote_port": 443}])
        monkeypatch.setattr(nb, "reverse_lookup", lambda ip: "ip-54-1-1-1.stripe.com")
        assert nb.run({}).status == "WARN"
        assert nb.run({"known_safe_domains": ["stripe.com"]}).status == "PASS"

    def test_extra_domains_still_use_boundary_matching(self):
        assert nb.is_known_safe("ip-1.stripe.com", ["stripe.com"])
        assert not nb.is_known_safe("stripe.com.evil.net", ["stripe.com"])
        assert not nb.is_known_safe("notstripe.com", ["stripe.com"])


class TestAskedNames:
    """The names this PC asked for (Windows' DNS memory)."""
    IP = "3.4.5.6"

    def ask(self, monkeypatch, rows):
        import json
        import types
        monkeypatch.setattr(nb, "run_hidden", lambda *a, **k: types.SimpleNamespace(stdout=rows if isinstance(rows, str) else json.dumps(rows)))
        return nb.asked_names()

    def test_address_to_names_through_aliases(self, monkeypatch):
        got = self.ask(monkeypatch, [{"n": "edge.cdn.net", "t": 1, "d": self.IP, "e": "Edge.cdn.net."}, {"n": "Hook.webhook.site", "t": 5, "d": "alias.cdn.net."},
                                     {"n": "alias.cdn.net", "t": 5, "d": "edge.cdn.net"}, {"n": "v6.example", "t": 28, "d": "2001:DB8::1", "e": None}, "nonsense",
                                     {"n": "loop.a", "t": 5, "d": "loop.a"}])
        assert got[self.IP] == {"edge.cdn.net", "alias.cdn.net", "hook.webhook.site"} and got["2001:db8::1"] == {"v6.example"}

    def test_the_name_that_was_asked_for_counts_too(self, monkeypatch):
        assert self.ask(monkeypatch, [{"n": "edge", "t": 1, "d": self.IP, "e": "X.ngrok.io."}]) == {self.IP: {"edge", "x.ngrok.io"}}

    def test_aliases_in_a_circle_end(self, monkeypatch):
        assert self.ask(monkeypatch, [{"n": "a", "t": 1, "d": self.IP}, {"n": "b", "t": 5, "d": "a"}, {"n": "a", "t": 5, "d": "b"}]) == {self.IP: {"a", "b"}}

    @pytest.mark.parametrize("rows", ["", "not json", "5", "{}"])
    def test_no_answer_is_no_names(self, monkeypatch, rows):
        assert self.ask(monkeypatch, rows) == {}

    def test_one_record_is_not_a_list(self, monkeypatch):
        assert self.ask(monkeypatch, {"n": "x.y", "t": 1, "d": self.IP, "e": "x.y"}) == {self.IP: {"x.y"}}

    def test_a_failing_command_is_no_names(self, monkeypatch):
        def fail(*_a, **_k):
            raise nb.subprocess.TimeoutExpired("x", 1)
        monkeypatch.setattr(nb, "run_hidden", fail)
        assert nb.asked_names() == {}

    @pytest.mark.parametrize("name, site", [("abc.ngrok.io", "ngrok.io"), ("NGROK.IO.", "ngrok.io"), ("notngrok.io", ""), ("ngrok.io.evil.net", ""), ("", ""), (None, ""),
                                            ("discord.com", "")])
    def test_a_listed_site_is_compared_at_a_dot(self, name, site):
        assert nb.is_listed(name, nb.SUSPICIOUS_DOMAINS) == site

    def test_a_listed_site_found_this_way_is_a_warning_with_its_name(self, monkeypatch):
        r = run_with(monkeypatch, [conn(self.IP)], asked={self.IP: {"x.webhook.site", "other.example"}})
        assert r.status == "WARN" and [d for d in r.details if d.startswith("[~]")] == ["[~] AI process node.exe (PID 10) talks to an address this PC looked up as webhook.site"]

    def test_also_when_the_address_has_a_name_of_a_safe_host(self, monkeypatch):
        r = run_with(monkeypatch, [conn(self.IP)], {self.IP: "ec2-3-4-5-6.compute-1.amazonaws.com"}, asked={self.IP: {"x.webhook.site"}})
        assert r.status == "WARN" and "webhook.site" in r.details[-1]

    def test_a_listed_reverse_name_is_still_a_fail_and_is_said_once(self, monkeypatch):
        r = run_with(monkeypatch, [conn(self.IP)], {self.IP: "x.ngrok.io"}, asked={self.IP: {"x.ngrok.io"}})
        assert r.status == "FAIL" and not any("looked up" in d for d in r.details)

    def test_an_unknown_address_shows_the_name_and_stays_a_warning(self, monkeypatch):
        monkeypatch.setattr(nb, "resolve_safe_ips", set)
        r = run_with(monkeypatch, [conn(self.IP)], asked={self.IP: {"d", "c", "b", "a"}})
        assert r.status == "WARN" and r.details[-1].endswith("(this PC looked it up as a, b, c)")

    def test_a_safe_name_does_not_make_an_unknown_address_safe(self, monkeypatch):
        monkeypatch.setattr(nb, "resolve_safe_ips", set)
        assert run_with(monkeypatch, [conn(self.IP)], asked={self.IP: {"github.com"}}).status == "WARN"

    def test_it_can_be_switched_off(self, monkeypatch):
        monkeypatch.setattr(nb, "get_ai_connections", lambda procs: [conn(self.IP)])
        monkeypatch.setattr(nb, "reverse_lookup", lambda ip: "api.anthropic.com")
        monkeypatch.setattr(nb, "asked_names", lambda: pytest.fail("asked"))
        off = {"checks": {"network_beaconing": {"use_dns_cache": False}}, "known_ai_processes": ["node"]}
        assert nb.run(off).status == "PASS"


class TestAProductSignedForIt:
    NOTE = nb.permits.Note("JobGuard", 1.0, 10, "web.archive.org", "old copies\nof a site")

    def test_a_connection_with_a_note_is_known_and_the_product_is_named(self, monkeypatch):
        r = run_with(monkeypatch, [conn("207.241.237.3", "python.exe")], {"207.241.237.3": "web.archive.org"}, notes=[self.NOTE])
        assert r.status == "PASS" and "    [ok] JobGuard signed for it, and Windows confirms the program: web.archive.org (old copies of a site)" in r.details

    def test_a_note_that_windows_does_not_confirm_explains_nothing_and_is_shown(self, monkeypatch):
        for confirmed, text in ((False, "Windows says that this is another program"), (None, "could not confirm the program")):
            r = run_with(monkeypatch, [conn("207.241.237.3", "python.exe")], {"207.241.237.3": "web.archive.org"}, notes=[self.NOTE], confirmed=confirmed)
            assert r.status == "WARN" and "there is a note of JobGuard" in r.details[-1] and text in r.details[-1] and len([d for d in r.details if d.startswith("[~]")]) == 1 and not any("[ok]" in d for d in r.details)

    def test_windows_is_asked_only_about_a_process_with_a_note(self, monkeypatch):
        asked = []
        run_with(monkeypatch, [], notes=[self.NOTE])
        monkeypatch.setattr(nb, "get_ai_connections", lambda procs: [conn("1.1.1.1"), {**conn("1.1.1.2"), "pid": "11"}])
        monkeypatch.setattr(nb.process_facts, "facts", asked.append)
        nb.run(CONFIG)
        assert asked == ["10"]

    def test_a_known_place_needs_no_note(self, monkeypatch):
        note = nb.permits.Note("JobGuard", 1.0, 10, "api.anthropic.com", "")
        r = run_with(monkeypatch, [conn("1.1.1.1")], {"1.1.1.1": "api.anthropic.com"}, notes=[note])
        assert r.status == "PASS" and not any("signed for it" in d for d in r.details)

    def test_without_a_note_or_with_one_of_another_process_or_site_it_is_still_a_warning(self, monkeypatch):
        from dataclasses import replace
        monkeypatch.setattr(nb, "addresses_of", lambda host: set())
        for notes in ([], [replace(self.NOTE, pid=11)], [replace(self.NOTE, host="example.org")]):
            r = run_with(monkeypatch, [conn("207.241.237.3", "python.exe")], {"207.241.237.3": "web.archive.org"}, notes=notes)
            assert r.status == "WARN" and "unrecognized host: web.archive.org" in r.details[-1]

    def test_an_address_without_a_name_is_looked_up_by_the_name_in_the_note(self, monkeypatch):
        monkeypatch.setattr(nb, "addresses_of", lambda host: {"207.241.237.3"} if host == "web.archive.org" else set())
        assert run_with(monkeypatch, [conn("207.241.237.3")], notes=[self.NOTE]).status == "PASS"
        assert run_with(monkeypatch, [conn("207.241.237.4")], notes=[self.NOTE]).status == "WARN"
        assert run_with(monkeypatch, [conn("207.241.237.4")], asked={"207.241.237.4": {"web.archive.org"}}, notes=[self.NOTE]).status == "PASS"

    def test_a_suspicious_site_is_reported_all_the_same(self, monkeypatch):
        note = nb.permits.Note("JobGuard", 1.0, 10, "ngrok.io", "")
        assert run_with(monkeypatch, [conn("9.9.9.9")], {"9.9.9.9": "x.ngrok.io"}, notes=[note]).status == "FAIL"
        assert run_with(monkeypatch, [conn("9.9.9.9")], asked={"9.9.9.9": {"x.ngrok.io"}}, notes=[note]).status == "WARN"

    def test_notes_that_cannot_be_read_explain_nothing(self, monkeypatch, tmp_path):
        monkeypatch.setenv("USERPROFILE", str(tmp_path))
        assert nb.product_notes() == []
        for wrong in (OSError(), nb.BookError("x")):
            monkeypatch.setattr(nb.permits.Permits, "notes", lambda self, w=wrong: (_ for _ in ()).throw(w))
            assert nb.product_notes() == []

    def test_the_addresses_of_a_host(self, monkeypatch):
        monkeypatch.setattr(nb.socket, "getaddrinfo", lambda host, port: [(0, 0, 0, "", ("2001:DB8::1%4", 443, 0, 0)), (0, 0, 0, "", ("1.2.3.4", 443))])
        assert nb.addresses_of("a.b") == {"2001:db8::1", "1.2.3.4"}
        monkeypatch.setattr(nb.socket, "getaddrinfo", lambda host, port: (_ for _ in ()).throw(OSError()))
        assert nb.addresses_of("a.b") == set()


class TestSmallThings:
    @pytest.mark.parametrize("name, site, listed", [("a.example.com", "example.com", True), ("example.com", "example.com", True), ("badexample.com", "example.com", False), ("example.com", "", False), ("example.com", "example.com/path", False)])
    def test_which_names_belong_to_a_listed_site(self, name, site, listed):
        assert (nb.is_listed(name, [site]) == site and bool(site)) is listed

    def test_every_listed_name_of_an_address_is_told_once(self, monkeypatch):
        cfg = {**CONFIG, "suspicious_domains": ["one.example", "two.example"]}
        r = run_with(monkeypatch, [conn("5.5.5.5")], config=cfg, asked={"5.5.5.5": {"a.one.example", "b.one.example", "two.example", "fine.example"}})
        assert r.status == "WARN" and [d.rsplit(" ", 1)[-1] for d in r.details if "looked up as" in d] == ["one.example", "two.example"]

    def test_a_place_that_shield_itself_talks_to_is_marked_only_when_it_is_not_known_anyway(self, monkeypatch):
        monkeypatch.setattr(nb, "own_processes", lambda: {"10"})
        assert "    [ok] Shield itself, for a look you started" in run_with(monkeypatch, [conn("5.5.5.5")]).details
        assert not any("Shield itself" in d for d in run_with(monkeypatch, [conn("5.5.5.5")], {"5.5.5.5": "claude.ai"}).details)
