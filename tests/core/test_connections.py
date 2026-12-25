"""netstat's answer, in English and in another language."""
import csv
import importlib
import io
from types import SimpleNamespace

import pytest

import connections
import process_utils
from checks import check_localhost_port_scan as ports
from checks import check_network_beaconing as beacons
from checks import check_suspicious_processes as tasks

TABLE = """
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:4040           0.0.0.0:0              {listens}       1000
  TCP    [::1]:11434            [::]:0                 {listens}       1001
  TCP    10.0.0.5:50001         52.1.2.3:443           {open}          1234
  TCP    10.0.0.5:50002         52.1.2.4:443           {waits}         0
  UDP    0.0.0.0:123            *:*                                    55
"""
WORDS = {"English": dict(listens="LISTENING", open="ESTABLISHED", waits="TIME_WAIT"), "German": dict(listens="ABHÖREN", open="HERGESTELLT", waits="WARTEND"), "two words": dict(listens="À L'ÉCOUTE", open="EN COURS", waits="X Y")}


@pytest.mark.parametrize("words", WORDS.values(), ids=WORDS)
def test_the_form_counts_and_not_the_words(words):
    rows = connections.rows(TABLE.format(**words))
    assert [(r.local, r.pid) for r in rows if r.listens] == [("0.0.0.0:4040", "1000"), ("[::1]:11434", "1001")]
    assert [(r.remote, r.pid) for r in rows if r.open] == [("52.1.2.3:443", "1234")] and len(rows) == 4


@pytest.mark.parametrize("state, is_open", [("CLOSE_WAIT", True), ("SYN_SENT", False), ("LAST_ACK", False), ("listening", False)])
def test_english_states(state, is_open):
    row, = connections.rows(f"TCP 10.0.0.5:1 1.2.3.4:443 {state} 7")
    assert row.open is is_open


@pytest.mark.parametrize("line", ["", "TCP", "TCP a b 7x", "  TCP    1.1.1.1:1  2.2.2.2:2  X", "UDP a b c 7"])
def test_other_lines_are_passed_over(line):
    assert connections.rows(line) == []


@pytest.mark.parametrize("words", WORDS.values(), ids=WORDS)
def test_both_checks_see_the_same_in_every_language(monkeypatch, words):
    def said(cmd, **_k):
        return SimpleNamespace(returncode=0, stdout=TABLE.format(**words) if cmd[0] == "netstat" else '"claude.exe","1234","Console","1","5 K"\n"x.exe","1000","Console","1","5 K"')
    monkeypatch.setattr(ports, "run_hidden", said)
    monkeypatch.setattr(beacons, "run_hidden", said)
    assert [(p["port"], p["pid"], p["all_interfaces"]) for p in ports.get_listening_ports()] == [(4040, "1000", True), (11434, "1001", False)]
    assert [c["pid"] for c in beacons.get_ai_connections(["claude"])] == ["1234"]


def test_tasks_on_a_windows_in_another_language(monkeypatch):
    out = io.StringIO()
    csv.writer(out).writerows([["PC", "\\Mein Auftrag", "N/V", "Bereit", "Interaktiv", "", "0", "ich", 'powershell.exe -Command "a, b"', "", ""], ["Hostname", "Aufgabenname", *"abcdef", "Auszuführende Aufgabe"], ["PC", "\\ohne", *"abcdef", " "], ["kurz"]])
    asked = []

    def said(cmd, **_k):
        asked.append(cmd[3])
        return SimpleNamespace(returncode=0, stdout=out.getvalue() if "CSV" in cmd else "Aufgabenname:   \\Mein Auftrag\n")
    monkeypatch.setattr(tasks, "run_hidden", said)
    assert tasks._tasks() == [("\\Mein Auftrag", 'powershell.exe -Command "a, b"')] and asked == ["LIST", "CSV"]
    asked.clear()
    monkeypatch.setattr(tasks, "run_hidden", lambda cmd, **_k: asked.append(cmd[3]) or SimpleNamespace(returncode=0, stdout="TaskName: \\One\nTask To Run: a.exe\n"))
    assert tasks._tasks() == [("\\One", "a.exe")] and asked == ["LIST"]                        # in English one question is enough


def test_a_letter_that_cannot_be_read_does_not_cost_the_answer():
    import sys
    done = process_utils.run_program([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'a\\x81\\xffb')"], capture_output=True, encoding="ascii")
    assert done.stdout.startswith("a") and done.stdout.endswith("b")
    done = process_utils.run_program([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'a\\xffb')"], capture_output=True, encoding="ascii", errors="ignore")
    assert done.stdout == "ab"                                                                  # what a check asks for itself is kept


def test_nothing_personal_is_a_default():
    assert importlib.import_module("checks.check_mcp_baseline_drift").DEFAULT_PROJECT_ROOTS == []
