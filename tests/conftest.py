"""For every test: no network, no files outside the test's own folder, and memory cleaned up on the main thread only (why: gui_gc.py)."""
import gc
import os
import socket
import tempfile
from pathlib import Path

import pytest

import approvals
import chat_permits
import evidence_view
import process_utils
from ai_evidence import questions
from own_signature import book, windows
from products import permits
from tests.support.signing_stand_in import Log

def _user():
    return os.environ.get("USERPROFILE"), os.environ.get("HOME")


OWNER = _user()                                        # the person at this PC; a test that needs a user makes one of its own
TOOLS = {"powershell", "pwsh", "schtasks", "reg", "netstat", "tasklist", "netsh", "wevtutil", "wmic", "sc", "net", "nmap", "ollama", "node", "npm", "wsl", "winget"}
EVERY = 50
LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0", ""}
_count = [0]


def pytest_configure(config):
    gc.disable()


def pytest_runtest_logfinish(nodeid, location):
    _count[0] += 1
    if _count[0] % EVERY == 0:
        gc.collect()


@pytest.fixture(scope="session", autouse=True)
def own_temporary_folder(tmp_path_factory):
    """What a test, or a program it starts, puts in the temporary folder goes away with the run."""
    folder = str(tmp_path_factory.mktemp("temp"))
    before = {name: os.environ.get(name) for name in ("TEMP", "TMP", "TMPDIR")}
    os.environ.update(dict.fromkeys(before, folder))
    tempfile.tempdir = folder
    yield
    tempfile.tempdir = None
    for name, value in before.items():
        os.environ.pop(name) if value is None else os.environ.update({name: value})


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """A test that asks for an address on the internet, or connects to one, fails. The program itself often hides such a fault, so it is written down and told at the end."""
    asked = []

    def guard(name, real):
        def ask(host, *args, **kw):
            if str(host) in LOCAL:
                return real(host, *args, **kw)
            asked.append(f"{name}({host})")
            raise OSError("the tests have no network")
        return ask

    def connect(self, address):
        if isinstance(address, tuple) and str(address[0]) not in LOCAL:
            asked.append(f"connect({address[0]})")
            raise OSError("the tests have no network")
        return real_connect(self, address)
    real_connect = socket.socket.connect
    monkeypatch.setattr(socket.socket, "connect", connect)
    for name in [n for n in os.environ if n.lower().endswith("_proxy")]:       # a helper on this PC would carry the question out
        monkeypatch.delenv(name)
    for name in ("getaddrinfo", "gethostbyname", "gethostbyaddr"):
        monkeypatch.setattr(socket, name, guard(name, getattr(socket, name)))
    yield
    assert not asked, "the test asked the network: " + ", ".join(asked[:5])


@pytest.fixture(autouse=True)
def nothing_that_the_owner_signed(monkeypatch, own_temporary_folder):
    """What the person at this PC allowed a chat, and how it was used, must not decide a test. And no test writes in the log of the real Windows, or asks it for a key: on another system such a test fails as well (windows=True)."""
    nowhere = Path(tempfile.gettempdir()) / "nothing"
    monkeypatch.setattr(windows, "SHARED", windows.Windows(windows.Hello(windows=True), Log()))
    for module, name in ((book, "signatures"), (approvals, "approvals")):                              # a user or an environment that a test made is still looked at
        monkeypatch.setattr(module, "default_folder", lambda env=None, real=module.default_folder, name=name: nowhere / name if env is None and OWNER == _user() else real(env))
    monkeypatch.setattr(permits, "default_root", lambda: nowhere / "products")
    monkeypatch.setattr(chat_permits, "default_root", lambda env=None: nowhere / "chats")
    monkeypatch.setattr(questions, "default_root", lambda env=None: nowhere / "questions")
    monkeypatch.setattr(evidence_view, "USE", nowhere / "use.json")


@pytest.fixture(autouse=True)
def windows_is_handed_in(request, monkeypatch):
    """A test that starts one of Windows' own tools fails: what it finds would be this PC and no test. The few that ask the real Windows on purpose are marked `real_windows`."""
    if request.node.get_closest_marker("real_windows"):
        yield
        return
    started, real = [], process_utils._start

    def start(*args, **kw):
        name = process_utils._program_name(args, kw).lower().removesuffix(".exe")
        if name in TOOLS:
            started.append(name)
            raise FileNotFoundError(f"the tests do not start {name}")
        return real(*args, **kw)
    monkeypatch.setattr(process_utils, "_start", start)
    yield
    assert not started, "the test started a tool of the real Windows: " + ", ".join(sorted(set(started)))
