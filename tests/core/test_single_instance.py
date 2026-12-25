"""Tests for single_instance: a second copy must be refused, a crashed copy must not block."""

import subprocess
import sys
import uuid

import pytest

import single_instance
from tests.support import ROOT


@pytest.fixture
def name():
    n = "EverydayAI-Shield-test-" + uuid.uuid4().hex
    yield n
    single_instance.release()


def test_first_acquire_succeeds_and_second_is_refused(name):
    assert single_instance.acquire(name) is True
    assert single_instance.acquire(name) is False


def test_release_allows_a_new_instance(name):
    assert single_instance.acquire(name) is True
    single_instance.release()
    assert single_instance.acquire(name) is True


def _child(name):
    code = ("import sys, single_instance; "
            f"sys.exit(0 if single_instance.acquire({name!r}) else 7)")
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT).returncode


def test_second_process_is_refused_while_first_holds_it(name):
    assert single_instance.acquire(name) is True
    assert _child(name) == 7


def test_lock_is_free_after_the_holder_process_dies(name):
    holder = subprocess.Popen(
        [sys.executable, "-c",
         "import sys, time, single_instance; "
         f"ok = single_instance.acquire({name!r}); print(ok, flush=True); time.sleep(60)"],
        cwd=ROOT, stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "True"
        assert single_instance.acquire(name) is False
    finally:
        holder.kill()
        holder.wait()
    assert single_instance.acquire(name) is True


def test_looking_whether_one_runs_holds_nothing(name):
    assert not single_instance.running(name)
    assert single_instance.acquire(name) and single_instance.running(name)
    single_instance.release()
    assert not single_instance.running(name) and single_instance.acquire(name)              # the look did not keep it
