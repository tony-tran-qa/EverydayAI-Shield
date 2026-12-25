"""What the Security Bulletins card says about updating Python packages: who stands in the way, the command, and the way back."""
import os
import types

import pytest

from bulletins import inventory, upgrade
from bulletins.rules import make


def dist(name, version, *requires):
    return types.SimpleNamespace(metadata={"Name": name}, version=version, requires=list(requires) or None)


def rule(name, below="50.0.0", close="Update it.", start="", **more):
    return make(**{"id": f"osv:PyPI:{name}", "kind": "python", "name": name, "title": "t", "close": close, "ranges": [{"from": start, "below": below, "upto": ""}], "state": "on", "source": "OSV", **more})


def pc(*dists):
    return types.SimpleNamespace(python={inventory.python_name(d.metadata["Name"]): d.version for d in dists}, python_uses=upgrade.uses(dists))


CRYPTO = dist("cryptography", "46.0.5")


def test_who_stands_in_the_way_is_named_and_updated_in_the_same_step():
    here = pc(CRYPTO, dist("msal", "1.34.0", "cryptography<49,>=2.5"), dist("Other_Lib", "2", "cryptography>=1"))
    notes, commands = upgrade.advice([rule("cryptography")], here, r"C:\Python314\pythonw.exe")
    assert notes == {"osv:PyPI:cryptography": "msal 1.34.0 accepts only cryptography <49,>=2.5: update it in the same step. This is a big step (46.0.5 to 50.0.0). Try what uses it afterwards: msal, other-lib."}
    if os.name == "nt":
        assert commands[0].endswith(r'C:\Python314\python.exe -m pip install --upgrade "cryptography>=50.0.0" msal')
    assert commands[0].endswith(' -m pip install --upgrade "cryptography>=50.0.0" msal') and commands[1].endswith(" -m pip install cryptography==46.0.5 msal==1.34.0")


def test_nobody_in_the_way_and_a_small_step_needs_no_words():
    notes, commands = upgrade.advice([rule("cryptography", "46.1")], pc(CRYPTO, dist("a", "1", "cryptography<49")), "python")
    assert notes == {} and commands[0].endswith('python -m pip install --upgrade "cryptography>=46.1"') and commands[1].endswith("python -m pip install cryptography==46.0.5")


@pytest.mark.parametrize("need, blocks", [("cryptography", False), ("cryptography!=50.0.0", False), ("cryptography==46.*", True), ("cryptography<51", False), ("cryptography<50", True), ("cryptography~=46.0", True), ("cryptography<=50.0.0", False),
                                          ("cryptography<49; extra == 'old'", False), ("cryptography<49; python_version < '3'", False), ("cryptography<49; python_version > '3'", True), ("not a requirement <<", False)])
def test_what_counts_as_in_the_way(need, blocks):
    notes, commands = upgrade.advice([rule("cryptography")], pc(CRYPTO, dist("user", "1", need)), "python")
    assert ("accepts only" in str(notes)) is blocks and commands[0].endswith(" user") is blocks


def test_several_packages_make_one_command_and_a_blocker_that_has_its_own_fix_is_named_once():
    here = pc(CRYPTO, dist("msal", "1.34.0", "cryptography<49"), dist("zeep", "4.3.2"), dist("b", "1", "cryptography<48"))
    notes, commands = upgrade.advice([rule("zeep", "5.0.0"), rule("msal", "1.40"), rule("cryptography")], here, "python")
    assert commands[0].endswith('--upgrade "cryptography>=50.0.0" "msal>=1.40" "zeep>=5.0.0" b') and commands[1].endswith("install b==1 cryptography==46.0.5 msal==1.34.0 zeep==4.3.2")
    assert "b 1 accepts only cryptography <48; msal 1.34.0 accepts only cryptography <49: update them in the same step." in notes["osv:PyPI:cryptography"] and set(notes) == {"osv:PyPI:cryptography"}


def test_a_long_list_of_users_is_cut_short():
    here = pc(CRYPTO, *(dist(f"u{i}", "1", "cryptography") for i in range(5)))
    assert "afterwards: u0, u1, u2 and 2 more." in upgrade.advice([rule("cryptography")], here)[0]["osv:PyPI:cryptography"]
    here = pc(CRYPTO, *(dist(f"u{i}", "1", "cryptography", "cryptography>=1") for i in range(3)))
    assert "afterwards: u0, u1, u2." in upgrade.advice([rule("cryptography")], here)[0]["osv:PyPI:cryptography"]


@pytest.mark.parametrize("bad", [rule("cryptography", close="Remove cryptography now."), rule("cryptography", ranges=[{"from": "0", "below": "", "upto": "46.0.5"}]), rule("cryptography", kind="npm"), rule("gone"),
                                 rule("cryptography", '50" & calc & "'), rule("cryptography", "50 --index-url=http://x"), rule("cryptography", "46.0")])
def test_no_command_for_what_is_no_plain_update(bad):
    assert upgrade.advice([bad], pc(CRYPTO), "python") == ({}, [])


def test_an_installed_name_or_version_that_looks_odd_never_gets_into_a_command():
    here = pc(CRYPTO, dist("x & calc", "1", "cryptography<49"), dist("y", "1 & calc", "cryptography<49"))
    _notes, commands = upgrade.advice([rule("cryptography")], here, "python")
    assert "calc" not in " ".join(commands)
    assert upgrade.advice([rule("cryptography", "50")], pc(dist("cryptography", "46 & calc")), "python") == ({}, [])
    assert upgrade.advice([rule("x & calc", "50")], pc(dist("x & calc", "46")), "python") == ({}, [])


def test_only_the_line_this_pc_is_in_gives_the_goal():
    r = rule("cryptography", ranges=[{"from": "40", "below": "46.0.9", "upto": ""}, {"from": "47", "below": "50.0.0", "upto": ""}])
    assert '"cryptography>=46.0.9"' in upgrade.advice([r], pc(CRYPTO), "python")[1][0]


def test_when_it_cannot_be_read_that_is_said():
    class Here:
        python = {"cryptography": "46.0.5"}

        @property
        def python_uses(self):
            raise ImportError
    notes, commands = upgrade.advice([rule("cryptography")], Here(), "python")
    assert notes == {"osv:PyPI:cryptography": "Which packages use it could not be read."} and len(commands) == 2


def test_a_path_with_a_space_is_quoted_and_this_python_can_be_read():
    assert upgrade.python_command("/opt/my python/python3") in ('"/opt/my python/python3"', '"\\opt\\my python\\python3"') and upgrade.python_command("python") == "python"
    assert upgrade.python_command("pythonw.exe") == "python.exe" and upgrade.python_command()
    assert any(who == "pytest" for who, _v, _s in inventory.Inventory().python_uses["pluggy"])


def test_a_program_gets_the_winget_command():
    def program(name, close="Update it."):
        return make(id=name, kind="program", name=name, title="t", close=close, ranges=[{"from": "", "below": "2", "upto": ""}]), "x"
    line, = upgrade.program_commands([program("Git"), program("7-Zip 24.09 (x64)"), program("Git"), program("Gone", "Remove it."), program('x" & calc & "'), program("a%PATH%"), (rule("cryptography"), "x")])
    assert line.endswith(': winget upgrade --name "7-Zip 24.09 (x64)" --exact & winget upgrade --name "Git" --exact') and "own update" in line
    assert upgrade.program_commands([program("Gone", "Remove it."), (rule("cryptography"), "x")]) == []
