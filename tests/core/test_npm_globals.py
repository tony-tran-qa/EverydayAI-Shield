"""Which npm packages are installed for all projects: read from the folders, npm is asked once where they are."""
import types

import pytest

import npm_globals as ng


@pytest.fixture
def npm(monkeypatch, tmp_path):
    """An npm that says where its folder is. `npm.said` is its answer, `npm.asked` how often."""
    folder = tmp_path / "global" / "node_modules"
    folder.mkdir(parents=True)
    npm = types.SimpleNamespace(said=f"some notice\n{folder}\n", asked=[], now=0.0, missed=[], folder=folder)
    monkeypatch.setattr(ng, "_root", {"at": 0.0, "folder": None})
    monkeypatch.setattr(ng.shutil, "which", lambda _n: "npm.cmd")
    monkeypatch.setattr(ng, "run_hidden", lambda cmd, **k: npm.asked.append(cmd) or types.SimpleNamespace(stdout=npm.said))
    monkeypatch.setattr(ng, "could_not_look", npm.missed.append)
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    npm.root = lambda: ng.root(lambda: npm.now)
    return npm


def test_npm_is_asked_once_and_again_after_some_hours(npm):
    assert npm.root() == npm.folder == npm.root() and npm.asked == [["npm.cmd", "root", "-g"]] and npm.missed == []
    npm.now = ng.KEEP
    assert npm.root() and len(npm.asked) == 1
    npm.now = ng.KEEP + 1
    assert npm.root() and npm.root() and len(npm.asked) == 2


@pytest.mark.parametrize("said", ["", "npm error", None])
def test_no_answer_is_said_and_npm_is_asked_again(npm, said):
    npm.said = said
    assert npm.root() is None and npm.root() is None and len(npm.asked) == 2 == len(npm.missed) and "did not say where" in npm.missed[0]


def test_without_npm_nothing_is_missing(npm, monkeypatch):
    monkeypatch.setattr(ng.shutil, "which", lambda _n: None)
    assert npm.root() is None and npm.missed == [] == npm.asked


def test_the_usual_folders_are_looked_at_too_and_each_once(npm, tmp_path, monkeypatch):
    assert ng.folders() == [npm.folder]
    usual, other = tmp_path / "appdata" / "npm" / "node_modules", tmp_path / "home" / ".npm-global" / "lib" / "node_modules"
    usual.mkdir(parents=True)
    other.mkdir(parents=True)
    assert ng.folders() == [npm.folder, usual, other]
    monkeypatch.setattr(ng, "root", lambda: usual)
    assert ng.folders() == [usual, other]
    monkeypatch.delenv("APPDATA")
    monkeypatch.delenv("USERPROFILE")
    assert ng.folders() == [usual]


def test_the_folder_of_every_package(npm):
    for name in ("b", "@scope/a", "@scope/c", ".bin", "a"):
        (npm.folder / name).mkdir(parents=True)
    (npm.folder / "file").write_text("x")
    (npm.folder / "@scope" / "file").write_text("x")
    assert [ng.name_of(p) for p in ng.packages(npm.folder)] == ["@scope/a", "@scope/c", "a", "b"] and npm.missed == []
    assert ng.packages(npm.folder / "gone") == [] and "cannot be read" in npm.missed[0]


@pytest.mark.parametrize("text, about", [('\ufeff{"version": "1"}', {"version": "1"}), ("{broken", None), ("[1]", None), (None, {})])
def test_what_a_package_says_about_itself(tmp_path, text, about):
    if text is not None:
        (tmp_path / "package.json").write_text(text, encoding="utf-8")
    assert ng.about(tmp_path) == about
