"""npm_spec.py: which package a command fetches when it starts, and whether its version is fixed."""
import pytest

import npm_spec


@pytest.mark.parametrize("spec, expected", [
    ("name", ("name", None)), ("name@1.2.3", ("name", "1.2.3")), ("@scope/name", ("@scope/name", None)), ("@scope/name@2.0.0", ("@scope/name", "2.0.0")), ("Name@Latest", ("name", "latest")),
    ("name@", ("name", None)), ("name==1.2", ("name", "1.2")), (' "name@1" ', ("name", "1")), ("", ("", None)), (None, ("", None))])
def test_name_and_version(spec, expected):
    assert npm_spec.parse(spec) == expected


@pytest.mark.parametrize("spec, fixed", [
    ("a@1.2.3", True), ("@s/a@0.1.0", True), ("a@1.2.3-alpha.4", True), ("a@1.2.3+build", True), ("a==2024.5", True), ("a==1.*", False), ("a", False), ("@s/a", False), ("a@latest", False), ("a@next", False),
    ("a@^1.2.3", False), ("a@~1.2.3", False), ("a@>=1.2.3", False), ("a@1", False), ("a@1.2", False), ("a@1.x", False), ("a@1.2.3 || 2", False), ("", False), (None, False)])
def test_only_one_exact_version_is_fixed(spec, fixed):
    assert npm_spec.is_pinned(spec) is fixed


@pytest.mark.parametrize("command, package", [
    ("npx -y tool@1", "tool@1"), ("npx tool -y other", "tool"), ("C:\\nodejs\\npx.cmd -y tool", "tool"), ("NPX.EXE tool", "tool"), ("bunx tool", "tool"), ("uvx tool", "tool"), ("pnpm dlx tool", "tool"), ("yarn dlx tool", "tool"),
    ("npm exec -- tool", "tool"), ("npm x tool", "tool"), ("uv tool run tool", "tool"), ("pipx run tool", "tool"),
    ("cmd /c npx -y tool", "tool"), ("cmd.exe /d /s /c npx.cmd tool", "tool"), ("powershell -NoProfile -Command npx tool", "tool"), ("bash -c 'npx tool'", "tool"), ("node C:\\nodejs\\npx-cli.js -y tool", "tool"),
    ("npx -p tool serve", "tool"), ("npx --package=tool serve", "tool"), ("npx --package tool serve", "tool"), ("uvx --from tool serve", "tool"), ("pipx run --spec tool serve", "tool"),
    ("npx --registry https://x tool", "tool"), ("npx --registry=https://x tool", "tool"), ("uvx --python 3.12 --with extra tool", "tool"),
    ("node index.js", None), ("node server.js npx tool", None), ("python npx tool", None), ("npm install tool", None), ("uv run tool", None), ("cmd /c dir", None), ("cmd", None), ("npx", None), ("npx -y", None), ("npx -p", None), ("tool npx x", None)])
def test_the_package_that_a_command_fetches(command, package):
    first, *args = command.split(" ")
    assert npm_spec.launched(first, args) == package


def test_a_command_in_one_piece_and_paths_with_spaces():
    assert npm_spec.launched("cmd", ["/c", "npx -y @s/tool@1.2.3 --port 5"]) == "@s/tool@1.2.3"
    assert npm_spec.launched("C:\\Program Files\\nodejs\\npx.cmd", ["-y", "tool"]) == "tool"
    assert npm_spec.launched("cmd", ["/c", '"C:\\Program Files\\nodejs\\npx.cmd"', "-y", "tool"]) == "tool"
    assert npm_spec.launched("", []) is npm_spec.launched("npx", None) is None and npm_spec.launched("npx", [5]) == "5"


@pytest.mark.parametrize("command, npm, pypi", [("npx", "tool", None), ("uvx", None, "tool")])
def test_one_registry_only(command, npm, pypi):
    assert (npm_spec.launched(command, ["tool"], npm_spec.NPM), npm_spec.launched(command, ["tool"], npm_spec.PYPI)) == (npm, pypi)
