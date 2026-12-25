# The tests

    python tests/run.py                 all of them, several at once (the quick way)
    python tests/run.py undo signing    only these folders, or files with this in their name
    pytest                              the same tests, one after the other

| Folder | What is tested there |
|---|---|
| `checks/` | One file for each check, named after it: `checks/check_house_rules.py` -> `tests/checks/test_house_rules.py`. A check with a package of its own is in the folder of that package. `test_not_seen.py` holds the rule that a check which could not look never says PASS |
| `signing/` | What only you can sign: your own signature, approvals you signed, your scheduled tasks, and products that sign what they do |
| `evidence/` | What an AI tool did and who allowed it: the approvals log, the agent gate, the report |
| `download_guard/`, `undo/`, `bulletins/` | The packages with the same names, and their checks |
| `core/` | What every check rests on: loading and running checks, settings, logs, history, starting programs |
| `window/` | The real window, opened see-through. Needs a display |
| `repository/` | Rules about the project itself: nothing private in it, no vendor names, every check has help and tests |
| `support/` | Shared by the tests. No tests in it |

## Rules

1. **A test says one thing a user of the program could notice,** and its name is that sentence. It fails when that stops being true, and not when the code is written in another way.
2. **It never leaves its own folder.** No network, no clipboard, nothing in the real profile or the temporary folder (`conftest.py` and `window/conftest.py` see to that). Windows, the clock and other programs are handed in: a test that starts PowerShell or another tool of Windows fails, unless it is marked `real_windows`.
3. **Real programs only where a stand-in would prove nothing:** git, a second Python, Windows' own locks. A git project is made once in a run and copied (`support/git_project.py`).
4. **One case, one line.** The same rule with other values is a line in `parametrize`, not another test. A value that no rule treats differently is not added.
5. **A new test is seen failing first,** or a mistake is put in the code on purpose to see that a test notices it.
6. **Load a check with `load_check("house_rules")`.** Every test file gets a fresh copy, so nothing leaks from one to another.
