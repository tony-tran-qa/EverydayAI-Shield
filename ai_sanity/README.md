# ai_sanity - the AI/LLM sanity-check engine (shared by EverydayAI-Handler and EverydayAI-Shield)

Version 0.5.1 · record contract 1 · signature schema 1 · standard library only (Python 3.11+, needs `tomllib`).

**What it does.** Reads the AI Activity records (what AI tools ran on this PC), runs a set of *signatures* (data files that each describe one
suspicious pattern, with the source it came from), and reports *findings* that point at a file, line and record id. It never runs, opens
or copies the command text it reads, starts no process, uses no network, and never writes to the data it reads.

**Where it lives.** One copy, in `UI_Style_Template\ai_sanity\`. Each app that uses it carries an **unchanged** copy;
`check_ui_drift.py <app folder> --strict` compares every file of the package byte for byte (`KIT_PACKAGES`). Change it in the template,
re-test, then copy it to every app. Never edit an app's copy.

| App | Role | Status |
|---|---|---|
| EverydayAI-Handler | Manual: a "Run sanity check" button on the AI Activity tab; findings listed with the row they point at; local allowlist (the only place a finding is accepted); tuning. Features are developed here first. | added (0.1.x), updated with each copy of this package |
| EverydayAI-Shield | The end product: a thin `checks/check_ai_sanity.py` (like `check_ai_activity_chain.py`) that calls `run_folder()` on a schedule and turns the result into a `CheckResult`. It reads the Handler's allowlist read-only. | added with 0.2.0, kept in step |

## Layout

| File | Job |
|---|---|
| `__init__.py` | version constants and the compatibility contract |
| `records.py` | `Record`, `from_row()`: one activity row -> a validated record, or a quarantine reason (no content) |
| `normalize.py` | one normalised view of a command line (decodes `-EncodedCommand`, expands aliases, strips quote / caret / backtick / zero-width breakers). Text only, nothing is executed |
| `sources.py` | `RecordSource` interface; `DayFileSource` (the `ai-activity-*.jsonl` day files) and `SqliteSource` (the Handler's `activity` table, opened read-only) |
| `signatures.py` | the signature schema: strict keys, enums, compiled regexes, required fixtures |
| `rules.py` | rule classes (`pattern`, `threshold`, `sequence`), `RULE_TYPES`, `register_rule_type()` |
| `memory.py` | which text was already compared with which pattern: a second run in the same program only looks at what is new. In memory only, holds no text |
| `manifest.py`, `loader.py` | `MANIFEST.sha256` and the loader; a rule file that changed, appeared or vanished is reported |
| `allowlist.py` | the local allowlist (accepted risks, with a reason) |
| `sinks.py` | `FindingSink` interface; `MemorySink`, `JsonFileSink` (atomic replace) |
| `runner.py` | `run_folder()`: load signatures + allowlist + day files + run, in one call (the CLI and the Shield use it); `folder_fingerprint()`: a cheap "did anything change" key for scheduled runs |
| `engine.py` | `Engine.run(source, sink)` -> `RunResult` (`healthy`, per-signature `Outcome`, `findings`, `suppressed`) |
| `selftest.py` | runs every signature's own fixtures |
| `__main__.py` | command line: `selftest`, `verify`, `run`, `manifest write` |
| `signatures/` | one TOML file per signature (`S05.toml` ...) and `MANIFEST.sha256` |

## Using it

```python
from ai_sanity.loader import load_signatures
from ai_sanity.engine import Engine
from ai_sanity.allowlist import Allowlist
from ai_sanity.sources import DayFileSource
from ai_sanity.sinks import JsonFileSink

from ai_sanity.runner import run_folder, folder_fingerprint

result = run_folder(activity_dir, allowlist_path=allowlist_path, max_files=7)     # never raises for data problems; see result.healthy
result.healthy, result.findings, result.suppressed, result.outcomes
key = folder_fingerprint(activity_dir, allowlist_path, max_files=7)                # same key = same findings; re-run only when it changes
```

`run_folder` is the four steps below in one call; use the pieces directly only to do something else (a different source, a sink, a record cache):

```python
loaded = load_signatures()                                     # never raises; problems come back as sentences
engine = Engine.from_loaded(loaded, Allowlist.load(allowlist_path))
result = engine.run(DayFileSource(activity_dir), JsonFileSink(out_path))
```

Command line (run from the folder that contains `ai_sanity`): `python -m ai_sanity selftest | verify | run <folder> [--out f.json] [--allowlist f.txt]`.

## "No finding" is only reported for what was looked at

* A signature whose input sources have **no rows** is reported `no_input`, and the run is not `healthy`.
* A row missing a field the signature needs (`needs = [...]`) is counted in `skipped`, not as clean.
* A rule file that was changed, added or removed since `MANIFEST.sha256` was written, a signature that failed its schema, or an unreadable store
  makes the run not `healthy`. The manifest is **evidence, not a lock**: anyone who can edit the rules can also rewrite the manifest, so it
  catches accidents and unreviewed edits, not a determined attacker.
* Rows that break the record contract are quarantined (count, file, line, reason - never the text).

## Writing a signature

One file per signature, named `Snn.toml`. Required: `id`, `title`, `version`, `status` (draft | active | retired), `severity`, `confidence`,
`rule_type`, `inputs` (source ids), `needs` (record fields), `source` (where the pattern came from - a public report, advisory or standard),
`logic`, `false_positives`, `[params]`, and **fixtures**: at least one `expect = "hit"` and one `expect = "clean"`. Optional
`[references]` (`owasp_mcp`, `owasp_asi`, `attack` tags), `where` (`actors`, `tool_types`, `parent_regex`) and `[fixture_context]` (the run-time context the fixtures need, see `boundary`). Unknown keys are rejected.
Patterns use TOML literal strings (single quotes) so regexes need no double escaping. After a reviewed change run
`python -m ai_sanity manifest write`, then `python -m ai_sanity selftest`, then the tests, then copy to the apps and run the drift check.

Rule types: `pattern` (`all` / `any` / `none`, `match_on` = normalized | raw | both), `threshold` (`match`, `count`, `window` seconds,
non-overlapping bursts), `sequence` (`first`, `then`, `within` seconds, `same_actor`), `silence` (`max_gap` seconds, `others_min`: one of the
watched `inputs` stops writing while the others keep writing; nothing is reported when every source is silent), `lineage` (`rules = [{name, child,
parent_is | parent_not}]`: a program started by a parent it should not have, or not started by the parent it should; a row with no parent is skipped),
`boundary` (`verb`, `roots_key`: a delete aimed at a folder the app has marked protected) and `claim` (`claim_source`, `keys`, `before`, `after`, optional `claim_location`
and `claim_skip_tool_type`: an action an assistant reported that has no trace in the PC's own rows around that time; the optional two keep out reports the log can
never see, such as cloud-side steps and file moves through the device bridge). A new kind of rule is one
class registered with `register_rule_type()`; nothing else changes.

**Run-time context.** Some rules need something personal that must never be in git, so the app passes it when it runs:
`run_folder(..., context={"protected_roots": [r"C:\\folder", ...]})` (also `Engine(..., context=...)`). A `boundary` rule reads its folders from
`context[params.roots_key]`. Without them the rule reports `not_run` with a note, never "clean", and the run stays healthy. Only absolute drive
paths are resolved (dots, slashes and case normalised, a wildcard names its folder); a target held in a variable cannot be known without running the
command, so that row is counted as skipped. Nothing is expanded, opened or run. A `claim` rule skips a report it cannot judge (no key in it, or no
local row at all in its window) and says "no trace", never "false".

**Pattern macros.** A pattern may use `{CMD}`, defined once in `rules.py` (`PATTERN_MACROS`): "a program name starts here" - the start of the
command (behind an optional path), after `;` `&` `|` or a new line, after `cmd /c`, `powershell -c` / `-command`, or after `start`,
`Start-Process`, `sudo`, `exec`, `npx` and the like. Use it for a signature about a program being RUN, so a command that only MENTIONS the
program (an `echo`, a quoted string, a test fixture, a grep) is not a hit. Set `match_on = "both"` when `{CMD}` must see new lines (they only survive
in the raw text). An unknown `{NAME}` is rejected when the signature loads. S18 and S05 use it so far; the other program-launch signatures can
adopt it one at a time, each with a calibration note. To add a macro: one entry in `PATTERN_MACROS`, a test row, a mutant.

## Allowlist (local, never in git)

`<sig id> | <command sha1 or text fragment> | <parent or -> | <reason> | <YYYY-MM-DD>` per line. The reason is required. A suppressed finding is
still reported under `suppressed` with its reason, so accepted risks stay visible. It lives with the app's local config, not in this package.

## Compatibility contract (read before changing one app)

* `RECORD_CONTRACT = 1`: the activity row layout is the Handler's `activity.FIELDS`. Adding a field is compatible. Renaming or removing one is **not**:
  bump the number, update `records.py`, re-test both apps.
* `SIGNATURE_SCHEMA = 1`: a new *optional* key is compatible; anything else needs a new number and a migration note here.
* `AI_SANITY_VERSION`: MAJOR when a contract changes, MINOR for a feature, PATCH for a fix. Record it in the app's changelog when copying.
* The engine reads rows; it does not own them. The Handler owns the record format and the log chain (`logchain.py`); the Shield only reads.
* Before changing either app's activity code: run `python -m ai_sanity selftest`, `pytest tests/test_ai_sanity.py` and `check_ui_drift.py --strict` in the template, then the same in the app.

## Scaling and packaging

* **SQLite:** `SqliteSource(path)` already reads the Handler's `activity` table (read-only URI, newest rows first, capped). Moving the store to SQLite is a
  one-line change at the call site. A `SqliteSink` for findings is one class implementing `FindingSink.write_run(summary)`.
* **Installer:** the package is pure Python files plus the `signatures` folder (include `MANIFEST.sha256`, exclude `__pycache__`). For PyInstaller add
  `--add-data "ai_sanity/signatures;ai_sanity/signatures"` (the loader finds the folder next to the module). Rules are data, so the signature folder can be
  updated without rebuilding, as long as the manifest is re-written.
* **Local settings** (allowlist path, activity folder, output file, `max_files`) belong in the app's `config.json`, not here. This package has no settings file.

## Footprint and settings

* **Growth:** writes nothing except the one findings file when a `JsonFileSink` is used (atomic replace, at most `max_findings` = 500 per list; a few hundred KB at most, estimate). No log, no rotation needed. The Handler/Shield log the *start and result* of a run in their own app log.
* **Memory / CPU:** bounded by the source caps (`max_files` 7, `max_rows` 50 000 rows, 8 000 characters of text matched per row). What `memory.py` keeps is bounded by the rows of the last two runs, about 200 bytes for each different command (estimate).
* **Start / stop:** a run is one synchronous call; the app decides when (button or schedule) and must not start a second run while one is active. No process, network or privilege is used.
* **Settings and cache cleanup:** nothing here is kept outside the package folder; the memory of `memory.py` ends with the program. The allowlist is the user's data and lives in the app's local config area. Simulated cache cleanup: not applicable to this package, not tested in an app yet.
* **Git:** no personal data in the package; fixtures use neutral text.
* **Not tested:** behaviour with a day file larger than the caps on a real disk; the Shield check running for days inside the real app (rotation of its log, memory over time).
* **Measured (0.2.0):** one run over 12 day files / 21,023 rows on the owner's PC: see the Shield README for the per-scan cost.

## Changes

* **0.5.1** (limit, no contract change): a record can hold a command of up to 100,000 characters (before 8,000; a longer one was an unreadable row). Still the first 8,000 are compared with the signatures.
* **0.5.0** (feature, no contract change): a program that stays open remembers which text it compared with which pattern (`memory.py`). The findings are the same; a run after the first one
  is about ten times faster (15,000 made-up rows: 6.7 s, then 0.7 s). The command line starts fresh each time and gains only from commands that repeat.
* **0.4.1** (data and schema): signature files carry detection data only; design notes about a signature are kept outside the package.
* **0.4.0** (feature, no contract change): rule types `lineage`, `boundary`, `claim`; run-time `context`; signature key `fixture_context`; `Outcome.note`.
  New signatures S10 (a shell started by a browser or an Office program), S03 (a delete aimed at a protected folder; needs `protected_roots`, otherwise
  `not_run`) and S04 (a reported file or git action with no trace in the local rows; only that half of the catalogue entry is built).
  Calibration on one week of real logs (2026-12-23): S10 version 2 leaves out a browser extension's native-messaging helper (8 of 8 first hits); S04 version 2
  judges only reports about steps on the PC (version 1 flagged 30 of 89, nearly all cloud-side or bridge steps).
* **0.3.2** (fix, no contract change): the hashes of the signature files (the manifest and the `sha256` in each signature) are taken after CRLF is read as LF. A fresh clone with git's autocrlf on Windows wrote the signature files with CRLF and every manifest check failed; now the same file has the same hash either way, and any other change still changes it. Projects that use git also set `*.toml` and `*.sha256` to `eol=lf` in `.gitattributes`.
* **0.3.1** (data, no contract change): S05 version 2 uses `{CMD}` (match_on both). Calibration: on 2026-12-22 an assistant command that only quoted `sysmon -u` inside a script was a high finding; it is now clean, while a real Sysmon uninstall (plain, behind a path, `cmd /c`, after `;`), a cleared event log and Defender switched off still hit.
* **0.3.0** (feature, no contract change): `{CMD}` pattern macro (see "Writing a signature"); S18 version 2 uses it. Calibration: on 2026-12-22 an assistant command that only quoted `cloudflared tunnel` in a test script was a high finding; it is now clean, and a real launch (plain, behind a path, `cmd /c`, `Start-Process`, after `;`, at the start of a line) still hits. Signature files and callers from 0.2.x load unchanged.
* **0.2.0** (feature, no contract change): `runner.py` (`run_folder`, `folder_fingerprint`); the command line uses it; README app table updated. Compatible with 0.1.x callers (nothing removed).
* **0.1.1** (fix): `engine.py` used `__dict__` on slotted dataclasses, so the first quarantined row made a run fail; now `asdict()`. Regression test added.
* **0.1.0**: first version (record contract 1, signature schema 1).
