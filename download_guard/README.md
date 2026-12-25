# download_guard

A read-only tripwire for files that arrive from the web or from email. Stdlib only (Python 3.11+, for `tomllib`), no Tk, no Shield imports.
It does **not** block anything: a real antivirus does that before the file lands. This package looks at what landed, in the folders you name,
and says what looks wrong. Shield runs it through `checks/check_download_guard.py` (off by default).

## What it looks at

| Fact | Where it comes from |
|---|---|
| Zone and source site | The NTFS stream `Zone.Identifier` that browsers and mail clients write (the "web mark"). The address is stored without its query string. |
| Real type | The first bytes of the file; for zip files the names inside (Office document, macro, Java archive); the ISO tag. |
| SHA-256 | The file, within a per-file and a per-scan byte budget. |
| Publisher signature | Authenticode, for programs that came from the web only, one hidden PowerShell call for the whole batch. |

## Parts (each is a Protocol, so each can be replaced alone)

```
FolderSource -> [MotwReader, TypeSniffer, HashEnricher, SignatureEnricher] -> [TypeTriage, LocalHashList] -> AlertOnly -> JsonlStore
   Source            Enrichers (add facts)                  Detectors (facts -> findings)   Responder        Store
```

| Module | Role | To extend |
|---|---|---|
| `model.py` | `FileEvent`, `Finding`, `Verdict`, `sanitize_url`; the record shape (`RECORD_VERSION`) | bump the version when the shape changes |
| `policy.py` + `policy.toml` | Extension classes and every rule's severity and wording, as data | edit the TOML, or override from config (below) |
| `sources.py` | `FolderSource` (polling, bounded, remembers what it saw) | `SysmonSource` (Sysmon event 15: who wrote the web mark, and the address; `problems()` says why it cannot read), `CompositeSource` (several sources, each file once with all the facts); add a source with `poll() -> list[FileEvent]` |
| `enrich.py` | The four enrichers | add a class with `begin(events)` and `enrich(event)` |
| `detectors.py` | `TypeTriage` (rules T01-T10, S01-S03), `LocalHashList` (D01, D02) | add a class with `inspect(event) -> list[Finding]`; an optional engine (eShield On-Demand scan, ClamAV, YARA) is just another detector |
| `engines.py` | `EShieldOnDemand` (E01, E02: Microsoft Defender command-line scanner), `ClamAvEngine` (E03, E04) and `YaraEngine` (E05, E06), all detection only, sharing one budget base class | another engine is one more subclass of `_BudgetedEngine` (`_may_run`, `_prepare`, `_scan`) |
| `responders.py` | `AlertOnly` (changes nothing, the default), `Quarantine` (opt-in: moves a flagged file into a Shield-owned folder, never deletes, writes a note and a restore command), `restore()`, `list_quarantined()` | add a responder with `respond(verdict) -> list[str]`; the lines are kept on the stored record |
| `store.py` | `JsonlStore` (size-rotated JSON lines) | a `SqliteStore` needs only `append`, `recent`, `keys` |
| `pipeline.py` | Wires the parts; failures in one part never stop a scan | nothing to change |

## Rules (policy.toml)

T01 program from the web, T02 file is not what its name says, T03 double extension, T04 hidden text-direction character, T05 script, T06 shortcut,
T07 disk image, T08 macro document, T09 risky type without a web mark, T10 download from a bare IP address, S01 unsigned program from the web,
S02 broken or untrusted signature, S03 signed program (info), D01 your known-bad hash, D02 your allow list (silences the file).
E01 the eShield On-Demand scan found a threat (HIGH), E02 it could not scan the file (LOW), E03 ClamAV found a threat (HIGH), E04 ClamAV could not scan (LOW),
E05 a YARA rule matches (MEDIUM), E06 YARA could not scan (LOW).

## eShield On-Demand

A scan of each new web-marked program, archive or script, run once per file with `MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation`
(the Microsoft Defender command-line scanner; detection only, nothing is removed, quarantined or sent anywhere by eShield). `on_demand_scan`:
`auto` (default) runs only while Defender is the active antivirus, `always` also runs it in passive mode (for testing; Microsoft's pages disagree on
whether passive mode scans on demand, so this is not verified on a PC with another antivirus active), `off` never. Bounded per poll by
`on_demand_max_scans` (5), `on_demand_timeout_seconds` (60 per file), `on_demand_total_seconds` (150) and `on_demand_max_file_mb` (256). The tray menu has a
tick item "Defender scan of downloads (eShield On-Demand)", also shown inside the `download_guard` row of the Configure tab: on = the download guard is enabled and `on_demand_scan` is not `off`; unticking sets only `on_demand_scan` to `off`.
Files left over when the budget of a poll is used up wait (at most 1,000) and are scanned in the next polls, oldest first; the same holds for ClamAV and YARA. A file that changed or went away is dropped from the list.
## ClamAV and YARA (off by default; Shield installs neither)

Two more engines, each a separate program that must already be on the PC, started with a fixed argument list (no shell) on the same kind of
file as eShield On-Demand (web-marked programs, archives, scripts, macro documents). Detection only: nothing is removed or moved.

| | ClamAV (`ClamAvEngine`, rules E03 HIGH, E04 LOW) | YARA (`YaraEngine`, rules E05 MEDIUM, E06 LOW) |
|---|---|---|
| Program | `clamscan.exe` (`clamav_path`; empty = the ClamAV folder under Program Files) | the YARA command-line program (`yara_path`, no default folder) |
| Command | `clamscan --stdout --no-summary --fail-if-cvd-older-than=<days> [--database=<dir>] <file>` | `yara -w <rules file> <file>` |
| Verdict | exit code 1 **and** a `<file>: <name> FOUND` line = threat; exit code 0 and no FOUND line = clean; anything else = could not scan (E04) | exit code 0 and a `<rule> <file>` line = match; exit code 0 and none = clean; any other exit code = could not scan (E06) |
| Settings | `clamav_scan` (`off`/`auto`), `clamav_path`, `clamav_database`, `clamav_max_db_age_days` (7), `clamav_max_scans` (2 per poll), `clamav_timeout_seconds` (120), `clamav_total_seconds` (240), `clamav_max_file_mb` (100) | `yara_scan` (`off`/`auto`), `yara_path`, `yara_rules_file`, `yara_max_scans` (5), `yara_timeout_seconds` (30), `yara_total_seconds` (90), `yara_max_file_mb` (100) |

Safety choices: the program is found only from an absolute configured path or (ClamAV) the Program Files folders, never from `PATH` or the current
folder, so a program dropped into a download folder is never started; an old signature database makes ClamAV fail (E04), it can never read as
clean; YARA rules are loaded in source form only (compiled rules from a third party can run code, per the YARA documentation); a file whose path
starts with `-` is skipped so it cannot be read as an option; a setting that is on but whose program or rules file is missing is a WARN problem in
the check, not a silent no-op. A file on `allow_hashes_file` is not scanned. Every ClamAV run loads the whole signature database, which is why its
budget per poll is small. Confirmed on 2026-12-23 against ClamAV 1.5.5 and YARA 4.6.0 (portable Windows builds from their official GitHub releases,
checksums verified, run from a temporary folder and removed afterwards): a hit prints `<file>: <name> FOUND` with exit code 1 (a test signature
gets the suffix `.UNOFFICIAL`), a clean file prints `<file>: OK` with exit code 0, an unreadable database folder gives exit code 2; YARA prints
`<rule> <file>` with exit code 0 for a match, nothing for no match, and exit code 1 for a rules file that is missing or does not compile. With the
official signature database (main 85 MB, daily 22 MB) one ClamAV scan took about 7 seconds of one CPU core and peaked at about 970 MB of memory
on this PC (15.7 GB RAM); the default of 2 scans per poll runs them one after the other. A YARA scan of a small file took under 0.1 second. Not tested
with a real out-of-date database (the age check relies on ClamAV's documented `--fail-if-cvd-older-than`).

Extension lists follow the types Outlook blocks by default plus the disk-image and shortcut types used to get around the web mark.

Override from `config.local.json` (`checks -> download_guard -> policy`):
`{"rules": {"T05": {"enabled": false, "severity": "LOW"}}, "classes": {"script": ["ps1", "vbs"]}}` (a class list replaces the shipped one).
A mistake in a data file is listed in the check's details and the shipped value is kept; it never stops a scan.

## Limits (what this does not do)

- It sees a file after it landed. Blocking before that needs a kernel driver or a decrypting proxy; see `docs/DOWNLOAD_PROTECTION_DESIGN.md`.
- The web mark can be missing (some tools do not write it) or stripped; T09 notes risky types without one.
- Files inside a mounted disk image may not carry the mark. T07 flags the image itself.
- The signature check says the publisher signature is intact and trusted; it does not say the program is safe.
- Windows only (the mark is an NTFS stream); elsewhere the check skips.

## Footprint

The store holds only flagged files, about 0.5 KB each (estimate, not measured), rotated at `store_max_mb` (5) with `store_backups` (5) old
files. Work per scan is bounded: `max_files` (200), entries looked at (5000), `max_hash_mb_per_scan` (256), `signature_batch` (20). A file
is looked at once unless its size or time changes. Nothing is sent anywhere; the store lives in `logs/` (git-ignored).

## Packaging

Pure Python plus one data file. PyInstaller: `--add-data "download_guard/policy.toml;download_guard"`. For an installer, ship the folder and
`policy.toml`; user settings stay in `config.local.json`, the store in `logs/`.

## Tests

`tests/download_guard/`: `test_engine.py`, `test_sysmon_and_quarantine.py` and `test_waiting_files.py` (the package, with stand-ins) and `test_download_guard.py` (the check). Both run without Windows.
