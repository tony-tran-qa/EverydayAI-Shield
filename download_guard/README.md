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
| `sources.py` | `FolderSource` (polling, bounded, remembers what it saw) | add a source with `poll() -> list[FileEvent]`, for example one reading Sysmon event 15 |
| `enrich.py` | The four enrichers | add a class with `begin(events)` and `enrich(event)` |
| `detectors.py` | `TypeTriage` (rules T01-T10, S01-S03), `LocalHashList` (D01, D02) | add a class with `inspect(event) -> list[Finding]`; an optional engine (eShield On-Demand scan, ClamAV, YARA) is just another detector |
| `engines.py` | `EShieldOnDemand` (rules E01, E02): scans a new web-marked program, archive or script with the Microsoft Defender command-line scanner, detection only | another engine (ClamAV, YARA) is one more class with `begin(events)` and `inspect(event)` |
| `responders.py` | `AlertOnly` (changes nothing) | a quarantine responder is a later, opt-in step: it would change files |
| `store.py` | `JsonlStore` (size-rotated JSON lines) | a `SqliteStore` needs only `append`, `recent`, `keys` |
| `pipeline.py` | Wires the parts; failures in one part never stop a scan | nothing to change |

## Rules (policy.toml)

T01 program from the web, T02 file is not what its name says, T03 double extension, T04 hidden text-direction character, T05 script, T06 shortcut,
T07 disk image, T08 macro document, T09 risky type without a web mark, T10 download from a bare IP address, S01 unsigned program from the web,
S02 broken or untrusted signature, S03 signed program (info), D01 your known-bad hash, D02 your allow list (silences the file).
E01 the eShield On-Demand scan found a threat (HIGH), E02 it could not scan the file (LOW).

## eShield On-Demand

A scan of each new web-marked program, archive or script, run once per file with `MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation`
(the Microsoft Defender command-line scanner; detection only, nothing is removed, quarantined or sent anywhere by eShield). `on_demand_scan`:
`auto` (default) runs only while Defender is the active antivirus, `always` also runs it in passive mode (for testing; Microsoft's pages disagree on
whether passive mode scans on demand, so this is not verified on a PC with another antivirus active), `off` never. Bounded per poll by
`on_demand_max_scans` (5), `on_demand_timeout_seconds` (60 per file), `on_demand_total_seconds` (150) and `on_demand_max_file_mb` (256). The tray menu has a
tick item "eShield On-Demand": on = the download guard is enabled and `on_demand_scan` is not `off`; unticking sets only `on_demand_scan` to `off`.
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

`tests/test_download_guard.py` (package, pure logic with fakes) and `tests/test_check_download_guard.py` (the adapter). Both run without Windows.
