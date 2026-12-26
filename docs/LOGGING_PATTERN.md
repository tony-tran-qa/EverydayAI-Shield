# Logging design pattern (shared with EverydayAI-Handler)

Use this for any new log that another tool or a database will read.

- One flat record per line (JSONL), one file per day, with a unique `record_id` and an ISO time with offset.
- Each source keeps a cursor (event record number or byte offset) and the time of its last record in a small state
  file, so old entries are not read again.
- Write records before moving the cursor; `record_id` stops duplicates.
- SQLite is the planned endpoint: field names are column names; load with `INSERT OR IGNORE`.
- Writing goes through one function, the only place to change for a new endpoint.
- Keep 30 days or 300 MB, delete only files the tool made, and log each deletion.

This applies to new logs. Existing logs are unchanged.
