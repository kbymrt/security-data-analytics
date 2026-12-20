# Security Data Analytics
A reproducible log analysis pipeline inspired by database, SQL injection prevention, and ELK coursework. The standalone implementation is Python and SQLite, with parameterized SQL and deliberately synthetic data.

```mermaid
flowchart LR
  A[Access log] --> P[Parser and validation]
  P -->|valid| S[(SQLite)]
  P -->|invalid| Q[Rejected count]
  S --> R[Status aggregation]
  S --> D[Repeated access denial]
  D --> J[JSON report]
  R --> J
```
## Run
```sh
python analyze.py samples/access.log
python -m unittest -v
```
Expected: four accepted rows, one rejected line, HTTP 200/401/403 counts, and one source with three denied requests. The threshold applies across the supplied file, not a time window. Use a dedicated database if specifying --db; the events table is replaced on each run.

## Design choices
- Parse timestamps and status; remove query strings to reduce exposure.
- Store clean fields with bound parameters, never SQL string concatenation.
- Keep IP addresses and paths in the local database; redact or hash as appropriate before sharing real data.
- Report access-denial clusters as triage candidates, not definite attacks.
- [Integration roadmap](docs/integration.md)

This is newly reconstructed, AI-assisted portfolio code. Synthetic fixture results are not production telemetry. MongoDB and Elasticsearch ingestion are planned, not currently implemented.
