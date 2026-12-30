# fim-checker

Zero-dependency Python CLI tool for SHA-256 file integrity baselining and config-drift detection, with JSON/CSV reporting and unit tests.

Built using only the Python standard library (`hashlib`, `pathlib`, `argparse`, `csv`, `json`, `os`, `sys`, `datetime`) so it can run on locked-down hosts without installing third-party packages.

## Demo

![fim-checker drift verification and unit tests](assets/demo-verify.png)

## Quickstart

### 1. Generate a baseline manifest
Walks a target directory, computes SHA-256 digests, and writes a JSON manifest:

```powershell
python fim_checker.py baseline --target tests\fixtures\sample_dir --manifest samples\baseline.json
```

### 2. Verify against the baseline
Compares the live directory against the saved manifest and prints a color-coded drift summary:

```powershell
python fim_checker.py verify --target tests\fixtures\sample_dir --manifest samples\baseline.json
```

Export findings to CSV and JSON at the same time:

```powershell
python fim_checker.py verify --target tests\fixtures\sample_dir --manifest samples\baseline.json --output-csv samples\drift_report.csv --output-json samples\drift_report.json
```

### 3. Run unit tests

```powershell
python -m unittest discover -s tests -t . -v
```

## Project Layout

```text
fim-checker/
├── assets/
│   └── demo-verify.png
├── samples/
│   ├── baseline.json
│   ├── drift_report.csv
│   └── drift_report.json
├── tests/
│   ├── fixtures/
│   │   └── sample_dir/
│   └── test_fim.py
├── fim_checker.py
└── README.md
```

## CLI Options

### `baseline`
| Flag | Required | Description |
| :--- | :---: | :--- |
| `--target` | Yes | Directory to walk and hash recursively. |
| `--manifest` | Yes | Output path for the generated JSON baseline. |
| `--ignore` | No | Filename to skip (repeatable). |

### `verify`
| Flag | Required | Description |
| :--- | :---: | :--- |
| `--target` | Yes | Live directory to compare against the manifest. |
| `--manifest` | Yes | Path to the saved JSON baseline manifest. |
| `--ignore` | No | Filename to skip (repeatable). |
| `--output-csv` | No | Optional path to write drift findings as CSV. |
| `--output-json` | No | Optional path to write drift findings as JSON. |
| `--no-color` | No | Disable ANSI color codes in terminal output. |

### Exit Codes (`verify`)
* `0` — No drift detected (all files `OK`).
* `1` — Drift detected (`MODIFIED`, `MISSING`, or `ADDED` files found).

## Design Decisions

* **Streaming 64 KiB Reads (`CHUNK_SIZE = 65536`):** Hashes files in fixed-size binary chunks so large files don't spike memory usage.
* **Portable POSIX Paths (`.as_posix()`):** Stores relative paths with forward slashes so baseline manifests stay portable across Windows and Linux.
* **Drift-First Sorting:** Orders findings by status priority (`MODIFIED`, `MISSING`, `ADDED`, then `OK`) and path so anomalies appear at the top.
* **Self-Drift Prevention:** Automatically ignores the manifest filename if it resides inside `--target`.
* **TTY-Safe Color & Automation Exit Codes:** Only emits ANSI colors when stdout is a TTY (unless `--no-color` is passed), making it safe for pipelines, cron/Task Scheduler jobs, and log capture.

## Known Limitations & Production Roadmap

* **Manifest Integrity:** In a real deployment, `baseline.json` must be stored off-host (immutable/read-only) or cryptographically signed (HMAC/asymmetric key) so an attacker cannot tamper with both a target file and the baseline.
* **Metadata Coverage:** Currently tracks SHA-256 content hashes and byte size; file permissions, ownership, timestamps, and symlink targets are out of scope.
* **Alerting & Scale:** Designed for single-host/CLI checks; production rollout would pair scheduled runs with SIEM ingestion (e.g., forwarding the JSON report) or an agent-based FIM.

## Sample Output

`samples/drift_report.json` (truncated):

```json
[
  {
    "path": "nginx.conf",
    "status": "MODIFIED",
    "baseline_sha256": "9fd9d97b0ba97a135899e4ff391dc4b595f84a31b94fcb863e8085837ba6559b",
    "current_sha256": "8af18fc1a31f18bf8c8a2dd546b6f329acf2779f201db80007d60b6ea1c84a3d"
  },
  {
    "path": "health.sh",
    "status": "ADDED",
    "baseline_sha256": "",
    "current_sha256": "175afb63dade47b5eac2c28a5296703b4b28c07299c7075ae0b078199273e58c"
  }
]
```
