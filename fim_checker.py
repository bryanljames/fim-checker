"""Zero-dependency SHA-256 file integrity and config-drift checker.

Supports two subcommands:
  baseline - Walk a directory and write a JSON manifest of SHA-256 hashes.
  verify   - Compare the directory against a manifest and report drift.

Exit codes (verify):
  0 - No drift detected.
  1 - Added, modified, or missing files detected.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

CHUNK_SIZE = 65536


def compute_sha256(path: Path) -> str:
    """Return the hex SHA-256 digest for a file without loading it all into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_directory(root: Path, ignore_names: set[str] | None = None) -> dict[str, dict]:
    """Hash all regular files under root and return a dict keyed by relative POSIX path."""
    ignore = ignore_names or set()
    files: dict[str, dict] = {}
    root = root.resolve()

    for dirpath, _, filenames in os.walk(root):
        for name in sorted(filenames):
            if name in ignore:
                continue
            full_path = Path(dirpath) / name
            # Normalize to POSIX paths so manifests stay portable across Windows/Linux.
            rel_path = full_path.relative_to(root).as_posix()
            stat = full_path.stat()
            files[rel_path] = {
                "sha256": compute_sha256(full_path),
                "size": stat.st_size,
            }
    return files


def write_manifest(target: Path, manifest_path: Path, ignore_names: set[str]) -> int:
    """Create a baseline JSON manifest and return the count of hashed files."""
    entries = scan_directory(target, ignore_names)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root": str(target.resolve()),
        "file_count": len(entries),
        "files": entries,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return len(entries)


def compare_against_manifest(target: Path, manifest_path: Path, ignore_names: set[str]) -> list[dict]:
    """Diff live directory state against a saved manifest, returning sorted findings."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    baseline_files: dict[str, dict] = manifest.get("files", {})
    current_files = scan_directory(target, ignore_names)

    all_paths = sorted(set(baseline_files) | set(current_files))
    findings: list[dict] = []

    for rel_path in all_paths:
        in_base = rel_path in baseline_files
        in_curr = rel_path in current_files

        if in_base and not in_curr:
            status = "MISSING"
            old_hash, new_hash = baseline_files[rel_path]["sha256"], ""
        elif not in_base and in_curr:
            status = "ADDED"
            old_hash, new_hash = "", current_files[rel_path]["sha256"]
        elif baseline_files[rel_path]["sha256"] != current_files[rel_path]["sha256"]:
            status = "MODIFIED"
            old_hash = baseline_files[rel_path]["sha256"]
            new_hash = current_files[rel_path]["sha256"]
        else:
            status = "OK"
            old_hash = new_hash = current_files[rel_path]["sha256"]

        findings.append({
            "path": rel_path,
            "status": status,
            "baseline_sha256": old_hash,
            "current_sha256": new_hash,
        })

    # Sort drifted entries before OK so analysts see changes at the top.
    priority = {"MODIFIED": 0, "MISSING": 1, "ADDED": 2, "OK": 3}
    findings.sort(key=lambda row: (priority[row["status"]], row["path"]))
    return findings


def write_csv(findings: list[dict], output_path: Path) -> None:
    """Export drift findings to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["status", "path", "baseline_sha256", "current_sha256"]
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings)


def write_json(findings: list[dict], output_path: Path) -> None:
    """Export drift findings to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")


def print_summary(findings: list[dict], use_color: bool) -> int:
    """Print aligned drift summary and return the total count of drifted files."""
    counts = {"OK": 0, "MODIFIED": 0, "ADDED": 0, "MISSING": 0}
    for row in findings:
        counts[row["status"]] += 1

    colors = {
        "MODIFIED": "\033[93m",
        "MISSING": "\033[91m",
        "ADDED": "\033[96m",
        "OK": "\033[92m",
        "RESET": "\033[0m",
    }

    print("FILE INTEGRITY SUMMARY")
    print("-" * 64)
    print(f"  OK: {counts['OK']}  |  MODIFIED: {counts['MODIFIED']}  |  ADDED: {counts['ADDED']}  |  MISSING: {counts['MISSING']}\n")
    print(f"  {'STATUS':<10} {'PATH'}")
    print("  " + "-" * 62)

    for row in findings:
        status = row["status"]
        label = f"{colors[status]}{status:<10}{colors['RESET']}" if use_color else f"{status:<10}"
        print(f"  {label} {row['path']}")

    return counts["MODIFIED"] + counts["ADDED"] + counts["MISSING"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SHA-256 file integrity and config-drift checker.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    base = subparsers.add_parser("baseline", help="Generate a SHA-256 JSON manifest for a directory.")
    base.add_argument("--target", required=True, type=Path, help="Directory to baseline.")
    base.add_argument("--manifest", required=True, type=Path, help="Output JSON manifest path.")
    base.add_argument("--ignore", action="append", default=[], help="Filename to skip (repeatable).")

    ver = subparsers.add_parser("verify", help="Verify a directory against a saved JSON manifest.")
    ver.add_argument("--target", required=True, type=Path, help="Directory to verify.")
    ver.add_argument("--manifest", required=True, type=Path, help="Saved JSON manifest path.")
    ver.add_argument("--ignore", action="append", default=[], help="Filename to skip (repeatable).")
    ver.add_argument("--output-csv", type=Path, help="Optional CSV report path.")
    ver.add_argument("--output-json", type=Path, help="Optional JSON report path.")
    ver.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Automatically ignore the manifest file itself if it lives inside --target.
    ignore_names = set(args.ignore) | {args.manifest.name}

    if args.command == "baseline":
        count = write_manifest(args.target, args.manifest, ignore_names)
        print(f"Baseline written to {args.manifest} ({count} files hashed).")
        return 0

    findings = compare_against_manifest(args.target, args.manifest, ignore_names)
    use_color = (not args.no_color) and sys.stdout.isatty()
    drift_count = print_summary(findings, use_color)

    if args.output_csv:
        write_csv(findings, args.output_csv)
        print(f"\n  CSV  -> {args.output_csv}")
    if args.output_json:
        write_json(findings, args.output_json)
        print(f"  JSON -> {args.output_json}")

    return 1 if drift_count > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
