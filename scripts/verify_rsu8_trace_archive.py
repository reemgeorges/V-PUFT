"""Read-only, streaming verification of the frozen C6/C8 RSU8 trace archive."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path


def digest(path: Path, *, compressed: bool = False) -> tuple[str, int]:
    checksum = hashlib.sha256()
    size = 0
    opener = gzip.open if compressed else Path.open
    with opener(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
            size += len(block)
    return checksum.hexdigest(), size


def verify(manifest_path: Path) -> dict:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    failures: list[str] = []
    checked = {"trace_pairs": 0, "layouts": 0, "archives": 0,
               "plain_files": 0, "scenario_files": 0}
    seen_pairs: set[tuple[int, int]] = set()
    for pair in manifest["traces"]:
        key = (int(pair["density"]), int(pair["seed"]))
        if key in seen_pairs:
            failures.append(f"duplicate trace pair: {key}")
        seen_pairs.add(key)
        checked["trace_pairs"] += 1
        if set(pair["layouts"]) != {"C6", "C8"}:
            failures.append(f"missing or extra layout: {key}")
        for layout_name, layout in pair["layouts"].items():
            checked["layouts"] += 1
            directory = Path(layout["path"])
            for item in layout["archived_files"]:
                path = directory / item["archive_name"]
                try:
                    archive_hash, archive_size = digest(path)
                    source_hash, source_size = digest(path, compressed=True)
                    if (archive_hash != item["archive_sha256"]
                            or archive_size != item["archive_bytes"]
                            or source_hash != item["source_sha256"]
                            or source_size != item["source_bytes"]):
                        failures.append(f"archive mismatch: {key} {layout_name} {path.name}")
                    checked["archives"] += 1
                except (OSError, EOFError) as exc:
                    failures.append(f"unreadable archive: {path}: {exc}")
            for name, expected in layout["plain_files"].items():
                path = directory / name
                try:
                    actual, _ = digest(path)
                    if actual != expected:
                        failures.append(f"plain file mismatch: {key} {layout_name} {name}")
                    checked["plain_files"] += 1
                except OSError as exc:
                    failures.append(f"unreadable plain file: {path}: {exc}")
    seen_scenarios: set[tuple[int, str]] = set()
    for scenario in manifest["scenarios"]:
        key = (int(scenario["density"]), str(scenario["layout"]))
        if key in seen_scenarios:
            failures.append(f"duplicate scenario: {key}")
        seen_scenarios.add(key)
        directory = Path(scenario["path"])
        for name, expected in scenario["file_sha256"].items():
            path = directory / name
            try:
                actual, _ = digest(path)
                if actual != expected:
                    failures.append(f"scenario file mismatch: {key} {name}")
                checked["scenario_files"] += 1
            except OSError as exc:
                failures.append(f"unreadable scenario file: {path}: {exc}")
    return {"manifest": str(manifest_path.resolve()), "manifest_sha256": digest(manifest_path)[0],
            "checked": checked, "failures": failures, "status": "verified" if not failures else "failed"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = verify(args.manifest)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
