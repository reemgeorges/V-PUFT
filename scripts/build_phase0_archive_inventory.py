"""Inventory local historical changes without modifying their worktrees."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def sha256(path: Path) -> str:
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def git(root: Path, *args: str) -> bytes:
    return subprocess.check_output(
        ["git", "-c", f"safe.directory={root.as_posix()}", "-C", str(root), *args],
        stderr=subprocess.PIPE,
    )


def worktrees(root: Path) -> list[Path]:
    result = []
    for line in git(root, "worktree", "list", "--porcelain").decode().splitlines():
        if line.startswith("worktree "):
            result.append(Path(line[9:]))
    return result


def changed_files(root: Path) -> list[tuple[str, Path]]:
    raw = git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    tokens = raw.split(b"\0")
    output = []
    i = 0
    while i < len(tokens) and tokens[i]:
        token = tokens[i].decode("utf-8", errors="surrogateescape")
        status, relative = token[:2], token[3:]
        if status[0] in "RC" or status[1] in "RC":
            i += 1  # consume the second path of a rename/copy
        path = root / relative
        if path.is_file():
            output.append((status, path))
        i += 1
    return output


def record(category: str, path: Path, *, status: str = "", source: str = "") -> dict:
    return {"category": category, "path": str(path.resolve()), "git_status": status,
            "bytes": path.stat().st_size, "sha256": sha256(path), "source": source}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--trace-manifest", required=True, type=Path)
    parser.add_argument("--backup", required=True, type=Path)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    rows: list[dict] = []
    errors: list[str] = []
    backup_manifest = json.loads((args.backup / "manifest.json").read_text(encoding="utf-8-sig"))
    for root in worktrees(args.repo):
        try:
            for status, path in changed_files(root):
                rows.append(record("local_git_change", path, status=status, source=str(root)))
        except (OSError, subprocess.CalledProcessError) as exc:
            errors.append(f"worktree {root}: {exc}")
    for item in backup_manifest:
        path = args.backup / item["worktree"] / "files" / item["relative_path"]
        if path.is_file():
            row = record("preintegration_backup", path, source=str(args.backup))
            if row["sha256"].lower() != item["sha256"].lower() or row["bytes"] != item["bytes"]:
                errors.append(f"backup mismatch: {path}")
            rows.append(row)
        else:
            errors.append(f"backup missing: {path}")
    trace = json.loads(args.trace_manifest.read_text(encoding="utf-8"))
    rows.append(record("trace_manifest", args.trace_manifest))
    for pair in trace["traces"]:
        for layout in pair["layouts"].values():
            directory = Path(layout["path"])
            for item in layout["archived_files"]:
                path = directory / item["archive_name"]
                rows.append({"category": "verified_trace_archive", "path": str(path),
                             "git_status": "", "bytes": item["archive_bytes"],
                             "sha256": item["archive_sha256"], "source": str(args.trace_manifest)})
            for name, digest in layout["plain_files"].items():
                path = directory / name
                rows.append({"category": "verified_trace_plain", "path": str(path),
                             "git_status": "", "bytes": path.stat().st_size if path.is_file() else -1,
                             "sha256": digest, "source": str(args.trace_manifest)})
    if args.bundle.is_file():
        rows.append(record("git_bundle", args.bundle))
    else:
        errors.append(f"bundle missing: {args.bundle}")
    args.output.mkdir(parents=True, exist_ok=True)
    fields = ("category", "path", "git_status", "bytes", "sha256", "source")
    with (args.output / "ARCHIVE_INVENTORY.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    manifest = {"created_utc": datetime.now(timezone.utc).isoformat(),
                "trace_archive_verification": "docs/rsu8_hrw/PHASE0_ARCHIVE_VERIFICATION.json",
                "entries": rows, "errors": errors}
    (args.output / "ARCHIVE_SHA256_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"entries": len(rows), "errors": errors,
                      "categories": {category: sum(r["category"] == category for r in rows)
                                     for category in sorted({r["category"] for r in rows})}}, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
