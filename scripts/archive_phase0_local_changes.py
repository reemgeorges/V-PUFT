"""Stream historical uncommitted files into a recoverable local ZIP archive."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import zipfile
from pathlib import Path


def digest(stream) -> str:
    checksum = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        checksum.update(block)
    return checksum.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--current-worktree", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    current = args.current_worktree.resolve()
    rows = [r for r in csv.DictReader(args.inventory.open(encoding="utf-8", newline=""))
            if r["category"] == "local_git_change" and Path(r["source"]).resolve() != current]
    source_bytes = sum(int(r["bytes"]) for r in rows)
    free = shutil.disk_usage(args.archive.parent).free
    if free < source_bytes + 20_000_000_000:
        raise RuntimeError(f"Need source size plus 20 GB reserve; free={free}, source={source_bytes}")
    if args.archive.exists():
        raise FileExistsError(args.archive)
    members = []
    with zipfile.ZipFile(args.archive, "x", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=3, allowZip64=True) as archive:
        for row in rows:
            path = Path(row["path"])
            root = Path(row["source"])
            root_key = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:8]
            member = f"{root.name}-{root_key}/{path.relative_to(root).as_posix()}"
            if path.stat().st_size != int(row["bytes"]):
                raise RuntimeError(f"File changed during archival: {path}")
            archive.write(path, member)
            members.append({"member": member, "source": str(path), "bytes": int(row["bytes"]),
                            "sha256": row["sha256"]})
    with zipfile.ZipFile(args.archive) as archive:
        bad_member = archive.testzip()
        if bad_member is not None:
            raise RuntimeError(f"ZIP CRC failed: {bad_member}")
        if set(archive.namelist()) != {r["member"] for r in members}:
            raise RuntimeError("ZIP membership mismatch")
        # Test actual extraction through the same API a recovery would use.
        for row in (members[0], members[len(members) // 2], members[-1]):
            with archive.open(row["member"]) as stream:
                if digest(stream) != row["sha256"]:
                    raise RuntimeError(f"Recovered content hash mismatch: {row['member']}")
    with args.archive.open("rb") as stream:
        archive_sha = digest(stream)
    result = {"archive": str(args.archive.resolve()), "sha256": archive_sha,
              "archive_bytes": args.archive.stat().st_size, "source_bytes": source_bytes,
              "file_count": len(members), "crc_passed": True,
              "sample_extraction_sha256_passed": True, "members": members}
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: result[key] for key in result if key != "members"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
