"""Read archived C8 detection events with per-replay input verification."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

from .domain import DetectionEvent
from .trace import event_from_dict


def load_verified_c8_events(
    manifest_path: str | Path, density: int, seed: int
) -> tuple[list[DetectionEvent], str]:
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    matches = [row for row in manifest["traces"]
               if int(row["density"]) == density and int(row["seed"]) == seed]
    if len(matches) != 1 or matches[0]["layout"] != "C8":
        raise ValueError(f"Expected exactly one C8 trace for {density}/{seed}")
    record = matches[0]
    input_hashes = record["input_source_sha256"]
    canonical = json.dumps(input_hashes, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode("utf-8")
    if hashlib.sha256(canonical).hexdigest() != record["trace_hash"]:
        raise ValueError("C8 trace identity hash mismatch")
    path = Path(record["path"]) / "shared_detection_trace.jsonl.gz"
    checksum = hashlib.sha256()
    events = []
    previous_time = float("-inf")
    with gzip.open(path, "rb") as stream:
        for line_number, raw in enumerate(stream, 1):
            checksum.update(raw)
            if not raw.strip():
                continue
            try:
                event = event_from_dict(json.loads(raw))
            except Exception as exc:
                raise ValueError(f"Invalid C8 trace line {line_number}: {exc}") from exc
            if event.seed != seed or event.detected_at < previous_time:
                raise ValueError(f"C8 seed or time-order mismatch at line {line_number}")
            previous_time = event.detected_at
            events.append(event)
    expected = input_hashes["shared_detection_trace.jsonl.gz"]
    if checksum.hexdigest() != expected:
        raise ValueError(f"C8 source hash mismatch for {density}/{seed}")
    if not events:
        raise ValueError(f"Empty C8 trace for {density}/{seed}")
    return events, record["trace_hash"]
