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


def load_verified_paired_c6_case_times(
    manifest_path: str | Path, density: int, seed: int
) -> dict[str, float]:
    """Read C6 only to preserve V5's union-case C100 random draw assignment.

    This is a Phase 3 equivalence adjunct, not a Dataset C experimental input.
    """
    from .crypto import KeyRegistry
    from .final_rsu8 import build_primary_original_evidence_config
    from .trace import build_trace_bundle

    compact = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    source_bytes = Path(compact["source_manifest"]).read_bytes()
    if hashlib.sha256(source_bytes).hexdigest() != compact["source_manifest_sha256"]:
        raise ValueError("Historical paired trace manifest hash mismatch")
    source = json.loads(source_bytes)
    matches = [row for row in source["traces"]
               if int(row["density"]) == density and int(row["seed"]) == seed]
    if len(matches) != 1:
        raise ValueError("Historical paired C6 trace record missing or ambiguous")
    layout = matches[0]["layouts"]["C6"]
    archived = next(row for row in layout["archived_files"]
                    if row["source_name"] == "shared_detection_trace.jsonl")
    path = Path(layout["path"]) / archived["archive_name"]
    if hashlib.sha256(path.read_bytes()).hexdigest() != archived["archive_sha256"]:
        raise ValueError("Historical paired C6 compressed archive hash mismatch")
    checksum = hashlib.sha256()
    events = []
    previous_time = float("-inf")
    with gzip.open(path, "rb") as stream:
        for line_number, raw in enumerate(stream, 1):
            checksum.update(raw)
            if not raw.strip():
                continue
            event = event_from_dict(json.loads(raw))
            if event.seed != seed or event.detected_at < previous_time:
                raise ValueError(f"Historical paired C6 seed/time mismatch at line {line_number}")
            previous_time = event.detected_at
            events.append(event)
    if checksum.hexdigest() != archived["source_sha256"] or not events:
        raise ValueError("Historical paired C6 source hash mismatch or empty trace")
    config = build_primary_original_evidence_config()
    keys = KeyRegistry(config.security.deterministic_master_seed)
    bundle = build_trace_bundle(events, keys, window_seconds=15.0)
    return {case.case_id: float(case.opened_at) for case in bundle.rsu_cases}
