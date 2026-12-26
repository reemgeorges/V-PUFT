"""Isolated, real two-stage C8 documentary run; never writes campaign outputs.

The protocol stage selects one complete case from a newly generated 20-vehicle
trace. This is a demonstration, not a new experimental cell or metric.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, is_dataclass, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vpuft.architectures.hrw_ps import DistributedHRWPSVPUFT
from vpuft.crypto import KeyRegistry
from vpuft.final_cell_config import build_effective_cell_config
from vpuft.final_rsu8 import build_hrw_ps_config
from vpuft.hrw_assignment import canonical_subject_id, rank_validators
from vpuft.sumo.runner import run_sumo_trace
from vpuft.trace import build_trace_bundle, read_events_jsonl

SEED = 710002
DENSITY = 20
CASE_ID = "case-urban_roundabout-710002-veh_000-w0000"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resource_gate(output: Path) -> None:
    import ctypes

    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("memory_load", ctypes.c_ulong),
                    ("total_phys", ctypes.c_ulonglong), ("avail_phys", ctypes.c_ulonglong),
                    ("total_page", ctypes.c_ulonglong), ("avail_page", ctypes.c_ulonglong),
                    ("total_virtual", ctypes.c_ulonglong), ("avail_virtual", ctypes.c_ulonglong),
                    ("avail_extended", ctypes.c_ulonglong)]

    memory = MemoryStatus()
    memory.length = ctypes.sizeof(memory)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
        raise RuntimeError("Cannot determine available RAM")
    free_disk = shutil.disk_usage(output).free
    print(f"RESOURCE GATE | free RAM={memory.avail_phys / 2**30:.2f} GiB | "
          f"free disk={free_disk / 2**30:.2f} GiB", flush=True)
    if memory.avail_phys < 2 * 2**30 or free_disk < 20_000_000_000:
        raise RuntimeError("Approved 2 GiB RAM / 20 GB storage gate did not pass")


def frozen_row(profile: str) -> dict:
    with (ROOT / "results/final_hrw_ps_closure_v1/RUN_MANIFEST.csv").open(
        newline="", encoding="utf-8"
    ) as stream:
        matches = [row for row in csv.DictReader(stream)
                   if row["architecture"] == "A2"
                   and row["stage"] == ("primary" if profile == "normal" else "fault")
                   and row["fault_profile"] == profile
                   and int(row["density"]) == DENSITY
                   and int(row["seed"]) == SEED]
    if len(matches) != 1:
        raise RuntimeError(f"Expected one frozen {profile} row, found {len(matches)}")
    return matches[0]


def encode(value):
    if is_dataclass(value):
        return encode(asdict(value))
    if isinstance(value, dict):
        return {key: encode(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [encode(item) for item in value]
    if hasattr(value, "value"):
        return value.value
    return value


def sumo_stage(output: Path, *, visual_enhancement: bool = False) -> None:
    resource_gate(output)
    # This verified C8 density-20 scenario contains the 20 explicit vehicles,
    # 35% attack schedule, and eight approved RSU positions. The repository's
    # generic urban_roundabout scenario is an older six-RSU template.
    source = ROOT / "sumo/c8_documentary_20"
    scenario = output / "scenario_c8"
    trace_dir = output / "sumo_live"
    if scenario.exists() or trace_dir.exists():
        raise FileExistsError("Documentary scenario or trace exists; choose a fresh directory")
    shutil.copytree(source, scenario)
    sumocfg = scenario / "urban_roundabout.sumocfg"
    xml = sumocfg.read_text(encoding="utf-8")
    if "<gui_only><delay value=\"800\"/></gui_only>" not in xml:
        raise RuntimeError("The approved C8 documentary GUI delay is absent")
    if visual_enhancement:
        # GUI display only: enlarge existing vehicle and POI glyphs. The
        # mobility, attack, detector, evidence, and protocol inputs stay fixed.
        (scenario / "viewsettings_documentary.xml").write_text(
            """<viewsettings>
  <scheme name="documentary_C8">
    <vehicles vehicleMode="0" vehicleQuality="2" vehicle_minSize="8.00" vehicle_exaggeration="1.50" vehicle_constantSize="1" vehicleName_show="0"/>
    <pois poi_minSize="8.00" poi_exaggeration="1.50" poi_constantSize="1" poiName_show="1" poiName_size="150.00" poiName_color="0,80,130" poiName_constantSize="1"/>
  </scheme>
</viewsettings>
""", encoding="utf-8")
        xml = xml.replace("<gui_only><delay value=\"800\"/></gui_only>",
                          "<gui_only><delay value=\"800\"/><gui-settings-file value=\"viewsettings_documentary.xml\"/></gui_only>")
        sumocfg.write_text(xml, encoding="utf-8")
        # SUMO netconvert shifts original coordinates by netOffset. The
        # scientific detector already applies this offset to rsus.json; the
        # old POI file did not. Correct only the display POIs here.
        location = ET.parse(scenario / "urban_roundabout.net.xml").getroot().find("location")
        if location is None:
            raise RuntimeError("Network location offset unavailable")
        offset_x, offset_y = (float(part) for part in location.attrib["netOffset"].split(","))
        rsus = json.loads((scenario / "rsus.json").read_text(encoding="utf-8"))
        if len(rsus) != 8:
            raise RuntimeError("Documentary scenario must have eight RSUs")
        lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<additional>"]
        for item in rsus:
            color = "0,180,210" if int(item["id"].split("-")[1]) <= 5 else "180,100,240"
            lines.append(f'  <poi id="{item["id"]}" x="{float(item["x"])+offset_x:.3f}" '
                         f'y="{float(item["y"])+offset_y:.3f}" color="{color}" '
                         'layer="10" type="RSU"/>')
        lines.append("</additional>")
        (scenario / "rsus.add.xml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    config = build_hrw_ps_config()
    config = replace(config, sumo=replace(config.sumo, use_gui=True))
    print("STAGE 1 | ACTUAL SUMO-GUI + TraCI | Scenario 5 / C8", flush=True)
    print("Density 20 | Seed 710002 | RSU-1..5 validators | RSU-6..8 sensing-only", flush=True)
    print("GUI wall delay=800 ms/step; enlarged GUI glyphs", visual_enhancement,
          "; scientific simulation settings unchanged", flush=True)
    report = run_sumo_trace(config, scenario_directory=scenario,
                            output_directory=trace_dir, seed=SEED)
    trace = trace_dir / "shared_detection_trace.jsonl"
    print("SUMO/TraCI COMPLETE", json.dumps(report["counts"], ensure_ascii=False), flush=True)
    print("RAW DETECTION TRACE SHA256", sha256(trace), flush=True)


def protocol_stage(output: Path) -> None:
    resource_gate(output)
    trace = output / "sumo_live/shared_detection_trace.jsonl"
    if not trace.exists():
        raise FileNotFoundError("The live SUMO/TraCI trace must exist first")
    target = output / "protocol_selected_case"
    if target.exists():
        raise FileExistsError("Documentary protocol output exists; do not overwrite")
    events = read_events_jsonl(trace)
    row = frozen_row("normal")
    config, _ = build_effective_cell_config(row)
    keys = KeyRegistry(config.security.deterministic_master_seed)
    bundle = build_trace_bundle(events, keys, window_seconds=15.0)
    selected = [case for case in bundle.rsu_cases if case.case_id == CASE_ID]
    if len(selected) != 1:
        raise RuntimeError(f"Expected one complete selected case; found {len(selected)}")
    case = selected[0]
    ranking = rank_validators(canonical_subject_id(case.pseudonym), tuple(config.pbft.validators))
    print("STAGE 2 | ACTUAL V-PUFT HRW-PS CODE | one complete case", flush=True)
    print("This is an isolated documentary selection, not a Dataset C cell", flush=True)
    print("Trace SHA256", sha256(trace), "| raw events", len(events), flush=True)
    print("Case", CASE_ID, "| attestations", len(case.attestations), flush=True)
    print("Recorded attack", case.attack_type.value, "| vehicle", case.vehicle_id, flush=True)
    print("Recorded roots", len({item.observation_root_id for item in case.attestations}),
          "| sources", sorted({item.source_id for item in case.attestations}), flush=True)
    print("Frozen evidence weights", encode(config.weights), flush=True)
    print("HRW primary", ranking[0], "| standby", ranking[1], "| QB", config.pbft.resolved_quorum, "/5", flush=True)
    target.mkdir()
    results = {}
    for profile in ("normal", "coordinator_crash"):
        resource_gate(output)
        profile_row = frozen_row(profile)
        profile_config, settings = build_effective_cell_config(profile_row)
        architecture = DistributedHRWPSVPUFT(
            profile_config, keys, settings=settings, diagnostic_events_enabled=True)
        print("RUNNING", profile, "with original signed attestations", flush=True)
        result = architecture.run(selected, SEED)
        profile_dir = target / profile
        profile_dir.mkdir()
        for name in ("decisions", "messages", "consensus", "evidence_rows", "diagnostic_events", "extension_metrics"):
            value = encode(getattr(result, name))
            (profile_dir / f"{name}.json").write_text(
                json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
        decisions = [encode(item) for item in result.decisions]
        consensus = [encode(item) for item in result.consensus]
        messages = [encode(item) for item in result.messages]
        diagnostic = [encode(item) for item in result.diagnostic_events]
        message_types = sorted({item["message_type"] for item in messages})
        summary = {"profile": profile, "case_id": CASE_ID, "decision": decisions[0] if decisions else None,
                   "consensus": consensus, "message_types": message_types,
                   "recovery_events": [item for item in diagnostic if "recover" in item.get("event", "")],
                   "message_count": len(messages)}
        results[profile] = summary
        print("RECORDED", profile, "decision", summary["decision"]["new_state"] if decisions else "none",
              "reason", summary["decision"]["reason"] if decisions else "none", flush=True)
        if decisions:
            metadata = decisions[0]["metadata"]
            print("QE roots", metadata.get("independent_roots"), "suppressed", metadata.get("correlated_suppressed"),
                  "expired", metadata.get("expired_evidence"), "margin", decisions[0]["decision_margin"], flush=True)
            print("Validator rechecks", metadata.get("validator_checks_passed"), "/",
                  metadata.get("validator_checks_total"), "| ledger at",
                  decisions[0].get("ledger_available_at"), flush=True)
        for item in consensus:
            print("PBFT", item.get("reason"), "PREPARE", item.get("prepare_votes"),
                  "COMMIT", item.get("commit_votes"), "QB=4/5", flush=True)
        print("MESSAGE TYPES", ", ".join(message_types), flush=True)
        print("RECOVERY EVENTS", len(summary["recovery_events"]), flush=True)
        for item in summary["recovery_events"][:6]:
            print("RECOVERY", item.get("event"), "at", item.get("at"),
                  "source", item.get("source_rsu"),
                  "attestations", len(item.get("attestation_ids", [])), flush=True)
        time.sleep(3)  # Only slows the documentary console for legibility.
    (target / "documentary_summary.json").write_text(
        json.dumps({"seed": SEED, "density": DENSITY, "trace_sha256": sha256(trace),
                    "case_id": CASE_ID, "ranking": ranking, "results": results},
                   ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    print("DOCUMENTARY PROTOCOL COMPLETE; Dataset B/C untouched", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=("sumo", "protocol"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--visual-enhancement", action="store_true")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if args.stage == "sumo":
        sumo_stage(output, visual_enhancement=args.visual_enhancement)
    else:
        protocol_stage(output)
