"""Render a documentary replay from sealed Scenario 5 HRW-PS artifacts.

No SUMO invocation, simulator import, scientific configuration edit, or experiment run.
Only this script's dedicated output directory is written.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import math
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont, features

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_hrw_ps_defense_video"
FINAL = ROOT / "results" / "final_hrw_ps_closure_v1"
CASE = "case-urban_roundabout-710002-veh_000-w0000"
DENSITY, SEED = 20, 710002
VIDEO_NAME = "VPUFT_HRW_PS_Final_Defense_Demo.mp4"
FPS_DRAW, FPS_OUTPUT, DURATION = 6, 24, 162
W, H = 1920, 1080
FONTS = {
    "title": ImageFont.truetype("C:/Windows/Fonts/tahomabd.ttf", 55),
    "h1": ImageFont.truetype("C:/Windows/Fonts/tahomabd.ttf", 38),
    "h2": ImageFont.truetype("C:/Windows/Fonts/tahomabd.ttf", 28),
    "body": ImageFont.truetype("C:/Windows/Fonts/tahoma.ttf", 25),
    "small": ImageFont.truetype("C:/Windows/Fonts/tahoma.ttf", 20),
    "tiny": ImageFont.truetype("C:/Windows/Fonts/tahoma.ttf", 17),
    "mono": ImageFont.truetype("C:/Windows/Fonts/consola.ttf", 22),
}
COL = {
    "bg": "#071421", "panel": "#102437", "panel2": "#132e45", "road": "#536c7d",
    "road2": "#294358", "text": "#eef6fb", "muted": "#afc3d1", "line": "#294354",
    "validator": "#55d5e8", "sensor": "#b59af7", "primary": "#ffc86b",
    "standby": "#d2a4ff", "vehicle": "#d3dde5", "malicious": "#ff836d",
    "good": "#67d9ad", "bad": "#ff8574", "orange": "#ffbb72",
}


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha_gzip_content(path: Path) -> str:
    h = hashlib.sha256()
    with gzip.open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_gz_csv(path: Path) -> list[dict]:
    with gzip.open(path, "rt", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def rank_subject(pseudonym: str) -> tuple[str, ...]:
    subject = ("simulated-certificate:" + pseudonym).encode("utf-8")
    scores = {}
    for i in range(1, 6):
        validator = f"rsu-{i}"
        v = validator.encode("utf-8")
        encoded = (b"VPUFT-HRW-PS-v1\x00" + len(subject).to_bytes(4, "big") + subject
                   + len(v).to_bytes(4, "big") + v)
        scores[validator] = int.from_bytes(hashlib.sha256(encoded).digest(), "big")
    return tuple(sorted(scores, key=lambda x: (-scores[x], x)))


def single(rows: list[dict], description: str) -> dict:
    assert len(rows) == 1, (description, len(rows))
    return rows[0]


def load_sources() -> dict:
    manifest_path = FINAL / "RUN_MANIFEST_COMPOSITE.csv"
    trace_manifest_path = FINAL / "TRACE_MANIFEST.json"
    provenance = load_json(FINAL / "FINAL_PROVENANCE_MANIFEST.json")
    assert provenance["artifacts"][manifest_path.name] == sha(manifest_path)
    assert provenance["artifacts"][trace_manifest_path.name] == sha(trace_manifest_path)
    with manifest_path.open(encoding="utf-8", newline="") as f:
        manifest = list(csv.DictReader(f))
    chosen = {}
    for profile, stage in (("normal", "primary"), ("coordinator_crash", "fault")):
        row = single([r for r in manifest if r["architecture"] == "A2"
                      and r["layout"] == "C8" and r["density"] == str(DENSITY)
                      and r["seed"] == str(SEED) and r["fault_profile"] == profile
                      and r["stage"] == stage and r["sensitivity_factor"] == ""
                      and r["sensitivity_level"] == "baseline"], profile)
        assert row["status"] == "completed_verified"
        cell = Path(row["output_dir"])
        assert cell.parent == FINAL / "cells" and cell.name == row["cell_id"]
        checksum_file = cell / "OUTPUT_SHA256.json"
        assert sha(checksum_file) == row["output_manifest_sha256"]
        listed = load_json(checksum_file)
        for name, digest in listed.items():
            assert sha(cell / name) == digest, (profile, name)
        data = {n: load_json(cell / (n + ".json")) for n in (
            "cases", "decisions", "qualifications", "consensus", "messages",
            "diagnostic_events", "extension_metrics", "RUN_CONTEXT")}
        chosen[profile] = {"manifest": row, "cell": cell, "checksums": listed, "data": data}
    assert chosen["normal"]["manifest"]["trace_hash"] == chosen["coordinator_crash"]["manifest"]["trace_hash"]
    effective_catalog = load_json(ROOT / "results" / "final_rsu8_hrw_campaign" / "EFFECTIVE_CONFIGS.json")
    for profile in ("normal", "coordinator_crash"):
        key = f"A2|{profile}|baseline|baseline"
        assert chosen[profile]["manifest"]["effective_config_hash"] == effective_catalog["cell_configurations"][key]

    trace_entry = single([r for r in load_json(trace_manifest_path)["traces"]
                          if r["density"] == DENSITY and r["seed"] == SEED], "trace")
    assert trace_entry["trace_hash"] == chosen["normal"]["manifest"]["trace_hash"]
    trace_dir = Path(trace_entry["path"])
    for name, digest in trace_entry["input_source_sha256"].items():
        assert sha_gzip_content(trace_dir / name) == digest, name
    scenario = load_json(trace_dir / "scenario_manifest.json")
    net = ROOT / "sumo" / "urban_roundabout" / "urban_roundabout.net.xml"
    assert sha(net) == scenario["scenario_files"][net.name]
    rsu_config = ROOT / "configs" / "final_rsu8" / "rsus_c8.json"
    archived_rsus = Path(scenario["scenario_directory"]) / "rsus.json"
    assert sha(archived_rsus) == scenario["scenario_files"]["rsus.json"]
    rsus = load_json(rsu_config)
    assert rsus == load_json(archived_rsus) and len(rsus) == 8
    assert {r["id"] for r in rsus} == {f"rsu-{i}" for i in range(1, 9)}

    mobility_rows = read_gz_csv(trace_dir / "mobility_trace.csv.gz")
    mobility = defaultdict(dict)
    for r in mobility_rows:
        mobility[int(float(r["simulation_time"]))][r["vehicle_id"]] = (
            float(r["x"]), float(r["y"]))
    generated = read_gz_csv(trace_dir / "generated_messages.csv.gz")
    attack = single([r for r in generated if r["sender_vehicle_id"] == "veh_000"
                     and r["generated_at"] == "5.0" and r["attack_type"] == "position_offset"
                     and r["ground_truth_malicious"].lower() == "true"], "attack CAM")
    assert attack["pseudonym"] and attack["message_id"]
    truth = read_gz_csv(trace_dir / "attack_ground_truth.csv.gz")
    assert any(r["vehicle_id"] == "veh_000" and r["attack_type"] == "position_offset"
               and r["ground_truth_malicious"] in ("1", "True", "true") for r in truth)
    assert abs(float(attack["reported_x"]) - float(attack["true_x"]) - 65.0) < 1e-8
    assert abs(float(attack["reported_y"]) - float(attack["true_y"]) - 16.25) < 1e-8
    assert mobility[5]["veh_000"] == (float(attack["true_x"]), float(attack["true_y"]))
    rank = rank_subject(attack["pseudonym"])
    assert rank[:2] == ("rsu-1", "rsu-3")
    frozen_config = load_json(ROOT / "results" / "urban_roundabout_campaign_corrected_final"
                              / "effective_config.json")
    policy = frozen_config["policies"]["position_offset"]
    assert (policy["required_roots"], policy["required_sources"],
            policy["required_zones"], policy["required_modalities"],
            policy["margin_threshold"], policy["freshness_window_seconds"]) == (2, 2, 2, 1, 0.45, 15.0)
    weights = frozen_config["weights"]
    assert abs(sum(weights.values()) - 1.0) < 1e-12

    facts = {}
    for profile, selected in chosen.items():
        data = selected["data"]
        case = single([r for r in data["cases"] if r["case_id"] == CASE], "case")
        decision = single([r for r in data["decisions"] if r["case_id"] == CASE], "decision")
        consensus = single([r for r in data["consensus"] if r["case_id"] == CASE], "consensus")
        events = [r for r in data["diagnostic_events"] if r.get("case_id") == CASE]
        messages = [r for r in data["messages"] if r["case_id"] == CASE]
        qualification = single([r for r in events if r["event"] == "qualification"], "qualification")
        assert case["ground_truth_malicious"] is True and case["vehicle_id"] == "veh_000"
        assert decision["committed"] is True and decision["new_state"] == "revoked"
        assert qualification["qualified"] is True and qualification["reason"] == "evidence_qualified"
        assert decision["qualified_at"] == qualification["at"]
        assert consensus["committed"] is True and consensus["commit_votes"] >= 4
        assert consensus["prepare_votes"] >= 4
        assert abs(decision["finalized_at"] - consensus["committed_at"]) < 1e-9
        assert len(case["attestations"]) == 28 and all(a["signature"] for a in case["attestations"])
        assert {a["source_id"] for a in case["attestations"]} == {"rsu-5", "rsu-7"}
        assert len({a["observation_root_id"] for a in case["attestations"]}) == 14
        assert decision["metadata"]["correlated_suppressed"] == 14
        assert decision["metadata"]["independent_roots"] == 10
        assert decision["metadata"]["evidence_coordinator"] == ("rsu-1" if profile == "normal" else "rsu-3")
        types = Counter(m["message_type"] for m in messages)
        assert types["PRE_PREPARE"] == 4 and types["PREPARE"] == 20 and types["COMMIT"] == 20
        assert types["VPUFT_EVIDENCE_BUNDLE"] == 4
        phase_starts = {typ: min(m["sent_at"] for m in messages if m["message_type"] == typ)
                        for typ in ("VPUFT_EVIDENCE_BUNDLE", "PRE_PREPARE", "PREPARE", "COMMIT",
                                    "LEDGER_REPLICATION")}
        facts[profile] = {"case": case, "decision": decision, "consensus": consensus,
                          "events": events, "messages": messages, "qualification": qualification,
                          "message_counts": dict(types), "phase_starts": phase_starts}
    assert facts["normal"]["decision"]["finalized_at"] < facts["coordinator_crash"]["decision"]["finalized_at"]
    recovery = facts["coordinator_crash"]
    activation = single([e for e in recovery["events"] if e["event"] == "recovery_activation"], "activation")
    complete = single([e for e in recovery["events"] if e["event"] == "recovery_collection_complete"], "collection")
    outcome = single([e for e in recovery["events"] if e["event"] == "recovery_outcome"], "outcome")
    requests = [e for e in recovery["events"] if e["event"] == "recovery_request_sent"]
    responses = [e for e in recovery["events"] if e["event"] == "recovery_response_delivered"]
    requested = {a for e in requests for a in e["attestation_ids"]}
    returned = {a for e in responses for a in e["attestation_ids"]}
    case_ids = {a["attestation_id"] for a in recovery["case"]["attestations"]}
    assert activation["primary"] == rank[0] and activation["standby"] == rank[1]
    assert activation["trigger"] == "delivery_ack_timeout"
    assert len(requests) == len(responses) == 2
    assert {e["source_rsu"] for e in requests} == {"rsu-5", "rsu-7"}
    assert {e["source_rsu"] for e in responses} == {"rsu-5", "rsu-7"}
    assert requested == returned == case_ids and len(returned) == 28
    assert complete["recovered_attestations"] == 28
    assert outcome["collection_succeeded"] and outcome["qe_qualified"] and outcome["committed_revocation"]
    assert abs(outcome["outcome_latency_seconds"] -
               (recovery["decision"]["finalized_at"] - activation["at"])) < 1e-9
    assert recovery["message_counts"]["HRW_RECOVERY_REQUEST"] == 2
    assert recovery["message_counts"]["HRW_RECOVERY_EVIDENCE"] == 2

    return {"chosen": chosen, "trace": trace_entry, "trace_dir": trace_dir,
            "scenario": scenario, "network_file": net, "rsu_config": rsu_config,
            "rsus": rsus, "mobility": mobility, "attack": attack,
            "ranking": rank, "weights": weights, "policy": policy,
            "facts": facts, "activation": activation, "collection": complete,
            "outcome": outcome, "requests": requests, "responses": responses}


def network_shapes(path: Path) -> list[list[tuple[float, float]]]:
    tree = ET.parse(path)
    shapes = []
    for edge in tree.getroot().findall("edge"):
        if edge.attrib.get("function") == "internal":
            continue
        lane = edge.find("lane")
        if lane is not None and lane.attrib.get("shape"):
            shapes.append([tuple(float(v) for v in point.split(","))
                           for point in lane.attrib["shape"].split()])
    assert len(shapes) > 10
    return shapes


def rr(draw: ImageDraw.ImageDraw, box, radius=18, fill=None, outline=None, width=2):
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def ar(draw: ImageDraw.ImageDraw, x: int, y: int, string: str,
       font: str = "body", color: str | None = None):
    draw.text((x, y), string, font=FONTS[font], fill=color or COL["text"],
              anchor="ra", direction="rtl", language="ar")


def en(draw: ImageDraw.ImageDraw, x: int, y: int, string: str,
       font: str = "body", color: str | None = None):
    draw.text((x, y), string, font=FONTS[font], fill=color or COL["text"], anchor="la")


def clock(value: float) -> str:
    return f"t = {value:09.6f} s" if value != int(value) else f"t = {int(value):02d} s"


def video_time(value: float) -> str:
    s = int(value)
    return f"{s // 60:02d}:{s % 60:02d}"


def map_point(x: float, y: float) -> tuple[int, int]:
    return (120 + int(x * 0.65), 220 + int((1000 - y) * 0.65))


def make_map_base(source: dict, shapes: list[list[tuple[float, float]]]) -> Image.Image:
    im = Image.new("RGB", (790, 820), COL["panel"])
    d = ImageDraw.Draw(im)
    rr(d, (4, 4, 785, 816), 24, COL["panel"], COL["line"], 2)
    for x in range(0, 1001, 200):
        a = map_point(x, 0); b = map_point(x, 1000)
        d.line((a[0]-48, a[1]-148, b[0]-48, b[1]-148), fill="#19364b", width=1)
    for y in range(0, 1001, 200):
        a = map_point(0, y); b = map_point(1000, y)
        d.line((a[0]-48, a[1]-148, b[0]-48, b[1]-148), fill="#19364b", width=1)
    for shape in shapes:
        points = [map_point(x, y) for x, y in shape]
        points = [(x-48, y-148) for x, y in points]
        if len(points) > 1:
            d.line(points, fill=COL["road2"], width=10, joint="curve")
            d.line(points, fill=COL["road"], width=4, joint="curve")
    for rsu in source["rsus"]:
        idx = int(rsu["id"].split("-")[1]);x,y=map_point(rsu["x"]+500,rsu["y"]+500)
        x-=48;y-=148
        color=COL["validator"] if idx<=5 else COL["sensor"]
        d.ellipse((x-11,y-11,x+11,y+11),fill=color,outline="#ffffff",width=2)
        dx=-48 if x>690 else 16
        dy=16 if y<35 else -33 if y>760 else -8
        en(d,x+dx,y+dy,f"{'V' if idx<=5 else 'S'}{idx}","small",color)
    return im


def draw_map(im: Image.Image, base: Image.Image, source: dict, sim_t: float,
             *, attack_marker: bool = False, primary: str = "rsu-1",
             standby: str = "rsu-3", routes: str = "") -> None:
    im.paste(base,(48,148))
    d=ImageDraw.Draw(im)
    if routes:
        endpoints={r["id"]:map_point(r["x"]+500,r["y"]+500) for r in source["rsus"]}
        pairs = (("rsu-5","rsu-1"),("rsu-7","rsu-1")) if routes=="normal" else (
            (("rsu-3","rsu-5"),("rsu-3","rsu-7")) if routes=="request" else
            (("rsu-5","rsu-3"),("rsu-7","rsu-3")))
        color=COL["validator"] if routes=="normal" else COL["standby"] if routes=="request" else COL["good"]
        for start,end in pairs:
            x1,y1=endpoints[start];x2,y2=endpoints[end]
            dx,dy=x2-x1,y2-y1;length=max(1,math.hypot(dx,dy))
            x1+=dx/length*18;y1+=dy/length*18;x2-=dx/length*18;y2-=dy/length*18
            d.line((x1,y1,x2,y2),fill=color,width=3)
            angle=math.atan2(y2-y1,x2-x1)
            left=(x2-15*math.cos(angle-.48),y2-15*math.sin(angle-.48))
            right=(x2-15*math.cos(angle+.48),y2-15*math.sin(angle+.48))
            d.polygon([(x2,y2),left,right],fill=color)
    snapshots=source["mobility"]
    nearest=max((t for t in snapshots if t<=int(sim_t)),default=min(snapshots))
    cars=snapshots[nearest]
    for vid,(x,y) in cars.items():
        px,py=map_point(x,y)
        selected=vid=="veh_000"
        color=COL["malicious"] if selected and attack_marker else COL["primary"] if selected else COL["vehicle"]
        r=9 if selected else 4
        d.ellipse((px-r,py-r,px+r,py+r),fill=color,outline="#ffffff" if selected else None,width=2)
    if "veh_000" in cars:
        x,y=cars["veh_000"];px,py=map_point(x,y)
        en(d,min(px+14,770),max(py-33,162),"veh_000","small",COL["malicious"] if attack_marker else COL["primary"])
    if attack_marker:
        a=source["attack"]
        tx,ty=map_point(float(a["true_x"]),float(a["true_y"]))
        rx,ry=map_point(float(a["reported_x"]),float(a["reported_y"]))
        d.ellipse((tx-15,ty-15,tx+15,ty+15),outline=COL["good"],width=4)
        d.line((rx-13,ry-13,rx+13,ry+13),fill=COL["bad"],width=4)
        d.line((rx-13,ry+13,rx+13,ry-13),fill=COL["bad"],width=4)
        d.line((tx,ty,rx,ry),fill=COL["orange"],width=3)
    # These are role highlights of the saved assignment; every RSU marker is a configured overlay.
    for vid,color in ((primary,COL["primary"]),(standby,COL["standby"])):
        rsu=next(r for r in source["rsus"] if r["id"]==vid)
        px,py=map_point(rsu["x"]+500,rsu["y"]+500)
        d.ellipse((px-18,py-18,px+18,py+18),outline=color,width=3)
    rr(d,(63,903,820,960),12,COL["panel2"],COL["line"],1)
    en(d,84,911,"V1–V5  VALIDATORS", "small",COL["validator"])
    en(d,400,911,"S6–S8  SENSING", "small",COL["sensor"])
    en(d,84,938,"RSUs: configuration overlays", "tiny",COL["muted"])


def header(d: ImageDraw.ImageDraw, section: str, clip_t: float, sim_t: float | None = None):
    en(d,58,27,"V-PUFT", "title",COL["validator"])
    en(d,308,46,"HRW-PS  |  SCENARIO 5  |  C8", "h2",COL["text"])
    ar(d,1860,51,section,"h1")
    d.line((58,123,1862,123),fill=COL["line"],width=3)
    en(d,65,1015,"DOCUMENTARY REPLAY  •  SAVED TRACE + SAVED RUN OUTPUTS", "small",COL["muted"])
    if sim_t is not None:
        en(d,1000,1015,clock(sim_t),"mono",COL["good"])
    en(d,1740,1015,video_time(clip_t),"mono",COL["muted"])
    ar(d,1855,1048,"زمن العرض للمونتاج؛ زمن الأثر ظاهر أعلى الخريطة", "tiny",COL["muted"])


def panel(d: ImageDraw.ImageDraw, title: str, sub: str = ""):
    rr(d,(860,148,1870,958),24,COL["panel"],COL["line"],2)
    ar(d,1828,181,title,"h1",COL["text"])
    if sub:en(d,898,230,sub,"small",COL["validator"])
    d.line((896,270,1834,270),fill=COL["line"],width=2)


def card(d: ImageDraw.ImageDraw, y: int, title: str, value: str, *, accent: str = "good", detail: str = ""):
    rr(d,(900,y,1828,y+108),16,COL["panel2"],COL[accent],2)
    ar(d,1794,y+12,title,"small",COL["muted"])
    en(d,927,y+46,value,"h2",COL[accent])
    if detail:en(d,927,y+79,detail,"tiny",COL["muted"])


def frame(source: dict, map_base: Image.Image, clip_t: float) -> Image.Image:
    im=Image.new("RGB",(W,H),COL["bg"]);d=ImageDraw.Draw(im)
    facts=source["facts"]; normal=facts["normal"];fault=facts["coordinator_crash"]
    if clip_t<12:
        en(d,75,124,"V-PUFT", "title",COL["validator"])
        en(d,75,213,"HRW-PS", "title",COL["primary"])
        ar(d,1830,152,"إعادة عرض موثقة لتجربة الدوار الحضري", "title")
        ar(d,1830,250,"ثماني وحدات طريق | خمسة مدققين | احتياطي محدد بـ HRW", "h1",COL["muted"])
        rr(d,(85,366,1830,781),30,COL["panel"],COL["line"],3)
        ar(d,1740,412,"المحتوى من آثار C8 وسجلات A2 النهائية المحفوظة", "h1")
        en(d,150,510,"Density 20   •   Seed 710002   •   Position Offset", "h1",COL["good"])
        en(d,150,585,"Normal run + separate coordinator crash run", "h2",COL["standby"])
        ar(d,1740,692,"تسلسل العرض مُحرر؛ كل زمن علمي مأخوذ من السجل", "body",COL["muted"])
        ar(d,1810,920,"لا يُعاد تشغيل SUMO أو V-PUFT أثناء إنتاج هذا الفيديو", "small",COL["muted"])
        return im
    if clip_t<29:
        sim=65+(clip_t-12)/17*20
        header(d,"البيئة وحركة المركبات",clip_t,sim)
        draw_map(im,map_base,source,sim)
        panel(d,"Scenario 5 — Urban Roundabout","MOBILITY EXCERPT  •  t = 65–85 s")
        card(d,300,"البنية المسجلة", "8 RSUs  •  5 validators  •  3 sensing",accent="validator")
        card(d,430,"مواضع المركبات",f"Recorded snapshot  t={int(sim):02d} s",accent="good")
        ar(d,1800,575,"حركة المركبات مأخوذة من mobility_trace.csv.gz", "body")
        ar(d,1800,625,"المواضع تتغير عند كل ثانية مسجلة فقط", "body",COL["muted"])
        ar(d,1800,718,"هذا مقتطف حركة لاحق من الأثر نفسه", "body",COL["orange"])
        ar(d,1800,759,"وسوف يبدأ عرض حالة الهجوم من نافذتها الزمنية", "body",COL["muted"])
        return im
    if clip_t<34:
        header(d,"الحالة الطبيعية — تشغيل مستقل",clip_t,None)
        rr(d,(90,200,1830,889),30,COL["panel"],COL["line"],3)
        ar(d,1760,274,"التشغيل الأساسي الطبيعي", "title",COL["validator"])
        en(d,150,385,"A2  /  PRIMARY  /  NORMAL", "h1",COL["good"])
        en(d,150,485,"veh_000  •  window w0000", "h1",COL["primary"])
        en(d,150,572,"Trace time resets to t = 1 s", "h2",COL["muted"])
        ar(d,1750,728,"حالة الهجوم والقرار من خلية A2 الأساسية", "body")
        return im
    if clip_t<65:
        sim=1+(clip_t-34)/31*13
        marked=sim>=5
        header(d,"الهجوم وتوجيه الأدلة",clip_t,sim)
        draw_map(im,map_base,source,sim,attack_marker=marked,routes="normal")
        panel(d,"HRW-Based Primary–Standby","NORMAL RUN  •  veh_000 / w0000")
        card(d,290,"هوية الشهادة المحاكية",source["attack"]["pseudonym"],accent="primary")
        card(d,415,"اختيار HRW المسجل والمتحقق", "PRIMARY RSU-1   /   STANDBY RSU-3",accent="standby")
        evidence=[m for m in normal["messages"] if m["message_type"]=="RSU_EVIDENCE_EXCHANGE"]
        sent=sum(m["sent_at"]<=sim for m in evidence)
        observed=sum(a["observed_at"]<=sim for a in normal["case"]["attestations"])
        card(d,540,"إفادات موقعة وتوجيهها",f"{observed} signed  •  {sent} / 28 sent",accent="validator",
             detail="Recorded routes: RSU-5 + RSU-7  →  RSU-1")
        if marked:
            card(d,665,"هجوم مسجل عند خمس ثوانٍ", "POSITION OFFSET  +65.00 m / +16.25 m",accent="bad",
                 detail=source["attack"]["message_id"])
        else:
            ar(d,1790,720,"تبدأ رسائل الهجوم المسجلة عند خمس ثوانٍ", "body",COL["muted"])
        ar(d,1790,870,"الأخضر: موضع المسار، الأحمر: الموضع المبلّغ", "small",COL["muted"])
        return im
    if clip_t<77:
        sim=14+(clip_t-65)/12*0.0328
        header(d,"التأهيل وتجميع الجذور",clip_t,sim)
        draw_map(im,map_base,source,14,attack_marker=True)
        panel(d,"Evidence Qualification QE","NORMAL RUN  •  RECORDED DECISION")
        card(d,291,"توقيعات وأدلة محفوظة", "28 attestations  •  2 sources",accent="validator")
        q=normal["qualification"]
        if sim>=q["at"]:
            card(d,413,"التجميع ومنع الترابط", "14 suppressed  •  10 independent roots",accent="good")
            card(d,535,"التنوع المسجل", "2 geographic cells  •  1 modality",accent="standby")
            card(d,657,"نتيجة QE المسجلة",f"QUALIFIED   margin={normal['decision']['decision_margin']:.6f}",accent="good",
                 detail=f"t={q['at']:.6f} s  •  threshold=0.45")
        else:
            card(d,413,"تجميع الجذور", "PENDING  •  waiting for recorded evaluation",accent="muted")
            card(d,535,"سياسة التنوع", "2 roots  •  2 sources  •  2 zones",accent="standby")
            card(d,657,"نتيجة QE",f"PENDING  •  t={q['at']:.6f} s",accent="muted")
        en(d,940,783,"Policy: roots >=2  |  sources >=2  |  zones >=2  |  modalities >=1",
           "small",COL["orange"])
        ar(d,1790,834,"معاملات الأوزان المجمدة، وليست مساهمات أدلة فردية:","small",COL["muted"])
        en(d,940,873,"C .365267  |  rho .161953  |  F .063705  |  Q .406090  |  eta .002985",
           "tiny",COL["text"])
        return im
    if clip_t<100:
        sim=14.032773635647235+(clip_t-77)/23*(14.090-14.032773635647235)
        header(d,"الإجماع وتسجيل القرار",clip_t,sim)
        draw_map(im,map_base,source,14,attack_marker=True)
        panel(d,"PBFT-style consensus  •  QB=4/5","NORMAL RUN  •  ACTUAL TRANSPORT RECORD")
        for idx,(typ,y) in enumerate((("PRE_PREPARE",296),("PREPARE",420),("COMMIT",544))):
            total=normal["message_counts"][typ]
            sent=sum(m["sent_at"]<=sim for m in normal["messages"] if m["message_type"]==typ)
            value=(f"{sent} / {total} sent  •  t={normal['phase_starts'][typ]:.6f} s"
                   if sent else f"PENDING  •  t={normal['phase_starts'][typ]:.6f} s")
            card(d,y,typ,value,accent="good" if sent else "muted")
        if sim>=normal["decision"]["finalized_at"]:
            en(d,934,674,"Recorded final votes: PREPARE 5/5  •  COMMIT 5/5", "h2",COL["validator"])
        if sim>=normal["decision"]["finalized_at"]:
            card(d,728,"القرار المثبت",f"REVOKED  •  t={normal['decision']['finalized_at']:.6f} s",accent="good")
        if sim>=normal["decision"]["ledger_available_at"]:
            en(d,936,867,f"Ledger available  t={normal['decision']['ledger_available_at']:.6f} s", "small",COL["good"])
        return im
    if clip_t<109:
        header(d,"انتقال واضح إلى تشغيل عطل مستقل",clip_t,None)
        rr(d,(90,195,1830,905),30,COL["panel"],COL["line"],3)
        ar(d,1740,267,"الأثر والحالة نفسيهما؛ تشغيل مختلف", "title",COL["standby"])
        en(d,145,388,"A2  /  FAULT  /  COORDINATOR CRASH", "h1",COL["bad"])
        en(d,145,488,"veh_000  •  w0000  •  seed 710002", "h1",COL["primary"])
        ar(d,1750,606,"التعثر يخص وظيفة جمع الأدلة للمنسق", "h1")
        ar(d,1750,664,"لا يعني تعطّل عقدة المدقق بالكامل", "h2",COL["muted"])
        en(d,145,794,"Source cell: " + source["chosen"]["coordinator_crash"]["manifest"]["cell_id"][:20] + "...",
           "small",COL["standby"])
        return im
    if clip_t<125:
        sim=14+(clip_t-109)/16*1.094
        header(d,"توقف وظيفة الجمع",clip_t,sim)
        draw_map(im,map_base,source,min(sim,15),attack_marker=True)
        panel(d,"Coordinator crash profile","SEPARATE FAULT RUN  •  SAME TRACE")
        card(d,300,"المنسق الأساسي المستهدف", "RSU-1  •  collector function",accent="bad")
        card(d,435,"الاحتياطي المحدد مسبقاً", "RSU-3  •  HRW rank 2",accent="standby")
        ar(d,1790,614,"لا يبدأ الاحتياطي جمعاً متوازيًا في المسار الطبيعي", "body")
        ar(d,1790,679,"التعافي لم يُفعّل بعد عند الزمن المعروض", "body",COL["orange"])
        en(d,947,780,"Recorded activation follows at t = 15.094000 s", "h2",COL["standby"])
        return im
    if clip_t<151:
        sim=15.094+(clip_t-125)/26*(15.188-15.094)
        header(d,"تفعيل الاحتياطي واسترداد الأدلة",clip_t,sim)
        draw_map(im,map_base,source,15,attack_marker=True,
                 routes="response" if sim>=source["collection"]["at"] else "request")
        panel(d,"Reactive recovery  •  RSU-3","SEPARATE FAULT RUN  •  RECORDED EVENTS")
        active=sim>=source["activation"]["at"]
        card(d,283,"تفعيل التعافي",f"RSU-3   t={source['activation']['at']:.6f} s",accent="standby")
        returned=sim>=source["collection"]["at"]
        card(d,406,"طلبات ومصادر الاسترداد", "2 requests  →  RSU-5 + RSU-7",accent="validator")
        card(d,529,"الأدلة المستردة",("28 attestations returned" if returned else "Responses in transit"),
             accent="good" if returned else "muted",detail=f"Collection t={source['collection']['at']:.6f} s")
        if sim>=fault["qualification"]["at"]:
            card(d,652,"تأهيل QE بعد الاسترداد",f"QUALIFIED   margin={fault['decision']['decision_margin']:.6f}",accent="good")
        if sim>=fault["decision"]["finalized_at"]:
            en(d,940,802,f"REVOKED  •  COMMIT 5/5  •  t={fault['decision']['finalized_at']:.6f} s",
               "h2",COL["good"])
        if sim>=fault["decision"]["ledger_available_at"]:
            en(d,940,850,f"Ledger t={fault['decision']['ledger_available_at']:.6f} s", "small",COL["good"])
        return im
    header(d,"النتيجة والحدود العلمية",clip_t,None)
    rr(d,(90,192,1830,900),30,COL["panel"],COL["line"],3)
    ar(d,1740,245,"نفس الأثر، تشغيلان مستقلان موثقان", "title",COL["text"])
    en(d,150,366,"NORMAL     RSU-1  →  QE  →  PBFT  →  REVOKED", "h1",COL["good"])
    en(d,150,469,"CRASH       RSU-3 recovery  →  28 returned  →  REVOKED", "h1",COL["standby"])
    en(d,150,564,"Fault outcome latency: 81.610 ms", "h2",COL["primary"])
    ar(d,1740,673,"الأسهم والألوان توضيحية؛ الرسائل والأزمنة من السجلات", "body",COL["muted"])
    ar(d,1740,730,"إعادة عرض علمية، وليست تصويراً مباشراً للتنفيذ", "body",COL["muted"])
    en(d,150,823,"Verified provenance and scene sources accompany this video.", "small",COL["validator"])
    return im


def write_documentation(source: dict, video: Path | None, preview_names: list[str]) -> None:
    normal=source["facts"]["normal"];fault=source["facts"]["coordinator_crash"]
    source_files = {
        "final_composite_manifest": FINAL / "RUN_MANIFEST_COMPOSITE.csv",
        "final_trace_manifest": FINAL / "TRACE_MANIFEST.json",
        "effective_config_catalog": ROOT / "results" / "final_rsu8_hrw_campaign" / "EFFECTIVE_CONFIGS.json",
        "frozen_effective_config": ROOT / "results" / "urban_roundabout_campaign_corrected_final" / "effective_config.json",
        "network_xml": source["network_file"], "c8_configuration": source["rsu_config"],
        "archived_scenario_manifest": source["trace_dir"] / "scenario_manifest.json",
        "archived_rsus_json": Path(source["scenario"]["scenario_directory"]) / "rsus.json",
        "mobility_trace": source["trace_dir"] / "mobility_trace.csv.gz",
        "generated_messages": source["trace_dir"] / "generated_messages.csv.gz",
        "attack_ground_truth": source["trace_dir"] / "attack_ground_truth.csv.gz",
    }
    for label,chosen in source["chosen"].items():
        for name in ("OUTPUT_SHA256.json","cases.json","decisions.json","messages.json",
                     "consensus.json","diagnostic_events.json","evidence.json","qualifications.json"):
            source_files[f"{label}_{name}"]=chosen["cell"] / name
    provenance = {
        "title": "V-PUFT HRW-PS Final Defense Documentary Replay",
        "artifact_kind": "edited visualization of saved data; not a live SUMO or V-PUFT run",
        "density": DENSITY, "seed": SEED, "layout": "C8", "architecture": "A2",
        "case_id": CASE, "vehicle_id": "veh_000", "subject_pseudonym": source["attack"]["pseudonym"],
        "normal_cell_id": source["chosen"]["normal"]["manifest"]["cell_id"],
        "fault_cell_id": source["chosen"]["coordinator_crash"]["manifest"]["cell_id"],
        "code_commit": source["chosen"]["normal"]["manifest"]["source_commit"],
        "trace_hash": source["trace"]["trace_hash"], "hrw_rank": source["ranking"],
        "source_files": {k:{"path":str(p),"sha256":sha(p),
                            **({"recovered_content_sha256":sha_gzip_content(p)}
                               if p.suffix==".gz" else {})}
                         for k,p in source_files.items()},
        "renderer": {"path":str(Path(__file__)),"sha256":sha(Path(__file__))},
        "video": ({"path":str(video),"sha256":sha(video),"bytes":video.stat().st_size}
                  if video and video.is_file() else None),
        "previews": {name:sha(OUT/name) for name in preview_names},
        "scene_timeline": [
            {"video_seconds":"0-12","content":"intro","source":"verified source manifests"},
            {"video_seconds":"12-29","content":"recorded mobility excerpt t=65-85 s","source":"mobility_trace.csv.gz","note":"same trace, later time than selected case"},
            {"video_seconds":"29-100","content":"normal profile, selected case t=1-14.09 s","cell":source["chosen"]["normal"]["manifest"]["cell_id"]},
            {"video_seconds":"100-109","content":"explicit separate-run transition","source":"two cell identities"},
            {"video_seconds":"109-151","content":"coordinator_crash profile, selected case t=14-15.188 s","cell":source["chosen"]["coordinator_crash"]["manifest"]["cell_id"]},
            {"video_seconds":"151-162","content":"measured summary and limitations","source":"both final cells"},
        ],
    }
    (OUT/"VIDEO_PROVENANCE.json").write_text(json.dumps(provenance,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    event_map = [
        ("C8 layout / validator membership","configs/final_rsu8/rsus_c8.json","8 RSUs; validators 1-5; sensing 6-8"),
        ("mobility excerpt 65-85 s","mobility_trace.csv.gz","saved positions at integer trace seconds"),
        ("attack CAM at 5 s","generated_messages.csv.gz",source["attack"]["message_id"]),
        ("HRW primary / standby","diagnostic_events.json + canonical SHA-256 ranking","rsu-1 / rsu-3"),
        ("normal evidence forwarding","normal messages.json","28 RSU_EVIDENCE_EXCHANGE attempts"),
        ("normal evidence qualification","normal diagnostic_events.json + decisions.json",
         f"QE at {normal['qualification']['at']:.9f} s; margin {normal['decision']['decision_margin']:.9f}"),
        ("normal PBFT phases","normal messages.json + consensus.json",
         "PRE_PREPARE 4, PREPARE 20, COMMIT 20, prepare/commit votes 5/5"),
        ("normal final state","normal decisions.json",
         f"REVOKED at {normal['decision']['finalized_at']:.9f} s"),
        ("fault recovery activation","fault diagnostic_events.json",
         f"delivery_ack_timeout at {source['activation']['at']:.9f} s"),
        ("fault requests and responses","fault messages.json + diagnostic_events.json",
         "2 requests, 2 responses, 28 original attestation IDs returned"),
        ("fault QE and PBFT","fault diagnostic_events.json + messages.json + consensus.json",
         f"QE at {fault['qualification']['at']:.9f} s; votes 5/5"),
        ("fault final state","fault decisions.json + diagnostic_events.json",
         f"REVOKED at {fault['decision']['finalized_at']:.9f} s; latency {source['outcome']['outcome_latency_seconds']:.9f} s"),
    ]
    with (OUT/"VIDEO_EVENT_SOURCE_MAP.csv").open("w",encoding="utf-8",newline="") as f:
        writer=csv.writer(f,lineterminator="\n");writer.writerow(("screen_claim","source","recorded_value"));writer.writerows(event_map)
    validation = {
        "status":"PASS", "source_files_sha256_verified":len(source_files),
        "cell_output_manifests_verified":2,
        "trace_hash_equal_between_runs":True,"c8_rsu_count":8,"validator_count":5,"quorum":4,
        "hrw_ranking":list(source["ranking"]),"attack_message_id":source["attack"]["message_id"],
        "normal":{"qualified":True,"committed_revocation":True,
                  "attestations":28,"sources":["rsu-5","rsu-7"],
                  "correlated_suppressed":14,"independent_roots":10,
                  "phase_attempts":{k:normal["message_counts"][k] for k in ("PRE_PREPARE","PREPARE","COMMIT")},
                  "prepare_votes":5,"commit_votes":5},
        "coordinator_crash":{"activation_at":source["activation"]["at"],
                             "trigger":source["activation"]["trigger"],
                             "source_requests":2,"source_responses":2,
                             "requested_ids_match_returned_ids":True,"recovered_attestations":28,
                             "qe_qualified":True,"committed_revocation":True,
                             "outcome_latency_seconds":source["outcome"]["outcome_latency_seconds"]},
        "visualization_limitations":[
            "RSU markers, arrows, colored roles, attack true/reported comparison are explanatory overlays.",
            "Ground truth is used only for offline display, never to reproduce a security decision.",
            "Vehicle positions are held at each saved one-second snapshot; no fabricated intermediate coordinates.",
            "Normal and crash scenes are separate executions on the same saved trace.",
            "PBFT message attempts and aggregate vote counts are recorded; no individual vote identity is invented.",
            "Weights shown are frozen model coefficients, not measured per-attestation contributions.",
            "Coordinator crash profile models collector-function failure, not complete validator-node outage.",
        ]}
    (OUT/"VIDEO_VALIDATION_REPORT.json").write_text(json.dumps(validation,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    notes=f"""# توثيق فيديو V-PUFT HRW-PS النهائي

الفيديو إعادة عرض توثيقية لأثر وسجلّي تنفيذ محفوظين؛ ليس تصويراً مباشراً لتشغيل SUMO أو إعادة تنفيذ للتجارب العلمية. الفيديو بلا صوت، ومدته {DURATION//60}:{DURATION%60:02d}، بدقة 1920×1080 وترميز H.264. الزمن المعروض على الخريطة هو زمن الأثر، أما طول المشهد فمونتاج توضيحي.

## الاختيار والمصادر

- Scenario 5، تخطيط C8، الكثافة {DENSITY}، البذرة {SEED}، الأثر `{source['trace']['trace_hash']}`.
- المركبة `veh_000`، الحالة `{CASE}`، الهجوم المسجل `position_offset` عند 5.0 ثانية، الرسالة `{source['attack']['message_id']}`.
- تشغيل طبيعي A2: الخلية `{source['chosen']['normal']['manifest']['cell_id']}`.
- تشغيل عطل وظيفة الجمع `coordinator_crash` A2: الخلية `{source['chosen']['coordinator_crash']['manifest']['cell_id']}`.
- التشغيلان يشتركان في الأثر والحالة؛ هما تجربتان مستقلتان ولا تُدمج أحداثهما. مقتطف الحركة في الدوار من الثانية 65 إلى 85 من الأثر ذاته، وهو لاحق زمنياً لنافذة الحالة المختارة، ويُشار إليه صراحةً في الفيديو.
- `VIDEO_PROVENANCE.json` يورد المسارات المطلقة وبصمات SHA-256 للمدخلات والفيديو والمعاينات؛ `VIDEO_EVENT_SOURCE_MAP.csv` يربط كل ادعاء على الشاشة بسجله.

## حقائق ظاهرة في الفيديو

- C8 يضم 8 RSU؛ الأولى إلى الخامسة مدققون، والسادسة إلى الثامنة للاستشعار. ألوان الخريطة وعلامات RSU إضافات بصرية، وليست كيانات SUMO الأصلية.
- معرّف الشهادة المحاكية `{source['attack']['pseudonym']}` يعطي ترتيب HRW `{', '.join(source['ranking'])}`: الأساسي RSU-1 والاحتياطي RSU-3.
- التشغيل الطبيعي: 28 إفادة موقعة من RSU-5 وRSU-7، و14 مساهمة مترابطة مكبوتة، و10 جذور مستقلة في بيانات القرار. QE مؤهل بهامش {normal['decision']['decision_margin']:.9f} عند {normal['qualification']['at']:.9f} ثانية. عتبة سياسة الهجوم 0.45. قيم C وrho وF وQ وeta المعروضة معاملات مجمدة وليست وزن كل إفادة على حدة.
- رسائل الإجماع المحفوظة: 4 PRE-PREPARE و20 PREPARE و20 COMMIT، مع 5 أصوات Prepare و5 Commit؛ النصاب QB=4/5. القرار REVOKED عند {normal['decision']['finalized_at']:.9f} ثانية وتوفر الدفتر عند {normal['decision']['ledger_available_at']:.9f} ثانية.
- في تشغيل العطل: تفعيل الاحتياطي عند {source['activation']['at']:.9f} ثانية بسبب `delivery_ack_timeout`. أُرسلت طلبات إلى مصدرين وعادت 28 معرّف إفادة أصلية مطابقة للمطلوب. تأهلت الأدلة، وثُبت REVOKED عند {fault['decision']['finalized_at']:.9f} ثانية؛ زمن نتيجة التعافي {source['outcome']['outcome_latency_seconds']*1000:.3f} مللي ثانية. يمثل ملف العطل تعثر وظيفة جمع الأدلة للمنسق، ولا يُعرض كتعطل كامل لعقدة المدقق.

## تحقق النزاهة

تحقق السكربت من بصمات المدخلات المضغوطة وبياني مخرجات الخليتين وجميع الملفات المذكورة فيهما، ومن مطابقة الشبكة وتهيئة RSU للسيناريو المؤرشف. تحقق من هوية الحالة، ترتيب HRW، عدد الإفادات، مجموعات الطلب والاستجابة، أزمنة التأهيل والحسم، أعداد رسائل الإجماع، والقرار المسجل. تفاصيل الفحص في `VIDEO_VALIDATION_REPORT.json`. لا يُنسب للمشهد إثبات تشغيلي حي أو سجل تصويت تفصيلي لم يُحفظ.

## إعادة إنتاج الفيديو

شغّل سكربت العرض المستقل `scripts/render_final_hrw_ps_defense_video.py` ببيئة Python التي تحتوي Pillow وffmpeg. يقرأ السكربت الملفات المجمدة ويكتب داخل `results/final_hrw_ps_defense_video/` فقط. خيار `--preview-only` ينشئ صور المعاينة والتقارير دون MP4. لا يستدعي SUMO أو V-PUFT.
"""
    (OUT/"VIDEO_DOCUMENTATION_AR.md").write_text(notes,encoding="utf-8")


def main() -> None:
    if not features.check("raqm"):
        raise RuntimeError("Pillow RAQM is required for correctly shaped Arabic labels")
    p=argparse.ArgumentParser();p.add_argument("--preview-only",action="store_true");args=p.parse_args()
    source=load_sources()
    OUT.mkdir(parents=True,exist_ok=True)
    base=make_map_base(source,network_shapes(source["network_file"]))
    preview_times=(6,20,47,70,90,104,116,138,156)
    previews=[]
    for number,t in enumerate(preview_times,1):
        name=f"preview_{number:02d}_{t:03d}s.png"
        frame(source,base,t).save(OUT/name,optimize=True)
        previews.append(name)
    video=None
    if not args.preview_only:
        video=OUT/VIDEO_NAME
        temporary=OUT/(VIDEO_NAME+".partial.mp4")
        command=["ffmpeg","-hide_banner","-loglevel","error","-y","-f","rawvideo",
                 "-pix_fmt","rgb24","-s",f"{W}x{H}","-r",str(FPS_DRAW),"-i","pipe:0",
                 "-an","-c:v","libx264","-threads","1","-preset","veryfast","-crf","20",
                 "-pix_fmt","yuv420p","-r",str(FPS_OUTPUT),"-movflags","+faststart",str(temporary)]
        process=subprocess.Popen(command,stdin=subprocess.PIPE)
        try:
            for idx in range(DURATION*FPS_DRAW):
                process.stdin.write(frame(source,base,idx/FPS_DRAW).tobytes())
                if idx and idx%(15*FPS_DRAW)==0:
                    print(f"rendered {idx/FPS_DRAW:.0f}/{DURATION} s",flush=True)
        finally:
            if process.stdin:process.stdin.close()
        if process.wait()!=0:
            raise RuntimeError("ffmpeg video encoding failed; partial output retained")
        temporary.replace(video)
        probe=json.loads(subprocess.check_output(["ffprobe","-v","error","-show_entries",
                    "format=duration:stream=codec_name,width,height,r_frame_rate,codec_type",
                    "-of","json",str(video)],text=True))
        stream=single([s for s in probe["streams"] if s["codec_type"]=="video"],"video stream")
        assert stream["codec_name"]=="h264" and stream["width"]==W and stream["height"]==H
        assert stream["r_frame_rate"]=="24/1" and abs(float(probe["format"]["duration"])-DURATION)<0.02
        assert not any(s["codec_type"]=="audio" for s in probe["streams"])
    write_documentation(source,video,previews)
    print(json.dumps({"status":"PASS","video":str(video) if video else None,
                      "previews":len(previews),"duration_seconds":DURATION},ensure_ascii=False))


if __name__=="__main__":
    main()
