"""Assemble two actual C8 screen captures with clearly labeled transitions.

This changes presentation only. It never runs SUMO or the scientific protocol.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

EXPECTED_TRACE_SHA256 = "c347e2dbf12748c9ebed28bda79c7a3c05af1baa04e4308ee7f37883195bc66d"
CASE_ID = "case-urban_roundabout-710002-veh_000-w0000"


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_inputs(sumo_run: Path, protocol_run: Path) -> Path:
    trace = sumo_run / "sumo_live/shared_detection_trace.jsonl"
    protocol_trace = protocol_run / "sumo_live/shared_detection_trace.jsonl"
    if sha(trace) != EXPECTED_TRACE_SHA256 or sha(protocol_trace) != EXPECTED_TRACE_SHA256:
        raise RuntimeError("The two stages do not use the verified identical C8 trace")
    summary = json.loads((protocol_run / "protocol_selected_case/documentary_summary.json").read_text(encoding="utf-8"))
    if summary["case_id"] != CASE_ID or summary["trace_sha256"] != EXPECTED_TRACE_SHA256:
        raise RuntimeError("Protocol summary does not match the recorded case and trace")
    for profile in ("normal", "coordinator_crash"):
        result = summary["results"][profile]
        if result["decision"]["new_state"] != "revoked" or result["decision"]["reason"] != "committed":
            raise RuntimeError(f"Recorded {profile} outcome differs from the documentary caption")
        if not result["consensus"] or result["consensus"][0]["prepare_votes"] < 4 or result["consensus"][0]["commit_votes"] < 4:
            raise RuntimeError(f"Recorded {profile} PBFT votes do not support QB=4/5")
    if not summary["results"]["coordinator_crash"]["recovery_events"]:
        raise RuntimeError("No recovery event supports the fault caption")
    return sumo_run / "sumo_live_screen.mp4"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sumo-run", required=True, type=Path)
    parser.add_argument("--protocol-run", required=True, type=Path)
    parser.add_argument("--protocol-video", required=True, type=Path)
    parser.add_argument("--ffmpeg", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    sumo_run, protocol_run = args.sumo_run.resolve(), args.protocol_run.resolve()
    sumo_video = validate_inputs(sumo_run, protocol_run)
    protocol_video = args.protocol_video.resolve()
    if not sumo_video.exists() or not protocol_video.exists():
        raise FileNotFoundError("Both original screen captures are required")
    output = args.output.resolve()
    if output.exists():
        raise FileExistsError("Never overwrite an existing documentary video")
    output.parent.mkdir(parents=True, exist_ok=True)
    captions = output.parent / "VPUFT_HRW_PS_Real_Execution_Captions_AR.srt"
    captions.write_text("""1
00:00:00,000 --> 00:00:09,000
المرحلة 1 — تشغيل SUMO-GUI وTraCI الفعلي، Scenario 5 / C8

2
00:00:09,000 --> 00:01:20,000
20 مركبة و8 وحدات RSU: المدققون 1–5 بالسماوي، والاستشعار 6–8 بالبنفسجي

3
00:01:20,000 --> 00:01:30,000
زمن SUMO المعروض يولد الأثر؛ يعمل بروتوكول V-PUFT بعد اكتماله

4
00:01:30,000 --> 00:01:40,000
المرحلة 2 — كود V-PUFT HRW-PS الفعلي يقرأ أثر SUMO المولد

5
00:01:40,000 --> 00:01:45,000
هجوم position_offset مسجل: HRW، أدلة موقعة، QE، إعادة التحقق وPBFT

6
00:01:45,000 --> 00:02:00,000
تشغيل عطل منفصل للحالة نفسها: تفعيل الاحتياطي واسترداد الأدلة وقرار السحب
""", encoding="utf-8")
    filters = ("[0:v]trim=start=0:duration=90,setpts=PTS-STARTPTS,fps=24,setsar=1[v0];"
               "[1:v]trim=start=20:duration=30,setpts=PTS-STARTPTS,fps=24,setsar=1[v1];"
               "[v0][v1]concat=n=2:v=1:a=0,scale=1706:960,pad=1920:1080:107:0:black,subtitles="
               "VPUFT_HRW_PS_Real_Execution_Captions_AR.srt:"
               "force_style='FontName=Segoe UI,FontSize=8,PrimaryColour=&H00FFFFFF,"
               "OutlineColour=&H00000000,Outline=1,Alignment=2,MarginV=3'[v]")
    command = [str(args.ffmpeg.resolve()), "-hide_banner", "-loglevel", "error",
               "-i", str(sumo_video), "-i", str(protocol_video),
               "-filter_complex", filters, "-map", "[v]", "-an", "-c:v", "libx264",
               "-preset", "medium", "-crf", "20", "-threads", "2", "-pix_fmt", "yuv420p",
               "-movflags", "+faststart", "-metadata", "comment=Two-stage real SUMO/TraCI and V-PUFT documentary execution; not a scientific campaign cell",
               str(output)]
    subprocess.run(command, cwd=output.parent, check=True)
    print(output)
    print("SHA256", sha(output))


if __name__ == "__main__":
    main()
