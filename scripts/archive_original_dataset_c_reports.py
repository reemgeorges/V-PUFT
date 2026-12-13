"""Extract the pre-correction final reports from the preserved Git commit."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "final_research" / "historical_dataset_c_v1"
COMMIT = "3066e2d"
FILES = (
    "VPUFT_Final_Research_Report.html",
    "VPUFT_Final_Methodology_AR.md",
    "VPUFT_Final_Methodology_EN.md",
    "VPUFT_Final_Chapter5_AR.md",
    "VPUFT_Final_Chapter5_AR_print.html",
    "VPUFT_Final_Chapter5_AR.docx",
    "VPUFT_Final_Chapter5_AR.pdf",
    "VPUFT_Final_Seminar.pptx",
    "COMMITTEE_RESPONSE_MATRIX.md",
    "CLAIMS_AND_LIMITATIONS.md",
)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    entries = []
    for name in FILES:
        relative = f"docs/final_research/{name}"
        data = subprocess.check_output(["git", "show", f"{COMMIT}:{relative}"], cwd=ROOT)
        target = OUT / name
        if target.exists() and target.read_bytes() != data:
            raise ValueError(f"Historical copy differs from Git: {target}")
        target.write_bytes(data)
        entries.append({"path": str(target.relative_to(ROOT)).replace("\\", "/"),
                        "source_commit": COMMIT, "source_path": relative,
                        "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)})
    manifest = OUT / "ARCHIVE_MANIFEST.json"
    manifest.write_text(json.dumps({"source_commit": COMMIT, "reports": entries},
                                   indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"PASS: {len(entries)} original reports preserved from {COMMIT}")


if __name__ == "__main__":
    main()
