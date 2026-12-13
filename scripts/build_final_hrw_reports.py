"""Build final research narrative from the verified composite dataset."""
from __future__ import annotations

import csv
import hashlib
import html
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final_hrw_ps_closure_v1"
DOCS = ROOT / "docs" / "final_research"


def rows(name):
    with (OUT / name).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def f(value, digits=2):
    if value in (None, ""):
        return "undefined"
    return f"{float(value):,.{digits}f}"


def pct(value, digits=2):
    if value in (None, ""):
        return "undefined"
    return f"{100*float(value):.{digits}f}%"


def md_table(headers, data):
    return "\n".join(["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"] + ["| " + " | ".join(str(x) for x in row) + " |" for row in data])


def html_table(headers, data, caption=""):
    return f"<table><caption>{html.escape(caption)}</caption><thead><tr>{''.join('<th>'+html.escape(str(h))+'</th>' for h in headers)}</tr></thead><tbody>" + "".join("<tr>" + "".join("<td>"+html.escape(str(x))+"</td>" for x in row) + "</tr>" for row in data) + "</tbody></table>"


def save(path, content):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(content, encoding="utf-8")
    temp.replace(path)


def line_chart(series, title, *, max_y=1.0):
    colors = {"A0": "#1666a2", "A1": "#cf7d2a", "A2": "#6e46a8"}
    xvals = [0, 1, 2, 3, 4]
    width, height = 720, 280
    lines = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{html.escape(title)}"><title>{html.escape(title)}</title><rect width="720" height="280" fill="white"/>']
    for y in (0, .25, .5, .75, 1):
        py = 225 - y * 190
        lines.append(f'<line x1="60" y1="{py:.1f}" x2="690" y2="{py:.1f}" stroke="#dde5ed"/><text x="12" y="{py+4:.1f}" font-size="12" fill="#526171">{int(y*100)}%</text>')
    for i, label in enumerate(("−0.10", "−0.05", "Baseline", "+0.05", "+0.10")):
        x = 70 + i * 150
        lines.append(f'<text x="{x}" y="252" text-anchor="middle" font-size="12" fill="#526171">{label}</text>')
    for name, values in series.items():
        points = " ".join(f"{70+i*150},{225-float(v)*190:.1f}" for i, v in enumerate(values))
        lines.append(f'<polyline points="{points}" fill="none" stroke="{colors[name]}" stroke-width="3"/>')
        for i, value in enumerate(values):
            lines.append(f'<circle cx="{70+i*150}" cy="{225-float(value)*190:.1f}" r="4" fill="{colors[name]}"/>')
    lines.append('</svg><div class="legend">' + " ".join(f'<span><b style="background:{colors[name]}"></b>{name}</span>' for name in series) + "</div>")
    return "".join(lines)


def main():
    verification = json.loads((OUT / "FINAL_CELL_VERIFICATION.json").read_text(encoding="utf-8"))
    validation = json.loads((OUT / "FINAL_VALIDATION_REPORT.json").read_text(encoding="utf-8"))
    if verification["status"] != "PASS" or validation["status"] != "PASS" or validation.get("fixed_opportunities_raw_trace_cells") != 582:
        raise ValueError("Verified campaign and fixed opportunities required")
    architecture = rows("FINAL_ARCHITECTURE_SUMMARY.csv")
    metrics = rows("FINAL_METRICS_BY_SEED.csv")
    sensitivity = rows("FINAL_SENSITIVITY_AGGREGATES.csv")
    recovery = rows("FINAL_COORDINATOR_RECOVERY.csv")
    pathways = rows("FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv")
    paired = rows("FINAL_PAIRED_COMPARISONS.csv")
    all_arch = {r["architecture"]: r for r in architecture if r["density"] == "all"}
    if set(all_arch) != {"A0", "A1", "A2"}:
        raise ValueError("Architecture summary incomplete")
    arch_headers = ["Architecture", "TP", "FP", "TN", "FN", "Method B recall", "FRR", "Fixed detection", "Fixed protection", "Messages/case", "Bytes/case", "Mean seed P95 ms"]
    arch_data = [[name, r["TP"], r["FP"], r["TN"], r["FN"], pct(r["pooled_recall"]), pct(r["pooled_frr"], 3), pct(r["pooled_fixed_opportunity_detection"]), pct(r["pooled_fixed_opportunity_protection"]), f(r["mean_seed_messages_per_decision"]), f(r["mean_seed_bytes_per_decision"]), f(r["mean_seed_latency_p95_ms"])] for name, r in sorted(all_arch.items())]
    density_data = [[r["architecture"], r["density"], r["TP"], r["FP"], r["TN"], r["FN"], pct(r["pooled_recall"]), f(r["mean_seed_messages_per_decision"]), f(r["mean_seed_latency_p95_ms"])] for r in architecture if r["density"] != "all"]
    density_headers = ["Architecture", "Density", "TP", "FP", "TN", "FN", "Recall", "Messages/case", "Mean seed P95 ms"]

    fault_groups = defaultdict(list)
    for r in metrics:
        if r["stage"] == "fault":
            fault_groups[(r["architecture"], r["fault_profile"])].append(r)
    fault_data = []
    for (arch, fault), group in sorted(fault_groups.items()):
        eligible = sum(int(r["initially_qe_qualified_malicious_nonterminal"]) for r in group)
        committed = sum(int(r["committed_malicious_revocations"]) for r in group)
        fault_data.append([arch, fault, len(group), pct(mean(float(r["malicious_revocation_recall"]) for r in group)), f(mean(float(r["messages_per_decision"]) for r in group)), f(committed/eligible if eligible else None, 3), sum(int(r["pre_qe_malicious_nonterminal"]) for r in group)])
    fault_headers = ["Architecture", "Fault", "Cells", "Mean seed recall", "Messages/case", "Decision availability", "Pre-QE malicious cases"]

    recovery_data = []
    for stage, arch, fault in (("primary", "A2", "normal"), ("fault", "A2", "coordinator_crash"), ("fault", "A2", "ack_then_stall"), ("fault", "A2", "transient_delay")):
        group = [r for r in recovery if r["stage"] == stage and r["architecture"] == arch and r["fault_profile"] == fault]
        recovery_data.append([fault, len(group), sum(int(r.get("hrw_recovery_activations") or 0) for r in group), sum(int(r.get("hrw_false_recovery_activations") or 0) for r in group), sum(int(r.get("hrw_recovered_attestations") or 0) for r in group), sum(int(r["recovery_message_attempts"]) for r in group)])
    recovery_headers = ["Profile", "Cells", "Activations", "False activations", "Recovered attestations", "Recovery/control attempts"]

    event_rows = rows("FINAL_RECOVERY_EVENT_METRICS.csv")
    activation_rows = rows("FINAL_RECOVERY_ACTIVATIONS.csv")
    recovery_detail = []
    for stage, fault in (("primary", "normal"), ("fault", "coordinator_crash"),
                         ("fault", "ack_then_stall"), ("fault", "transient_delay")):
        cells = [r for r in event_rows if r["stage"] == stage and r["fault_profile"] == fault]
        acts = [r for r in activation_rows if r["stage"] == stage and r["fault_profile"] == fault]
        successes = sum(r["recovery_success"] == "True" for r in acts)
        arrivals = sum(int(r["evidence_arrivals"]) for r in cells)
        duplicates = sum(int(r["duplicate_arrivals"]) for r in cells)
        processing = sum(int(r["case_processing_attempts"]) for r in cells)
        repeated_processing = sum(int(r["duplicate_case_processing"]) for r in cells)
        latencies = [float(r["outcome_latency_seconds"]) * 1000 for r in acts
                     if r["outcome_latency_seconds"] not in ("", None)]
        recovery_detail.append([fault, len(cells), len(acts), f(successes / len(acts), 4) if acts else "undefined",
                                f(mean(latencies)) if latencies else "undefined",
                                f(duplicates / arrivals, 6) if arrivals else "undefined",
                                f(repeated_processing / processing, 6) if processing else "undefined",
                                sum(int(r["requested_evidence_ids"]) for r in cells),
                                sum(int(r["returned_evidence_ids"]) for r in cells),
                                sum(int(r["recovery_evidence_accepted"]) for r in cells),
                                sum(int(r["expired_at_case_processing"]) for r in cells)])
    recovery_detail_headers = ["Profile", "Cells", "Activations", "Collection success rate",
                               "Mean outcome latency ms", "Duplicate arrival rate",
                               "Duplicate case processing rate", "Requested IDs", "Returned IDs",
                               "Accepted recovered IDs", "Expired at case processing"]

    factor_data = []
    for factor, count in (("freshness", 48), ("required_sources", 48), ("pdr", 48), ("margin", 96), ("recovery_timeout", 64), ("weights", 80)):
        factor_data.append([factor, count, sum(int(r["cells"]) for r in sensitivity if r["factor"] == factor), len({r["level"] for r in sensitivity if r["factor"] == factor})])
    factor_headers = ["Factor", "Planned additional cells", "Analyzed cells", "Alternative levels"]
    if any(int(row[1]) != int(row[2]) for row in factor_data):
        raise ValueError("Six-factor sensitivity summary incomplete")
    sensitivity_headers = ["Factor", "Level", "Architecture", "Density", "Fault", "Cells", "Recall", "Paired Δ recall", "Messages/case", "Paired Δ messages", "Decision availability", "Fixed detection"]
    sensitivity_detail = [[r["factor"], r["level"], r["architecture"], r["density"], r["fault_profile"], r["cells"], pct(r["mean_malicious_revocation_recall"]), f(r["mean_paired_difference_malicious_revocation_recall"], 4), f(r["mean_messages_per_decision"]), f(r["mean_paired_difference_messages_per_decision"]), f(r["mean_decision_availability"], 3), pct(r["mean_opportunity_detection_recall"])] for r in sensitivity]

    consensus_headers = ["Architecture", "Consensus attempts / all attempts", "Ledger attempts / all attempts", "Mean seed ledger P95 ms", "Ledger blocks", "Consensus success rate"]
    consensus_data = []
    for arch in ("A0", "A1", "A2"):
        group = [r for r in metrics if r["stage"] == "primary" and r["architecture"] == arch]
        consensus_rates = [float(r["consensus_success_rate"]) for r in group if r["consensus_success_rate"] not in (None, "", "nan")]
        consensus_data.append([arch, pct(mean(float(r["consensus_overhead_attempt_ratio"]) for r in group)), pct(mean(float(r["ledger_overhead_attempt_ratio"]) for r in group)), f(mean(float(r["ledger_consistency_delay_p95_ms"]) for r in group)), sum(int(r["ledger_blocks"]) for r in group), pct(mean(consensus_rates)) if consensus_rates else "undefined"])

    coordinator_load = Counter()
    manifest = rows("RUN_MANIFEST_COMPOSITE.csv")
    for cell_row in manifest:
        if cell_row["stage"] == "primary" and cell_row["architecture"] == "A2":
            ext = json.loads((Path(cell_row["output_dir"]) / "extension_metrics.json").read_text(encoding="utf-8"))
            coordinator_load.update({k: int(v) for k, v in ext.get("coordinator_counts", {}).items()})
    if set(coordinator_load) != {f"rsu-{n}" for n in range(1, 6)}:
        raise ValueError("A2 coordinator load distribution incomplete")
    load_headers = ["Validator", "Primary-assigned cases", "Share of primary cases"]
    load_data = [[validator, coordinator_load[validator], pct(coordinator_load[validator] / sum(coordinator_load.values()))] for validator in sorted(coordinator_load)]
    load_path = OUT / "FINAL_COORDINATOR_LOAD.csv"
    with load_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(load_headers)
        writer.writerows(load_data)

    base_policies = json.loads((ROOT / "results" / "urban_roundabout_campaign_corrected_final" / "effective_config.json").read_text(encoding="utf-8"))["policies"]
    margin_policies = ["position_offset", "speed_offset", "replay", "certificate_tamper", "flood", "false_denm", "mixed"]
    margin_headers = ["Attack policy", "−0.10", "−0.05", "Frozen", "+0.05", "+0.10"]
    margin_matrix = [[policy] + [f(base_policies[policy]["margin_threshold"] + offset, 2) for offset in (-.10, -.05, 0, .05, .10)] for policy in margin_policies]
    margin_results = []
    margin_plot = {}
    for arch in ("A0", "A1", "A2"):
        for density in (20, 100):
            values = []
            for level in ("-0.10", "-0.05", "baseline", "+0.05", "+0.10"):
                if level == "baseline":
                    selected = [r for r in metrics if r["stage"] == "primary" and r["architecture"] == arch and int(r["density"]) == density and int(r["seed"]) in range(710001, 710005)]
                    recall = mean(float(r["malicious_revocation_recall"]) for r in selected)
                    frr = mean(float(r["false_revocation_rate"]) for r in selected)
                else:
                    item = next(r for r in sensitivity if r["factor"] == "margin" and r["level"] == level and r["architecture"] == arch and int(r["density"]) == density)
                    recall = float(item["mean_malicious_revocation_recall"])
                    frr = float(item["mean_false_revocation_rate"])
                values.append(recall)
                margin_results.append([arch, density, level, pct(recall), pct(frr, 3)])
            margin_plot[(arch, density)] = values
    margin_result_headers = ["Architecture", "Density", "Shift", "Mean seed recall", "Mean seed FRR"]

    pathway_counts = defaultdict(int)
    for row in pathways:
        pathway_counts[(row["architecture"], row["margin_level"], row["qualification_pathway"])] += int(row["cases"])
    pathway_data = [[arch, level] + [pathway_counts[(arch, level, pathway)] for pathway in ("Crypto Only", "Weighted Only", "Both", "Neither")] for arch in ("A0", "A1", "A2") for level in ("-0.10", "-0.05", "baseline", "+0.05", "+0.10")]
    pathway_headers = ["Architecture", "Shift", "Crypto Only", "Weighted Only", "Both", "Neither"]

    primary_comm = rows("FINAL_COMMUNICATION_BREAKDOWN.csv")
    comm_counts = defaultdict(lambda: [0, 0])
    for r in primary_comm:
        if r["stage"] == "primary":
            comm_counts[(r["architecture"], r["message_type"])][0] += int(r["attempts"])
            comm_counts[(r["architecture"], r["message_type"])][1] += int(r["bytes"])
    comm_data = [[arch, typ, count, byte_count] for (arch, typ), (count, byte_count) in sorted(comm_counts.items())]
    comm_headers = ["Architecture", "Message type", "Attempts", "Bytes"]

    paired_short = [[r["comparison"], r["density"], r["metric"], f(r["mean_difference"], 4), f(r["bootstrap_95_low"], 4), f(r["bootstrap_95_high"], 4)] for r in paired if r["density"] in ("20", "100") and r["metric"] in ("malicious_revocation_recall", "messages_per_decision", "latency_p95_ms")]
    paired_headers = ["Pair", "Density", "Metric", "Mean difference", "CI low", "CI high"]

    findings = (
        "Across the 50 paired primary traces, the final corrected A2 and preserved A1 produced "
        f"Method B counts TP={all_arch['A2']['TP']}, FP={all_arch['A2']['FP']}, "
        f"TN={all_arch['A2']['TN']}, FN={all_arch['A2']['FN']}. "
        f"A2 averaged {f(all_arch['A2']['mean_seed_messages_per_decision'])} attempted messages "
        f"and {f(all_arch['A2']['mean_seed_bytes_per_decision'])} bytes per case, versus "
        f"{f(all_arch['A1']['mean_seed_messages_per_decision'])} messages and "
        f"{f(all_arch['A1']['mean_seed_bytes_per_decision'])} bytes for A1. "
        "The bounded progress-ACK change reduced A2 status traffic, but A2 retains greater "
        "normal communication cost than A1."
    )
    fault_lookup = {(row[0], row[1]): row for row in fault_data}
    fault_note = (
        "In the directed coordinator-function fault matrix, mean seed Method B recall was "
        f"A2 {fault_lookup[('A2','coordinator_crash')][3]} versus A1 "
        f"{fault_lookup[('A1','coordinator_crash')][3]} under crash; "
        f"A2 {fault_lookup[('A2','ack_then_stall')][3]} versus A1 "
        f"{fault_lookup[('A1','ack_then_stall')][3]} under ACK-then-stall; and "
        f"A2 {fault_lookup[('A2','transient_delay')][3]} versus A1 "
        f"{fault_lookup[('A1','transient_delay')][3]} under transient delay. "
        "These descriptive differences depend on the fixed fault target and four paired seeds "
        "per density. Pre-QE failures are separate from conditional Decision Availability. "
        "The simulator result is not a production Byzantine recovery proof."
    )
    limitations = [
        "HRW is an existing ranking algorithm; the contribution is its integration and measurement in V-PUFT.",
        "Failure suspicion is not proof of failure. A malicious primary can acknowledge then selectively hide evidence; HRW-PS does not guarantee detection of all deliberate omissions.",
        "The simulator uses one finalization context per canonical case. This is not a distributed Byzantine locking or production PBFT view-change proof.",
        "Temporary duplicate work can occur during recovery. Recovery needs source evidence, time, and a sufficient validator quorum.",
        "Subject IDs are stable simulated certificate identities derived from traces. Real pseudonym rotation was not evaluated.",
        "The primary comparison covers one C8 Scenario 5 layout, the frozen detector and evidence settings, five validators, f=1, and QB=4/5. Generalization beyond these settings is untested.",
        "Paired bootstrap intervals use only ten seeds per density. Overlap or a zero-spanning interval is not evidence of equivalence.",
        "Messages and bytes count attempted transport transmissions including drops/retries. CPU and memory are diagnostic only. Undefined denominators remain undefined.",
        "The corrected A2 outputs record activation-level recovery and pre-dedup evidence events. Historical A0/A1 outputs lack this event-level instrumentation; their corresponding rates are unavailable rather than zero.",
        "Three normal-profile false activations occurred after a case had already finalized; their raw event records put the prior finalization before activation. Outcome latency is undefined for those activations and excluded from the reported mean, without altering raw records or recovery counts.",
        "A delivered progress ACK can suppress a redundant status check, but loss of that ACK can still cause bounded false suspicion. A malicious primary may lie about progress or selectively omit evidence.",
    ]

    methods_en = f"""# V-PUFT Final Methodology — English

## Study design

Scenario 5 Urban Roundabout used the frozen C8 layout, eight RSUs, five validators (RSU-1 to RSU-5), three sensing-only RSUs, f=1, QB=4/5, and a 15-second case window. Densities were 20, 40, 60, 80, 100 and seeds 710001–710010. All architectures shared 50 SHA-256 identified raw traces. The frozen effective evidence configuration and original Method B rules came from `results/urban_roundabout_campaign_corrected_final/effective_config.json` and the scientific baseline. Dataset B and historical archives were preserved.

## Architectures and intervention

A0 was centralized C100; A1 was the original distributed first-observer-then-hash coordinator; A2 used HRW-Based Primary–Standby Evidence Coordination. HRW ranks the five authorized validators by SHA-256 of canonical SubjectID and ValidatorID, with deterministic tie breaking. One primary collects normal attestations; the standby collects only after bounded delivery or progress failure. Source attestations retain their signatures, IDs, roots and timestamps. Original QE, requalification, PBFT-style consensus, trust state, and ledger rules were used in all relevant paths. HRW itself is not claimed as novel (Thaler and Ravishankar, 1998, DOI: 10.1109/90.663936).

## Campaign and analysis

The final composite has 150 primary, 48 coordinator fault, and 384 sensitivity results. It reuses 170 A0 and 154 A1 cells from the original SHA-256 verified Dataset C at commit `96e874db0b5f0d9e091d8e22e54541ed7cda8e20`, and introduces 258 corrected A2 cells from commit `fb3f752f87c3876143665126cece7097cc4a649c`. The six one-factor sensitivity sets are freshness (48), required sources (48), PDR (48), margin thresholds (96), recovery timeout (64), and evidence weights (80). Margin shifts apply uniformly to seven attack policies while benign stays at 0.50; Replay and Certificate Tamper are included. One worker wrote atomic hashed A2 results. The original 582-cell verification was preserved and the final 258 outputs were separately SHA-256 verified; the composite matches every C8 trace and effective configuration to its frozen source position.

Method B removes terminal already-revoked cases from TP/TN/FP/FN. Decision Availability is committed malicious revocations divided by initially QE-qualified malicious nonterminal cases; zero denominators are undefined and pre-QE failures are reported separately. Fixed Opportunity Detection and Protection use emitted malicious message IDs from raw archived traces. Communication counts all attempts, including dropped transmissions and retries, with per-case denominators. Pooled confusion metrics and pooled P95 are distinct from means of seed-level metrics. Comparisons pair density, seed and trace hash; 95% percentile intervals bootstrap ten paired seed differences within each density with 5,000 resamples. Intervals are descriptive under the tested seeds.

## Measured primary results

{md_table(arch_headers, arch_data)}

{findings}

## Fault results

{md_table(fault_headers, fault_data)}

{fault_note}

## Sensitivity coverage

{md_table(factor_headers, factor_data)}

The full per-cell and aggregate results are in `FINAL_SENSITIVITY_SUMMARY.csv` and `FINAL_SENSITIVITY_AGGREGATES.csv`. Qualification pathways for the complete margin matrix are in `FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv`.

## Limits

""" + "\n".join(f"- {item}" for item in limitations) + "\n"
    methods_ar = f"""# منهجية البحث النهائية — V-PUFT مع HRW-PS

## التصميم الثابت

استُخدم السيناريو الخامس (الدوار الحضري) مع مخطط C8 وثماني وحدات RSU، منها خمس وحدات تحقق RSU-1 إلى RSU-5 وثلاث وحدات استشعار فقط. ميزانية العطل f=1 والنصاب البيزنطي 4/5 ونافذة الحالة 15 ثانية. الكثافات: 20 و40 و60 و80 و100؛ والبذور من 710001 إلى 710010. استُخدمت 50 آثاراً خاماً مشتركة موثقة ببصمات SHA-256. بقيت منهجية الأدلة الأصلية وMethod B وإعدادات Dataset B مجمدة.

## المعماريات وآلية HRW-PS

A0 مركزية C100؛ A1 موزعة أصلية؛ A2 موزعة مع ترتيب HRW حتمي لأعضاء التحقق الخمسة حسب هوية الشهادة المحاكاة وهوية المتحقق. يجمع المنسق الأول الدليل في الوضع الطبيعي، ولا يبدأ الاحتياطي جمعاً موازياً. يبدأ التعافي بعد فشل تسليم محدود أو غياب تقدم ضمن المهلة. لا تتغير هوية الدليل أو جذره أو توقيعه أو زمن رصده. لم تُغيّر شروط QE أو إعادة تحقق الأعضاء أو الإجماع أو السجل أو حالة الثقة. خوارزمية HRW منشورة سابقاً لدى Thaler وRavishankar (1998)، DOI: 10.1109/90.663936.

## الحملة والتحقق

تضم النتيجة النهائية المركبة 582 موضعاً: 150 أساسية، 48 أعطالاً، و384 حساسية موزعة على العوامل الستة، منها 96 لهامش القرار مع Replay وCertificate Tamper. أُعيد استخدام 170 خلية A0 و154 خلية A1 من Dataset C الأصلية المتحققة عند الالتزام `96e874db0b5f0d9e091d8e22e54541ed7cda8e20`، وأُنتجت 258 خلية A2 مصححة عند الالتزام `fb3f752f87c3876143665126cece7097cc4a649c`. تحققت بصمات المخرجات الجديدة على حدة، وطابق البيان المركب كل خلية بأثرها وتهيئتها العلمية المرجعية.

## المقاييس والاستدلال

يستبعد Method B الحالات اللاحقة للنقض النهائي من مصفوفة الالتباس. توافر القرار = قرارات النقض الخبيثة الملتزم بها / الحالات الخبيثة غير النهائية المؤهلة مبدئياً وفق QE. تعرض حالات ما قبل QE منفصلة. قياس فرص الكشف والحماية يعتمد رسائل الهجوم المنبعثة في الآثار الخام. تشمل تكلفة الاتصال جميع محاولات الإرسال والإسقاط وإعادة المحاولة. قُورنت البذور والكثافات والآثار على أزواج متطابقة، مع فواصل Bootstrap وصفية من 5000 إعادة سحب لعشر بذور لكل كثافة.

## النتائج الأساسية

{md_table(arch_headers, arch_data)}

تطابقت مصفوفة الالتباس المجمعة للمعماريتين A1 وA2 في التشغيل الطبيعي. خفضت إشارة التقدم ضمن ACK رسائل A2 مقارنة بنسختها السابقة، لكن A2 بقيت أعلى من A1 في الرسائل والبايتات لكل حالة. في تجارب الأعطال، تفوق متوسط استدعاء A2 على A1 قليلاً في التعطل والتوقف بعد ACK، وكان أدنى في التأخير العابر ضمن أربع بذور لكل كثافة. هذه فروق وصفية، ويجب قراءة إخفاقات ما قبل QE منفصلة عن توافر القرار المشروط بعد QE.

## حدود التفسير

- الشك في العطل لا يثبت وقوعه، وقد يخفي منسق خبيث دليلاً بعد الإقرار بالاستلام.
- سياق الحسم الواحد داخل المحاكي لا يثبت بروتوكول قفل بيزنطي موزعاً.
- لم تُختبر دورة تدوير الأسماء المستعارة الحقيقية ولا بيئات أخرى خارج C8 وإعدادات الدليل المجمدة.
- عدم ظهور فرق إحصائي لا يثبت تكافؤ المعماريات؛ عدد البذور عشر لكل كثافة.
"""
    save(DOCS / "VPUFT_Final_Methodology_EN.md", methods_en)
    save(DOCS / "VPUFT_Final_Methodology_AR.md", methods_ar)

    claims = "# Claims and limitations\n\n" + findings + "\n\n" + fault_note + "\n\n## Supported claims\n\n" + "\n".join(["- The final composite has 582 traced result positions: 324 preserved A0/A1 and 258 corrected A2, including all 96 margin cells.", "- A1 and corrected A2 had equal pooled primary Method B confusion counts and fixed-opportunity rates on the paired traces.", "- The progress-ACK reduced A2 status queries and attempted messages versus frozen A2, while A2 still exceeded A1's normal attempted message and byte cost.", "- Corrected A2 recovery was measured per activation; pre-QE losses and conditional Decision Availability are reported separately."]) + "\n\n## Limitations\n\n" + "\n".join(f"- {x}" for x in limitations) + "\n"
    save(DOCS / "CLAIMS_AND_LIMITATIONS.md", claims)
    committee = "# Committee response matrix\n\n" + md_table(["Question", "Response", "Evidence"], [
        ["Why C8 and five validators?", "These are frozen approved infrastructure settings; QB resolves to 4/5.", "RSU8_INVARIANTS_REPORT.md; CAMPAIGN_SPEC.json"],
        ["Is HRW new?", "No. The research evaluates its integration as a primary–standby evidence coordinator.", "FINAL_HRW_PS_SPECIFICATION.md; DOI 10.1109/90.663936"],
        ["Does A2 improve primary security?", "A1 and A2 had identical pooled Method B confusion counts on the 50 shared traces; this does not establish general equivalence.", "FINAL_ARCHITECTURE_SUMMARY.csv; FINAL_PAIRED_COMPARISONS.csv"],
        ["Does A2 reduce communication?", f"No in these runs: {f(all_arch['A2']['mean_seed_messages_per_decision'])} versus {f(all_arch['A1']['mean_seed_messages_per_decision'])} attempted messages per case.", "FINAL_COMMUNICATION_BREAKDOWN.csv"],
        ["What happens under coordinator faults?", "Corrected A2's mean recall is slightly above A1 under crash and ACK-stall, below A1 under transient delay for the four paired seeds per density; pre-QE failures remain separate.", "FINAL_COORDINATOR_RECOVERY.csv; FINAL_DECISION_AVAILABILITY.csv"],
        ["Was margin sensitivity included?", "Yes: all 96 shifted cells plus 24 matched baseline reference cells; seven attack policies shifted, benign frozen.", "FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv; FINAL_SENSITIVITY_AGGREGATES.csv"],
        ["Were previous datasets changed?", "Dataset B, original Dataset C, and the 16-cell diagnostic remain preserved; the final 258 A2 cells use a separate directory and commit.", "ARCHIVE_VERIFICATION_REPORT.md; FINAL_PROVENANCE_MANIFEST.json"],
    ]) + "\n"
    save(DOCS / "COMMITTEE_RESPONSE_MATRIX.md", committee)

    css = """<style>body{font-family:Segoe UI,Arial,sans-serif;color:#17283b;max-width:1180px;margin:auto;padding:28px;line-height:1.55;background:#f7f9fc}h1,h2,h3{line-height:1.2;color:#12375a}nav{position:sticky;top:0;background:#fff;padding:12px;border:1px solid #dce5ed;z-index:3;display:flex;flex-wrap:wrap;gap:14px}nav a{color:#145c92;text-decoration:none}section{background:#fff;margin:18px 0;padding:20px;border:1px solid #dce5ed;border-radius:8px}table{border-collapse:collapse;display:block;overflow:auto;width:100%;margin:16px 0}th,td{border:1px solid #d5dfe8;padding:7px 10px;text-align:right;white-space:nowrap}th:first-child,td:first-child{text-align:left}th{background:#e8f0f7}caption{text-align:left;font-weight:bold;margin:8px 0}.lead{font-size:1.12rem}.note{border-left:4px solid #cf7d2a;padding:8px 14px;background:#fff8ee}.legend span{margin-right:18px}.legend b{display:inline-block;width:12px;height:12px;margin-right:5px}@media print{nav{position:static}section{break-inside:avoid}body{background:#fff;padding:0}} </style>"""
    sections = []
    sections.append('<section id="overview"><h2>Study and verified provenance</h2><p class="lead">' + html.escape(findings) + '</p><p>582 traced result positions: 170 historical A0, 154 historical A1, and 258 corrected final A2. All use 50 shared C8 raw traces and matching frozen scientific configurations. Historical code commit <code>96e874db0b5f0d9e091d8e22e54541ed7cda8e20</code>; final A2 code commit <code>fb3f752f87c3876143665126cece7097cc4a649c</code>. Dataset B, original Dataset C, and the 16-cell diagnostic remain separate.</p>' + html_table(factor_headers, factor_data, "Final composite campaign coverage") + '</section>')
    sections.append('<section id="security"><h2>1. Security</h2><p>Method B excludes terminal already-revoked cases. Fixed Opportunity metrics retain all emitted malicious message IDs as their denominator.</p>' + html_table(arch_headers, arch_data, "Pooled primary security and seed-level performance") + html_table(density_headers, density_data, "Primary results by density") + '</section>')
    sections.append('<section id="communication"><h2>2. Communication and performance</h2><p class="note">A2 had higher attempted message and byte cost per case than A1 under normal traffic. All transport attempts, including dropped transmissions and retries, are counted.</p>' + html_table(comm_headers, comm_data, "Primary communication attempts and bytes by message type") + '</section>')
    sections.append('<section id="consensus"><h2>3. Consensus and ledger</h2><p>Five validators and QB=4/5 were fixed. Sensing-only RSUs did not vote or hold writable ledger replicas. Consensus and ledger overhead ratios use all attempted messages as their denominator. A0 has no PBFT session, so its consensus success rate is undefined.</p>' + html_table(consensus_headers, consensus_data, "Primary consensus and ledger outcomes") + '</section>')
    sections.append('<section id="recovery"><h2>4. Coordinator recovery and availability</h2><p>' + html.escape(fault_note) + '</p><p>Three normal-profile false activations occurred after finalization; their outcome latency is undefined and excluded from the latency mean. Their activations remain in the recovery-success denominator.</p>' + html_table(fault_headers, fault_data, "Coordinator fault outcomes") + html_table(recovery_headers, recovery_data, "HRW recovery counters") + html_table(recovery_detail_headers, recovery_detail, "Activation-level recovery and duplicate outcomes; final A2 only") + html_table(load_headers, load_data, "A2 normal primary coordinator assignment") + '</section>')
    sections.append('<section id="sensitivity"><h2>Six-factor sensitivity</h2><p>One factor varied at a time; all other approved settings remained frozen. The table covers every additional cell. Detailed paired differences are in FINAL_SENSITIVITY_SUMMARY.csv; grouped outcomes are in FINAL_SENSITIVITY_AGGREGATES.csv.</p>' + html_table(factor_headers, factor_data) + '<details><summary>Show all six-factor result rows</summary>' + html_table(sensitivity_headers, sensitivity_detail, "Mean outcomes by factor, level, architecture, density, and fault") + '</details><h3>Margin threshold matrix</h3><p>Common offsets apply to the seven attack policies; benign stays at 0.50. The threshold is used by both the weighted and cryptographic decisive gates.</p>' + html_table(margin_headers, margin_matrix) + html_table(margin_result_headers, margin_results, "Mean seed recall and FRR for all 96 margin cells and matched references") + '<h3>Margin recall at density 20</h3>' + line_chart({a: margin_plot[(a,20)] for a in ("A0","A1","A2")}, "Margin sensitivity recall at density 20") + '<h3>Margin recall at density 100</h3>' + line_chart({a: margin_plot[(a,100)] for a in ("A0","A1","A2")}, "Margin sensitivity recall at density 100") + html_table(pathway_headers, pathway_data, "QE pathways; unique initial case results, across both densities and four seeds") + '</section>')
    sections.append('<section id="statistics"><h2>Paired statistical comparisons</h2><p>Differences are A2 minus the comparator within density, seed, and identical trace hash. Intervals are 95% percentile bootstrap intervals from 5,000 seed-level paired resamples (n=10). Failure to find a difference does not establish equivalence.</p>' + html_table(paired_headers, paired_short, "Selected paired differences; full table in FINAL_PAIRED_COMPARISONS.csv") + '</section>')
    sections.append('<section id="limits"><h2>Claims and limitations</h2><ul>' + ''.join('<li>'+html.escape(item)+'</li>' for item in limitations) + '</ul><h3>Reproducible source files</h3><p>FINAL_PROVENANCE_MANIFEST.json, FINAL_CELL_VERIFICATION.json, FINAL_VALIDATION_REPORT.json, FINAL_METRICS_BY_SEED.csv, FINAL_SENSITIVITY_AGGREGATES.csv, FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv. The archived trace and frozen configuration manifests are under results/final_rsu8_hrw_campaign/.</p></section>')
    html_doc = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>V-PUFT Final Research Report</title>'+css+'</head><body><h1>V-PUFT Final Research Report</h1><p>HRW-Based Primary–Standby Evidence Coordination, Scenario 5 C8, Dataset C</p><nav>' + ''.join(f'<a href="#{target}">{label}</a>' for target,label in (("overview","Overview"),("security","Security"),("communication","Communication"),("consensus","Consensus & ledger"),("recovery","Recovery"),("sensitivity","Sensitivity"),("statistics","Statistics"),("limits","Limits"))) + '</nav>' + ''.join(sections) + '</body></html>'
    save(DOCS / "VPUFT_Final_Research_Report.html", html_doc)

    chapter_ar = methods_ar + "\n## نتائج الأعطال\n\n" + md_table(fault_headers, fault_data) + "\n\n## نشاط التعافي\n\n" + md_table(recovery_headers, recovery_data) + "\n\n## قياسات التعافي والتكرار من أحداث A2\n\n" + md_table(recovery_detail_headers, recovery_detail) + "\n\nوقعت ثلاثة تفعيلات تعافٍ كاذبة بعد تثبيت الحالة في الوضع الطبيعي؛ زمن النتيجة غير معرّف لها واستُبعد من متوسط الزمن مع بقائها في مقام نسبة نجاح التعافي.\n" + "\n## مصفوفة حساسية الهامش\n\n" + md_table(margin_headers, margin_matrix) + "\n\n## نتائج حساسية الهامش\n\n" + md_table(margin_result_headers, margin_results) + "\n\n## مسارات التأهيل\n\n" + md_table(pathway_headers, pathway_data) + "\n\n## حساسية العوامل الستة\n\n" + md_table(factor_headers, factor_data) + "\n\n## مرجعية النتائج\n\nيحتفظ `FINAL_PROVENANCE_MANIFEST.json` ببصمات الجداول والتحليل، ويحتفظ `FINAL_CELL_VERIFICATION.json` بنتيجة فحص مواضع النتائج المركبة.\n"
    save(DOCS / "VPUFT_Final_Chapter5_AR.md", chapter_ar)

    provenance = json.loads((OUT / "FINAL_PROVENANCE_MANIFEST.json").read_text(encoding="utf-8"))
    for name in ("FINAL_MARGIN_QUALIFICATION_PATHWAYS.csv",):
        provenance["artifacts"][name] = hashlib.sha256((OUT / name).read_bytes()).hexdigest()
    provenance["artifacts"][load_path.name] = hashlib.sha256(load_path.read_bytes()).hexdigest()
    provenance["deliverables"] = {name: hashlib.sha256((DOCS / name).read_bytes()).hexdigest() for name in ("VPUFT_Final_Methodology_EN.md", "VPUFT_Final_Methodology_AR.md", "CLAIMS_AND_LIMITATIONS.md", "COMMITTEE_RESPONSE_MATRIX.md", "VPUFT_Final_Research_Report.html", "VPUFT_Final_Chapter5_AR.md")}
    provenance["report_builder_script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    provenance["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    save(OUT / "FINAL_PROVENANCE_MANIFEST.json", json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status":"PASS","html_bytes":len(html_doc.encode()),"margin_pathway_rows":len(pathways),"deliverables":list(provenance["deliverables"])}, indent=2))


if __name__ == "__main__":
    main()
