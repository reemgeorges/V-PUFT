from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path
import numpy as np
import pandas as pd

KEYS = ["density", "seed", "layout", "architecture"]
CONFUSION = ["TP", "FP", "TN", "FN"]
OPPS = ["attack_message_opportunities", "observed_attack_messages", "unobserved_attack_messages",
        "successfully_detected_attack_messages", "missed_attack_messages", "protected_attack_messages"]
SENSITIVITY_VARIANT_IDS = {
    "freshness_12s", "freshness_30s", "position_sources_1",
    "position_sources_3", "pdr_0.95", "pdr_1.00",
}
ABLATION_VARIANT_IDS = {"ablation_A_report_mass", "ablation_C_no_diversity_gates"}

def partition_analysis_variants(frame):
    """Separate preregistered sensitivity treatments from diagnostic ablations."""
    observed = set(frame.variant_id.dropna().astype(str)) - {"baseline"}
    expected = SENSITIVITY_VARIANT_IDS | ABLATION_VARIANT_IDS
    unexpected = observed - expected
    if unexpected:
        raise ValueError(f"variant inventory mismatch: unexpected={sorted(unexpected)}")
    sensitivity = frame[frame.variant_id.isin(SENSITIVITY_VARIANT_IDS)].copy()
    ablation = frame[frame.variant_id.isin(ABLATION_VARIANT_IDS)].copy()
    return sensitivity, ablation

def state_aware_false_positives(decisions):
    """Return benign revocations in evaluated windows, excluding terminal rows."""
    reason = decisions.reason.fillna("").astype(str)
    return decisions[
        (pd.to_numeric(decisions.ground_truth_malicious, errors="coerce") == 0)
        & (pd.to_numeric(decisions.predicted_revoked, errors="coerce") == 1)
        & (pd.to_numeric(decisions.qualification_recorded, errors="coerce") == 1)
        & (reason != "already_revoked_terminal_state")
    ].copy()

def accumulate_directional_evidence(state, chunk):
    """Union distinct provenance IDs by case and report direction across chunks."""
    key_cols=["variant_id","density","seed","layout","architecture","case_id"]
    value_cols=["observation_root_id","source_id","geographic_cell"]
    valid=chunk[(pd.to_numeric(chunk.validity,errors="coerce")==1)
                & pd.to_numeric(chunk.direction,errors="coerce").isin([-1,1])]
    for key, group in valid.groupby(key_cols+["direction"],sort=False,dropna=False):
        key=(*key[:-1],int(key[-1]))
        bucket=state.setdefault(key,{name:set() for name in value_cols})
        for column in value_cols:
            bucket[column].update(str(value) for value in group[column].dropna().unique()
                                  if str(value).strip())

def normalize_evidence_architecture(frame):
    mapping={"centralized_vpuft":"C100",
             "distributed_rsu_vpuft_extension":"Distributed"}
    normalized=frame.copy()
    normalized["architecture"]=normalized.architecture.map(mapping)
    if normalized.architecture.isna().any():
        raise ValueError("unrecognized architecture label in detailed evidence provenance")
    return normalized

def stream_evidence_diversity(path, chunksize=200_000):
    """Read only baseline C6/C8 provenance and preserve valid opposing reports."""
    columns=["variant_id","density","seed","layout","architecture","case_id",
             "validity","direction","observation_root_id","source_id","geographic_cell"]
    state={}
    for chunk in pd.read_csv(path,usecols=columns,chunksize=chunksize,
                             dtype={"variant_id":"string","layout":"string","architecture":"string",
                                    "case_id":"string","observation_root_id":"string",
                                    "source_id":"string","geographic_cell":"string"}):
        chunk=normalize_evidence_architecture(chunk)
        chunk=chunk[(chunk.variant_id=="baseline")&chunk.layout.isin(["C6","C8"])]
        accumulate_directional_evidence(state,chunk)
    rows=[]
    for key,sets in state.items():
        *case_key,direction=key
        rows.append({**dict(zip(columns[:6],case_key)),"direction":direction,
                     **{name:len(values) for name,values in sets.items()}})
    return pd.DataFrame(rows)

def require_unique(frame, keys, label):
    if frame.duplicated(keys, keep=False).any():
        raise ValueError("duplicate " + label + " key " + repr(keys))

def pair_variant_rows(variants, baseline, *, keys):
    """Pair each treatment cell to one baseline; no rows are dropped."""
    if "variant_id" not in variants.columns:
        raise ValueError("variants must carry variant_id")
    require_unique(variants, ["variant_id", *keys], "variant comparison")
    require_unique(baseline, keys, "baseline comparison")
    paired = variants.merge(baseline, on=keys, how="left",
                            suffixes=("_variant", "_baseline"),
                            validate="many_to_one", indicator=True)
    if len(paired) != len(variants):
        raise ValueError("paired merge changed treatment row count")
    if not (paired["_merge"] == "both").all():
        raise ValueError("missing baseline comparison for a treatment row")
    paired = paired.drop(columns="_merge")
    for column in variants.columns:
        left, right = column + "_variant", column + "_baseline"
        if (column not in keys and column != "variant_id"
                and column in baseline.columns and left in paired and right in paired
                and pd.api.types.is_numeric_dtype(variants[column]) and not pd.api.types.is_bool_dtype(variants[column])):
            paired[column + "_delta"] = paired[left] - paired[right]
    return paired

def summarize_paired(dframe, group_keys, outcomes):
    rng = np.random.default_rng(20261120)
    rows = []
    for group_key, group in dframe.groupby(group_keys, sort=True):
        group_key = group_key if isinstance(group_key, tuple) else (group_key,)
        row = dict(zip(group_keys, group_key))
        row["paired_seeds"] = int(group.seed.nunique())
        for outcome in outcomes:
            values = group[outcome].astype(float).to_numpy()
            row[outcome + "_mean"] = float(values.mean())
            row[outcome + "_median"] = float(np.median(values))
            row[outcome + "_improved"] = int((values > 1e-12).sum())
            row[outcome + "_unchanged"] = int((np.abs(values) <= 1e-12).sum())
            row[outcome + "_worsened"] = int((values < -1e-12).sum())
            draws = rng.choice(values, size=(10000, len(values)), replace=True).mean(axis=1)
            row[outcome + "_bootstrap95_low"] = float(np.quantile(draws, 0.025))
            row[outcome + "_bootstrap95_high"] = float(np.quantile(draws, 0.975))
        rows.append(row)
    return pd.DataFrame(rows)
def rates(g):
    tp, fp, tn, fn = (int(g[c].sum()) for c in CONFUSION)
    precision = tp/(tp+fp) if tp+fp else float("nan")
    recall = tp/(tp+fn) if tp+fn else float("nan")
    frr = fp/(fp+tn) if fp+tn else float("nan")
    f1 = 2*precision*recall/(precision+recall) if precision+recall else float("nan")
    den = (tp+fp)*(tp+fn)*(tn+fp)*(tn+fn)
    mcc = (tp*tn-fp*fn)/np.sqrt(den) if den else float("nan")
    return dict(TP=tp, FP=fp, TN=tn, FN=fn, pooled_precision=precision,
                pooled_state_recall=recall, pooled_FRR=frr, pooled_F1=f1, pooled_MCC=mcc)

def aggregate_all_density_metrics(metrics, opportunities):
    """Summarize paired density-seed cells without conflating pooled and macro rates."""
    keys = ["density", "seed", "layout", "architecture"]
    require_unique(metrics, keys, "all-density metric cell")
    require_unique(opportunities, keys, "all-density opportunity cell")
    joined = metrics.merge(opportunities, on=keys, how="inner", validate="one_to_one")
    if len(joined) != len(metrics) or len(joined) != len(opportunities):
        raise ValueError("all-density metrics and opportunities are not fully paired")
    rows = []
    for (layout, architecture), group in joined.groupby(["layout", "architecture"], sort=True):
        row = {"layout": layout, "architecture": architecture,
               "paired_density_seed_cells": int(len(group)),
               "distinct_densities": int(group.density.nunique()),
               "seeds_per_density": int(group.groupby("density").seed.nunique().min()),
               **rates(group)}
        macro_fields = [
            ("malicious_revocation_recall", "macro_state_recall"),
            ("trust_precision", "macro_precision"),
            ("false_revocation_rate", "macro_FRR"),
            ("trust_f1", "macro_F1"), ("mcc", "macro_MCC"),
            ("opportunity_detection_recall", "macro_opportunity_detection_recall"),
            ("protected_opportunity_fraction", "macro_protected_fraction"),
            ("decision_availability_fraction", "macro_decision_availability"),
        ]
        for source, target in macro_fields:
            row[target] = float(group[source].mean())
        for source, target in [
            ("p95_e2e_ms", "mean_seed_p95_e2e_ms"),
            ("messages_per_case", "mean_seed_messages_per_case"),
            ("pdr", "mean_seed_pdr"),
            ("p95_ledger_consistency_delay_ms", "mean_seed_p95_ledger_consistency_delay_ms"),
            ("cpu_time_seconds_raw", "mean_seed_cpu_time_seconds_raw"),
            ("peak_memory_kb", "mean_seed_peak_memory_kb"),
        ]:
            row[target] = float(group[source].mean())
        opportunity_total = int(group.attack_message_opportunities.sum())
        row.update({
            "eligible_windows": int(group.case_window_eligible.sum()),
            "terminal_excluded_windows": int(group.terminal_excluded_windows.sum()),
            "attack_opportunities": opportunity_total,
            "observed_opportunities": int(group.observed_attack_messages.sum()),
            "unobserved_opportunities": int(group.unobserved_attack_messages.sum()),
            "detected_opportunities": int(group.successfully_detected_attack_messages.sum()),
            "protected_opportunities": int(group.protected_attack_messages.sum()),
            "pooled_opportunity_detection_recall": (
                float(group.successfully_detected_attack_messages.sum() / opportunity_total)
                if opportunity_total else float("nan")),
            "pooled_protected_fraction": (
                float(group.protected_attack_messages.sum() / opportunity_total)
                if opportunity_total else float("nan")),
            "messages_total": int(group.messages_total.sum()),
            "case_windows": int(group.case_count.sum()),
            "messages_per_case_pooled": float(group.messages_total.sum() / group.case_count.sum()),
            "decision_availability_successes": int(group.decision_availability_successes.sum()),
            "decision_availability_qualified": int(group.decision_availability_qualified_denominator.sum()),
        })
        row["pooled_decision_availability"] = (
            row["decision_availability_successes"] / row["decision_availability_qualified"]
            if row["decision_availability_qualified"] else float("nan"))
        rows.append(row)
    return pd.DataFrame(rows)

def sha(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""): h.update(block)
    return h.hexdigest()

def analyze(results, out):
    m=pd.read_csv(results/"METRICS_BY_SEED.csv")
    o=pd.read_csv(results/"FIXED_OPPORTUNITIES.csv")
    a=pd.read_csv(results/"DECISION_AVAILABILITY.csv")
    for frame,keys,label in [
        (m,["variant_id",*KEYS],"metric cell"),
        (o,["variant_id",*KEYS],"opportunity cell"),
        (a,["variant_id",*KEYS,"case_id"],"availability case")]:
        require_unique(frame,keys,label)

    # Case-level FP identity and independent evidence diversity are checked
    # against the detailed signed-evidence projection, without deduplicating rows.
    decision_columns=["variant_id","density","seed","layout","architecture","case_id","vehicle_id",
        "ground_truth_malicious","committed","predicted_revoked","previous_state","reason","qualification_recorded",
        "new_state","opened_at","supporting_roots","supporting_sources","supporting_cells",
        "opposing_roots","opposing_sources","opposing_cells"]
    decisions=pd.read_csv(results/"CASE_DECISIONS.csv",usecols=decision_columns)
    decisions=decisions[(decisions.variant_id=="baseline")&decisions.layout.isin(["C6","C8"])]
    require_unique(decisions,["variant_id","density","seed","layout","architecture","case_id"],"decision case")
    fp=state_aware_false_positives(decisions)
    fp_keys=["density","seed","architecture","case_id"]
    fp6=fp[fp.layout=="C6"][fp_keys].assign(in_c6=True)
    fp8=fp[fp.layout=="C8"][fp_keys].assign(in_c8=True)
    fp_compare=fp6.merge(fp8,on=fp_keys,how="outer",validate="one_to_one")
    fp_compare["in_c6"]=fp_compare.in_c6.eq(True)
    fp_compare["in_c8"]=fp_compare.in_c8.eq(True)
    fp_compare["status"]=np.select([fp_compare.in_c6&fp_compare.in_c8,fp_compare.in_c8,fp_compare.in_c6],
                                   ["persistent","introduced_in_C8","resolved_in_C8"],default="invalid")
    fp_count=fp.groupby(["density","seed","layout","architecture"],sort=True).size().to_dict()
    for row in m[m.variant_id=="baseline"].itertuples():
        expected=int(row.FP)
        actual=fp_count.get((row.density,row.seed,row.layout,row.architecture),0)
        if expected!=actual:
            raise ValueError(f"state-aware FP identity/count mismatch at {row.density}/{row.layout}/{row.architecture}: {expected}!={actual}")

    evidence=stream_evidence_diversity(results/"CASE_EVIDENCE_DIVERSITY.csv")
    evidence_key=["variant_id","density","seed","layout","architecture","case_id"]
    evidence_pivot=evidence.pivot(index=evidence_key,columns="direction",values=["observation_root_id","source_id","geographic_cell"])
    evidence_pivot.columns=[f"{'supporting' if direction==1 else 'opposing'}_{name}"
                            for name,direction in evidence_pivot.columns]
    evidence_pivot=evidence_pivot.reset_index()
    detail=decisions.merge(evidence_pivot,on=evidence_key,how="left",validate="one_to_one")
    for direction in ("supporting","opposing"):
        for field in ("observation_root_id","source_id","geographic_cell"):
            detailed=detail[f"{direction}_{field}"].fillna(0).astype(int)
            recorded=detail[f"{direction}_{'roots' if field=='observation_root_id' else 'sources' if field=='source_id' else 'cells'}"].fillna(0).astype(int)
            if not detailed.equals(recorded):
                mismatch=detail.loc[detailed.ne(recorded),evidence_key+
                    [f"{direction}_{field}",f"{direction}_{'roots' if field=='observation_root_id' else 'sources' if field=='source_id' else 'cells'}"]].head(5)
                raise ValueError(f"detailed evidence diversity disagrees with case record for {direction} {field}: {mismatch.to_dict('records')}")
            detail[f"{direction}_{field}"]=detailed
    mal=detail[(pd.to_numeric(detail.ground_truth_malicious,errors="coerce")==1)
               &(detail.previous_state.astype(str).str.lower()!="revoked")]
    m6=mal[mal.layout=="C6"].drop(columns="variant_id").set_index(["density","seed","architecture","case_id"])
    m8=mal[mal.layout=="C8"].drop(columns="variant_id").set_index(["density","seed","architecture","case_id"])
    common=m6.join(m8,how="inner",lsuffix="_C6",rsuffix="_C8")
    diversity_rows=[]
    for (density,architecture),g in common.groupby(level=[0,2],sort=True):
        record={"density":int(density),"architecture":architecture,"common_malicious_case_windows":len(g)}
        for field in ("observation_root_id","source_id","geographic_cell"):
            c6=g[f"supporting_{field}_C6"]
            c8=g[f"supporting_{field}_C8"]
            delta=c8-c6
            record.update({f"C6_mean_supporting_{field}":float(c6.mean()),
                           f"C8_mean_supporting_{field}":float(c8.mean()),
                           f"mean_delta_supporting_{field}":float(delta.mean()),
                           f"cases_increased_supporting_{field}":int((delta>0).sum()),
                           f"cases_unchanged_supporting_{field}":int((delta==0).sum()),
                           f"cases_decreased_supporting_{field}":int((delta<0).sum()),
                           f"C6_fraction_at_least_2_{field}":float((c6>=2).mean()),
                           f"C8_fraction_at_least_2_{field}":float((c8>=2).mean())})
        diversity_rows.append(record)
    base=m[m.variant_id=="baseline"].copy()
    bo=o[o.variant_id=="baseline"].copy()
    if len(base)!=200 or len(bo)!=200:
        raise ValueError("expected exactly 200 primary baseline cells")
    all_density = aggregate_all_density_metrics(base, bo)

    # Pooled counts/rates and arithmetic mean of per-seed rates are separate.
    cells=[]
    for (density,layout,architecture),g in base.groupby(["density","layout","architecture"],sort=True):
        q=bo[(bo.density==density)&(bo.layout==layout)&(bo.architecture==architecture)]
        row={"variant_id":"baseline","density":int(density),"layout":layout,
             "architecture":architecture,"seeds":int(g.seed.nunique()),
             "case_windows":int(g.case_count.sum()),
             "eligible_windows":int(g.case_window_eligible.sum()),
             "terminal_excluded_windows":int(g.terminal_excluded_windows.sum()),**rates(g)}
        for c in ["malicious_revocation_recall","trust_precision","false_revocation_rate","trust_f1","mcc"]:
            row["macro_"+c]=float(g[c].mean())
        n=int(q.attack_message_opportunities.sum())
        row.update(attack_opportunities=n,observed_opportunities=int(q.observed_attack_messages.sum()),
                   unobserved_opportunities=int(q.unobserved_attack_messages.sum()),
                   detected_opportunities=int(q.successfully_detected_attack_messages.sum()),
                   protected_opportunities=int(q.protected_attack_messages.sum()),
                   pooled_opportunity_detection_recall=float(q.successfully_detected_attack_messages.sum()/n),
                   pooled_protected_fraction=float(q.protected_attack_messages.sum()/n),
                   macro_opportunity_detection_recall=float(q.opportunity_detection_recall.mean()),
                   macro_protected_fraction=float(q.protected_opportunity_fraction.mean()))
        for c in ["p95_e2e_ms","messages_per_case","pdr","p95_ledger_consistency_delay_ms",
                  "cpu_time_seconds_raw","peak_memory_kb"]:
            row["mean_seed_"+c]=float(g[c].mean())
            row["median_seed_"+c]=float(g[c].median())
        row["messages_per_case_pooled"]=float(g.messages_total.sum()/g.case_count.sum())
        successes=int(g.decision_availability_successes.sum())
        qualified=int(g.decision_availability_qualified_denominator.sum())
        row.update(decision_availability_successes=successes,decision_availability_qualified=qualified,
                   pooled_decision_availability=successes/qualified if qualified else float("nan"),
                   macro_decision_availability=float(g.decision_availability_fraction.mean()))
        cells.append(row)

    # C6 and C8 are paired on density, seed, architecture, with one row per side.
    pairkeys=["density","seed","architecture"]
    fields=CONFUSION+["malicious_revocation_recall","trust_precision","false_revocation_rate",
        "trust_f1","mcc","case_window_eligible","terminal_excluded_windows","p95_e2e_ms",
        "messages_per_case","messages_total","cpu_time_seconds_raw","peak_memory_kb","pdr",
        "p95_ledger_consistency_delay_ms","decision_availability_fraction",
        "decision_availability_successes","decision_availability_qualified_denominator"]
    c6=base[base.layout=="C6"][pairkeys+fields]
    c8=base[base.layout=="C8"][pairkeys+fields]
    require_unique(c6,pairkeys,"C6 seed record"); require_unique(c8,pairkeys,"C8 seed record")
    pair=c8.merge(c6,on=pairkeys,how="outer",suffixes=("_C8","_C6"),validate="one_to_one",indicator=True)
    if len(pair)!=100 or not (pair["_merge"]=="both").all():
        raise ValueError("expected 100 matched C6/C8 architecture-seed pairs")
    pair=pair.drop(columns="_merge")
    for c in fields: pair[c+"_delta_C8_minus_C6"]=pair[c+"_C8"]-pair[c+"_C6"]
    oppfields=["attack_message_opportunities","observed_attack_messages","unobserved_attack_messages",
               "successfully_detected_attack_messages","missed_attack_messages","opportunity_detection_recall",
               "protected_attack_messages","protected_opportunity_fraction"]
    o6=bo[bo.layout=="C6"][pairkeys+oppfields]
    o8=bo[bo.layout=="C8"][pairkeys+oppfields]
    require_unique(o6,pairkeys,"C6 opportunity"); require_unique(o8,pairkeys,"C8 opportunity")
    op=o8.merge(o6,on=pairkeys,how="outer",suffixes=("_C8","_C6"),validate="one_to_one",indicator=True)
    if len(op)!=100 or not (op["_merge"]=="both").all():
        raise ValueError("expected 100 matched C6/C8 opportunity pairs")
    op=op.drop(columns="_merge")
    if not (op.attack_message_opportunities_C8==op.attack_message_opportunities_C6).all():
        raise ValueError("C6/C8 attack opportunity denominator mismatch")
    for c in oppfields: op[c+"_delta_C8_minus_C6"]=op[c+"_C8"]-op[c+"_C6"]
    pairs=pair.merge(op,on=pairkeys,validate="one_to_one")
    layout_summary=summarize_paired(pairs,["density","architecture"],[
        "malicious_revocation_recall_delta_C8_minus_C6","TP_delta_C8_minus_C6","FP_delta_C8_minus_C6",
        "TN_delta_C8_minus_C6","FN_delta_C8_minus_C6","trust_precision_delta_C8_minus_C6",
        "false_revocation_rate_delta_C8_minus_C6","trust_f1_delta_C8_minus_C6","mcc_delta_C8_minus_C6",
        "opportunity_detection_recall_delta_C8_minus_C6","protected_opportunity_fraction_delta_C8_minus_C6",
        "observed_attack_messages_delta_C8_minus_C6","successfully_detected_attack_messages_delta_C8_minus_C6",
        "protected_attack_messages_delta_C8_minus_C6","p95_e2e_ms_delta_C8_minus_C6",
        "messages_per_case_delta_C8_minus_C6","pdr_delta_C8_minus_C6",
        "p95_ledger_consistency_delay_ms_delta_C8_minus_C6","cpu_time_seconds_raw_delta_C8_minus_C6",
        "decision_availability_fraction_delta_C8_minus_C6"])

    # Sensitivity treatment key includes variant_id; shared baseline key is many-to-one.
    sensitivity_frame, ablation_frame = partition_analysis_variants(m)
    sens=sensitivity_frame[sensitivity_frame.layout=="C8"].copy()
    if len(sens)!=96: raise ValueError("expected 96 sensitivity metric cells")
    sb=base[(base.layout=="C8")&base.density.isin([20,100])&base.seed.isin([710001,710002,710003,710004])].drop(columns="variant_id")
    if len(sb)!=16: raise ValueError("expected 16 paired C8 baseline cells")
    sens_pairs=pair_variant_rows(sens,sb,keys=KEYS)
    sensitivity_opportunities, ablation_opportunities = partition_analysis_variants(o)
    so=sensitivity_opportunities[sensitivity_opportunities.layout=="C8"].copy()
    sob=bo[(bo.layout=="C8")&bo.density.isin([20,100])&bo.seed.isin([710001,710002,710003,710004])].drop(columns="variant_id")
    sens_op=pair_variant_rows(so,sob,keys=KEYS)
    add=["opportunity_detection_recall_delta","protected_opportunity_fraction_delta",
         "observed_attack_messages_delta","successfully_detected_attack_messages_delta",
         "protected_attack_messages_delta"]
    sens_pairs=sens_pairs.merge(sens_op[["variant_id",*KEYS,*add]],
                                on=["variant_id",*KEYS],how="inner",validate="one_to_one")
    if len(sens_pairs)!=96: raise ValueError("sensitivity pairing changed row count")
    sensitivity_summary=summarize_paired(sens_pairs,["variant_id","density","architecture"],[
        "malicious_revocation_recall_delta","TP_delta","FP_delta","TN_delta","FN_delta",
        "trust_precision_delta","false_revocation_rate_delta","trust_f1_delta","mcc_delta",
        "opportunity_detection_recall_delta","protected_opportunity_fraction_delta",
        "observed_attack_messages_delta","successfully_detected_attack_messages_delta",
        "protected_attack_messages_delta","p95_e2e_ms_delta","messages_per_case_delta",
        "pdr_delta","p95_ledger_consistency_delay_ms_delta","cpu_time_seconds_raw_delta",
        "terminal_excluded_windows_delta"])

    abl=ablation_frame[ablation_frame.layout=="C8"].copy()
    if len(abl)!=32: raise ValueError("expected exactly 32 C8 ablation metric cells")
    abl_pairs=pair_variant_rows(abl,sb,keys=KEYS)
    ao=ablation_opportunities[ablation_opportunities.layout=="C8"].copy()
    ab=bo[(bo.layout=="C8")&bo.density.isin([20,100])&bo.seed.isin([710001,710002,710003,710004])].drop(columns="variant_id")
    if len(ao)!=32: raise ValueError("expected exactly 32 C8 ablation opportunity cells")
    ao_pairs=pair_variant_rows(ao,ab,keys=KEYS)
    abl_add=["opportunity_detection_recall_delta","protected_opportunity_fraction_delta",
             "observed_attack_messages_delta","successfully_detected_attack_messages_delta",
             "protected_attack_messages_delta"]
    abl_pairs=abl_pairs.merge(ao_pairs[["variant_id",*KEYS,*abl_add]],
                              on=["variant_id",*KEYS],how="inner",validate="one_to_one")
    if len(abl_pairs)!=32: raise ValueError("ablation pairing changed row count")
    ablation_summary=summarize_paired(abl_pairs,["variant_id","density","architecture"],[
        "malicious_revocation_recall_delta","TP_delta","FP_delta","TN_delta","FN_delta",
        "trust_precision_delta","false_revocation_rate_delta","trust_f1_delta","mcc_delta",
        "opportunity_detection_recall_delta","protected_opportunity_fraction_delta",
        "observed_attack_messages_delta","successfully_detected_attack_messages_delta",
        "protected_attack_messages_delta","p95_e2e_ms_delta","messages_per_case_delta",
        "pdr_delta","p95_ledger_consistency_delay_ms_delta","cpu_time_seconds_raw_delta",
        "terminal_excluded_windows_delta"])

    av=[]
    for (variant,density,layout,architecture),g in a.groupby(["variant_id","density","layout","architecture"],sort=True):
        cats=g.category.value_counts().to_dict()
        eligible=g[(g.category!="already_terminal")&(g.first_qe_qualified.fillna(0).astype(int)==1)]
        av.append({"variant_id":variant,"density":int(density),"layout":layout,"architecture":architecture,
                   "case_rows":len(g),"successful_committed_revocations":int(cats.get("successful_committed_revocation",0)),
                   "qualified_denominator":len(eligible),
                   "pooled_decision_availability":(int(cats.get("successful_committed_revocation",0))/len(eligible) if len(eligible) else float("nan")),
                   **{"category_"+str(k):int(v) for k,v in cats.items()}})
    outages=a[(a.variant_id=="baseline")&(a.architecture=="C100")
              &(a.category=="central_server_unavailability")].copy()
    outage_counts=outages.groupby(["density","seed","case_id"],sort=True).layout.nunique().to_dict()
    outage_details=[]
    for outage in outages.itertuples():
        prior=decisions[(decisions.density==outage.density)&(decisions.seed==outage.seed)
            &(decisions.layout==outage.layout)&(decisions.architecture=="C100")
            &(decisions.vehicle_id==outage.vehicle_id)]
        current=prior[prior.case_id==outage.case_id]
        later=prior[pd.to_numeric(prior.opened_at,errors="coerce")>
                    float(current.opened_at.iloc[0] if len(current) else -1)].sort_values("opened_at")
        subsequent_committed=later[(later.new_state.astype(str)=="revoked")
                                   &(pd.to_numeric(later.committed,errors="coerce")==1)]
        terminal_after=later[later.previous_state.astype(str).str.lower()=="revoked"]
        outage_details.append({"density":int(outage.density),"seed":int(outage.seed),
            "layout":outage.layout,"case_id":outage.case_id,"vehicle_id":outage.vehicle_id,
            "availability_assignment_unavailable":not bool(outage.central_server_assignment_available),
            "paired_layouts_with_same_outage_case":int(outage_counts[(outage.density,outage.seed,outage.case_id)]),
            "first_subsequent_committed_revocation_case_id":(subsequent_committed.case_id.iloc[0] if len(subsequent_committed) else ""),
            "subsequent_terminal_windows":len(terminal_after)})
    out.mkdir(parents=True,exist_ok=True)
    pd.DataFrame(cells).to_csv(out/"PRIMARY_METRICS_BY_DENSITY.csv",index=False)
    all_density.to_csv(out/"ALL_DENSITY_METRICS.csv",index=False)
    pairs.to_csv(out/"PAIRED_C6_C8_BY_SEED.csv",index=False)
    layout_summary.to_csv(out/"PAIRED_C6_C8_SUMMARY.csv",index=False)
    sens_pairs.to_csv(out/"SENSITIVITY_PAIRED_BY_SEED.csv",index=False)
    sensitivity_summary.to_csv(out/"SENSITIVITY_PAIRED_SUMMARY.csv",index=False)
    abl_pairs.to_csv(out/"ABLATION_PAIRED_BY_SEED.csv",index=False)
    ablation_summary.to_csv(out/"ABLATION_PAIRED_SUMMARY.csv",index=False)
    pd.DataFrame(av).to_csv(out/"DECISION_AVAILABILITY_SUMMARY.csv",index=False)
    pd.DataFrame(outage_details).to_csv(out/"CENTRAL_AVAILABILITY_OUTAGE_CASES.csv",index=False)
    fp_compare[fp_compare.status!="invalid"].to_csv(out/"FALSE_POSITIVE_CASE_AUDIT.csv",index=False)
    pd.DataFrame(diversity_rows).to_csv(out/"EVIDENCE_DIVERSITY_C6_C8.csv",index=False)
    source_files=["METRICS_BY_SEED.csv","FIXED_OPPORTUNITIES.csv","DECISION_AVAILABILITY.csv",
        "CASE_DECISIONS.csv","CASE_EVIDENCE_DIVERSITY.csv","RUN_MANIFEST.csv","TRACE_MANIFEST.json",
        "FROZEN_INPUT_HASHES.json","RUN_STATUS.json","EFFECTIVE_CONFIGS.json"]
    output_files=["PRIMARY_METRICS_BY_DENSITY.csv","PAIRED_C6_C8_BY_SEED.csv","PAIRED_C6_C8_SUMMARY.csv",
        "SENSITIVITY_PAIRED_BY_SEED.csv","SENSITIVITY_PAIRED_SUMMARY.csv","ABLATION_PAIRED_BY_SEED.csv",
        "ABLATION_PAIRED_SUMMARY.csv","DECISION_AVAILABILITY_SUMMARY.csv","CENTRAL_AVAILABILITY_OUTAGE_CASES.csv",
        "FALSE_POSITIVE_CASE_AUDIT.csv","EVIDENCE_DIVERSITY_C6_C8.csv","ALL_DENSITY_METRICS.csv"]
    status=json.loads((results/"RUN_STATUS.json").read_text(encoding="utf-8"))
    prov={"source_hashes":{f:sha(results/f) for f in source_files},
        "output_hashes":{f:sha(out/f) for f in output_files},
        "stage_checkpoint":{"status":status["status"],"stage":status["stage"],
                             "completed_cells":status["completed_cells"],
                             "completed_architecture_runs":status["completed_architecture_runs"],
                             "paired_trace_sets":50},
        "rows":{"primary_cells":len(base),"paired_layout_cells":len(pairs),
                "sensitivity_cells":len(sens_pairs),"ablation_cells":len(abl_pairs),
                "new_C8_false_positive_case_ids":int((fp_compare.status=="introduced_in_C8").sum()),
                "common_malicious_evidence_pairs":len(common)},
        "keys":{"unique_experiment_cell":["variant_id",*KEYS],"sensitivity_baseline_join":KEYS,
                "layout_pair":pairkeys},
        "merge_policy":"many-to-one for treatments to shared baseline after uniqueness checks; one-to-one for C6/C8; no deduplication",
        "aggregation":{"pooled":"sum counts then calculate rates","macro":"mean of per-seed rates",
          "resource":"mean/median of seed-level summaries; pooled messages/case = sum messages / sum case windows"}}
    prov["analysis_script_sha256"]=sha(Path("scripts/analyze_rsu8_rebaseline.py"))
    (out/"ANALYSIS_PROVENANCE.json").write_text(json.dumps(prov,indent=2,sort_keys=True),encoding="utf-8")
    print(json.dumps(prov,indent=2))

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--results",type=Path,default=Path("results/rsu8_rebaseline"))
    p.add_argument("--out",type=Path,default=Path("results/rsu8_rebaseline/analysis"))
    a=p.parse_args()
    analyze(a.results,a.out)

if __name__=="__main__": main()
