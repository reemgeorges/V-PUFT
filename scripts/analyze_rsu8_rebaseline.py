from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path
import numpy as np
import pandas as pd

KEYS = ["density", "seed", "layout", "architecture"]
CONFUSION = ["TP", "FP", "TN", "FN"]
OPPS = ["attack_message_opportunities", "observed_attack_messages", "unobserved_attack_messages",
        "successfully_detected_attack_messages", "missed_attack_messages", "protected_attack_messages"]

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
    base=m[m.variant_id=="baseline"].copy()
    bo=o[o.variant_id=="baseline"].copy()
    if len(base)!=200 or len(bo)!=200:
        raise ValueError("expected exactly 200 primary baseline cells")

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
    sens=m[(m.variant_id!="baseline")&(m.layout=="C8")].copy()
    if len(sens)!=96: raise ValueError("expected 96 sensitivity metric cells")
    sb=base[(base.layout=="C8")&base.density.isin([20,100])&base.seed.isin([710001,710002,710003,710004])].drop(columns="variant_id")
    if len(sb)!=16: raise ValueError("expected 16 paired C8 baseline cells")
    sens_pairs=pair_variant_rows(sens,sb,keys=KEYS)
    so=o[(o.variant_id!="baseline")&(o.layout=="C8")].copy()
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

    av=[]
    for (variant,density,layout,architecture),g in a.groupby(["variant_id","density","layout","architecture"],sort=True):
        cats=g.category.value_counts().to_dict()
        eligible=g[(g.category!="already_terminal")&(g.first_qe_qualified.fillna(0).astype(int)==1)]
        av.append({"variant_id":variant,"density":int(density),"layout":layout,"architecture":architecture,
                   "case_rows":len(g),"successful_committed_revocations":int(cats.get("successful_committed_revocation",0)),
                   "qualified_denominator":len(eligible),
                   "pooled_decision_availability":(int(cats.get("successful_committed_revocation",0))/len(eligible) if len(eligible) else float("nan")),
                   **{"category_"+str(k):int(v) for k,v in cats.items()}})
    out.mkdir(parents=True,exist_ok=True)
    pd.DataFrame(cells).to_csv(out/"PRIMARY_METRICS_BY_DENSITY.csv",index=False)
    pairs.to_csv(out/"PAIRED_C6_C8_BY_SEED.csv",index=False)
    layout_summary.to_csv(out/"PAIRED_C6_C8_SUMMARY.csv",index=False)
    sens_pairs.to_csv(out/"SENSITIVITY_PAIRED_BY_SEED.csv",index=False)
    sensitivity_summary.to_csv(out/"SENSITIVITY_PAIRED_SUMMARY.csv",index=False)
    pd.DataFrame(av).to_csv(out/"DECISION_AVAILABILITY_SUMMARY.csv",index=False)
    prov={"source_hashes":{f:sha(results/f) for f in ["METRICS_BY_SEED.csv","FIXED_OPPORTUNITIES.csv",
        "DECISION_AVAILABILITY.csv","RUN_MANIFEST.csv","TRACE_MANIFEST.json"]},
        "rows":{"primary_cells":len(base),"paired_layout_cells":len(pairs),"sensitivity_cells":len(sens_pairs)},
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
