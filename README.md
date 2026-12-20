# V-PUFT Research Framework v1.0.1

## النسخة الرسمية النهائية

فرع `main` هو مدخل المشروع النهائي لـ **V-PUFT HRW-PS** في Scenario 5 / C8. الملفات العلمية والتقارير والجداول المختصرة موجودة في هذا الفرع، أما مخرجات الخلايا الخام والآثار الكبيرة فمحفوظة محلياً مع بصمات منشأ موثقة، ولا يلزم تشغيل SUMO لقراءة النتائج المعتمدة.

- [خطة ومنهجية البحث](docs/final_research/MASTER_PLAN.md)، [تقرير HTML](docs/final_research/VPUFT_Final_Research_Report.html)، [الفصل الخامس PDF](docs/final_research/VPUFT_Final_Chapter5_AR.pdf)، [عرض السيمنار](docs/final_research/VPUFT_Final_Seminar.pptx).
- [بيان النتائج النهائي](results/final_hrw_ps_closure_v1/FINAL_PROVENANCE_MANIFEST.json)، [فحص الإغلاق](results/final_hrw_ps_closure_v1/FINAL_COMPLETION_AUDIT.json)، [مصفوفة 582 موضعاً](results/final_hrw_ps_closure_v1/RUN_MANIFEST_COMPOSITE.csv)، [مقاييس كل بذرة](results/final_hrw_ps_closure_v1/FINAL_METRICS_BY_SEED.csv).
- [ملحق قابلية إعادة الإنتاج](docs/final_research/supplementary_reproducibility/SUPPLEMENTARY_REPRODUCIBILITY_AR.md)، [الفيديو التوثيقي النهائي](results/final_hrw_ps_defense_video/VPUFT_HRW_PS_Final_Defense_Demo.mp4)، [مصادره وبصماته](results/final_hrw_ps_defense_video/VIDEO_PROVENANCE.json)، [تقرير فحصه](results/final_hrw_ps_defense_video/VIDEO_VALIDATION_REPORT_AR.md)، [سكربت إنتاجه المستقل](scripts/render_final_hrw_ps_defense_video.py).
- لإعادة تحليل الملفات الخام المحلية بعد استعادتها، اقرأ [خطة التجربة](docs/final_research/EXPERIMENT_PLAN.md)، [تقرير إغلاق العمل العملي](docs/final_research/PRACTICAL_CLOSURE_REPORT_AR.md)، وبيان النسخ `results/final_hrw_ps_closure_v1/RAW_OUTPUT_BACKUP.json`. السكربتات في `scripts/`؛ لا تُعد تشغيل الحملة العلمية عند قراءة النتائج.

الأكواد والتقارير التاريخية محفوظة في سجل Git والفروع الأرشيفية، وليست جزءاً من مسار التنفيذ العلمي النهائي.

## البحث النهائي: HRW-PS في السيناريو الحضري C8

المعمارية المقترحة في البحث النهائي هي **V-PUFT مع تنسيق الأدلة بمنسق أول واحتياطي وفق HRW**. تبقى A0 المركزية وA1 الموزعة الأصلية مرجعين للمقارنة. البنية الثابتة: 8 وحدات RSU، منها 5 متحققين و3 للاستشعار فقط، مع `f=1` ونصاب `QB=4/5` ونافذة حالة 15 ثانية. لم تتغير قواعد QE أو PBFT أو السجل أو Method B أو إعدادات الأدلة المجمدة.

التوثيق العلمي وخطة التنفيذ في [خطة البحث النهائية](docs/final_research/MASTER_PLAN.md)، والتقرير الحالي في [تقرير البحث HTML](docs/final_research/VPUFT_Final_Research_Report.html)، وسجل التنفيذ في [EXECUTION_PROGRESS_AR.md](docs/final_research/EXECUTION_PROGRESS_AR.md). تحفظ Dataset C الأصلية (582 خلية) في `results/final_rsu8_hrw_campaign/`، والتشخيص المصحح (16 خلية) في `results/hrw_ps_recovery_diagnostic_v2/`. اكتملت **258/258** خلية A2 نهائية مصححة، ورُكبت مع 324 نتيجة A0/A1 مرجعية محفوظة في بيان مستقل من **582 موضعاً** في `results/final_hrw_ps_closure_v1/RUN_MANIFEST_COMPOSITE.csv`؛ حالة التدقيق والإغلاق في [PRACTICAL_CLOSURE_REPORT_AR.md](docs/final_research/PRACTICAL_CLOSURE_REPORT_AR.md).

في الخلايا الأساسية الخمسين، طابقت A2 مصفوفة A1 وفق Method B: TP=975 وFP=0 وTN=11813 وFN=286. انخفضت رسائل A2 من 45.48 إلى 39.84 رسالة/حالة بعد تحسين إشارة التقدم، وبقيت أعلى من A1 عند 30.02. تعرض التقارير جميع العوامل الحساسة الستة، بما فيها 96 موضعاً لهامش القرار، وحدود الادعاءات والمقارنة الزوجية. أبقيت النتائج الخام الكبيرة محلياً مع بصماتها ونسختها الإضافية الموصوفة في `results/final_hrw_ps_closure_v1/RAW_OUTPUT_BACKUP.json`.

---

مشروع بحثي كامل وقابل للتجريب لموضوع:

**تقييم أداء شبكات المركبات اللاسلكية المعتمدة على سلاسل الكتل**  
**Performance Evaluation of Blockchain-Based VANETs**

## الأهداف الرسمية المعتمدة

الهدف العام: **دراسة طرق دمج تقنية سلاسل الكتل Blockchain مع شبكات المركبات اللاسلكية VANET وتقييم أداءها وتشمل:**

1. **مقارنة الطرق المختلفة المستخدمة في تحقيق المصادقة وتبادل الرسائل**
2. **اقتراح طوبولوجية الشبكة المناسبة التي تساعد في تحقيق أفضل أداء.**

النص الرسمي وربطه بالأدلة موثق في `docs/OBJECTIVES.md`.

يطبق المشروع بروتوكول ثقة مشتركاً:

**V-PUFT — Vehicular Provenance-aware Unified Framework for Trust**

على ثلاثة نماذج رئيسية فقط:

1. **Centralized V-PUFT**
2. **Distributed RSU V-PUFT + PBFT + Distributed Ledger**
3. **Ahmed-Inspired Witness V-PUFT + PBFT + Distributed Ledger**

أضيفت حملة مستقلة مضبوطة لدراسة `Topology × Vehicle Count` ومقارنة
Distributed RSU مع Centralized Remote على الأثر نفسه. بروتوكولها وحدود
ادعاءاتها وأوامرها موثقة في `docs/DENSITY_CAMPAIGN_PROTOCOL_AR.md`.

النموذج الثالث مستوحى من معمارية الشهود والعتبة وPBFT وBlockchain في Ahmed et al. (Sensors, 2022, DOI: 10.3390/s22176715). وهو ليس ادعاءً بأنه الكود الأصلي للمؤلفين، ولا ينفذ Threshold Ring Signature الخاصة بالمقالة حرفياً. يحتفظ المشروع بوضع مرجعي لعتبة الشهود داخل نتائج الـAblation، بينما القرار الرئيسي يمر دائماً عبر V-PUFT.

---

## عقد التفسير العلمي بعد التدقيق المستقل

- **Centralized ↔ Distributed RSU:** كلاهما يستهلك `bundle.rsu_cases` ويستخدم محرك V-PUFT والأوزان نفسها؛
  وهذه هي المقارنة الأنظف لدراسة كلفة/أثر مسار PBFT-style finalization والسجل الموزع مع ثبات منظور RSU. النتيجة المجمدة:
  لا تحسن في جودة التصنيف، مع كلفة تشغيلية للإنهاء.
- **Ahmed-Inspired ↔ RSU:** Ahmed يستهلك `bundle.witness_cases`، لذلك هذه **integrated evidence-path comparison**.
  تتغير معاً خصائص المصدر والحساس والضجيج والمدى والكثافة وعدد قفزات النقل وتوقيت الوصول/الحداثة.
  لا يجوز إسناد فرق Recall إلى Blockchain أو PBFT أو كثافة الجذور أو الشهود وحدهم.
- `validator_behaviors` فارغ في إعداد الحملة النهائية؛ لم تُختبر Byzantine safety تجريبياً.
- MCC أعلى وصفياً لمسار Ahmed لكنه غير دال تأكيدياً بعد Holm.
- قورنت تجريبياً طرق دمج مختلفة لتحقيق تبادل رسائل موثقة/موقعة مع تثبيت Ed25519 بين المسارات لضبط المقارنة؛ أما مقارنة cryptographic primitives المختلفة (PKI/Group/Ring/Threshold Ring وغيرها) فلم تُنفذ كbenchmark تجريبي وتبقى خارج نطاق الحملة.
- `selection_feasible=false` جزء من النتيجة ويجب إبقاؤه.
- ملف القرارات التاريخي لمسار Ahmed لا يحتوي `independent_roots`; الإصلاح البرمجي الحالي للمستقبل فقط ولا يعيد كتابة النتائج المجمدة.

---

## ما الذي يعمل فعلياً؟

- محرك V-PUFT واحد مشترك بين النماذج الثلاثة.
- أدلة موقعة بـEd25519 ومفاتيح حتمية قابلة لإعادة التجربة.
- `case_id` مستقل لكل مركبة ونوع هجوم.
- `observation_root_id` لمنع تضخيم الأدلة المشتقة من الملاحظة نفسها.
- معالجة الأدلة المؤيدة والمعارضة داخل الجذر نفسه.
- وزن هندسي موزون لعوامل:
  - ثقة الكاشف `C`
  - موثوقية المصدر `rho`
  - حداثة الدليل `F`
  - قابلية التحقق `Q`
  - استقلال الدليل `eta`
- نصاب متكيف حسب نوع الهجوم.
- حالات ثقة مرحلية: Trusted, Suspected, Quarantined, RevocationPending, Revoked.
- خادم مركزي مع Workers وQueue وفشل واختراق وسجل تدقيق احتياطي.
- شبكة موزعة مع loss, jitter, retries, queue delay.
- PBFT-style موقّع مع:
  - PRE-PREPARE
  - PREPARE certificates
  - COMMIT certificates
  - vote locks
  - leader timeout
  - bounded view rotation after timeout (not a full VIEW-CHANGE/NEW-VIEW message protocol)
  - crash/offline and message-loss behavior; the frozen final campaign used no active validator fault behavior
- سجل Hash-linked موزع مع replication وstate recovery.
- نموذج شهود مركبات مستوحى من مقالة Ahmed مع RSU validation ومرجع witness-threshold داخلي.
- SUMO/TraCI حقيقي مع سيناريو صغير جاهز، هجمات، RSUs، CAM/DENM، traces مشتركة.
- حملة موحدة تبدأ من أثر الكشف الخام نفسه، ثم تفصل منظور RSU لمساري Centralized/Distributed عن منظور الشهود لمسار Ahmed-Inspired.
- تحليل حساسية للأوزان مع:
  - Grouped Cross-Validation بحسب Seed
  - Holdout نهائي غير مستخدم في الاختيار
  - قيود Recall وFalse Revocation Rate
  - Bootstrap re-selection وفواصل ثقة
  - Local sensitivity
  - Global candidate ranking
  - Ablation study
  - Permutation importance
- اختبارات Unit/Integration واختبار SUMO يُشغّل تلقائياً عند توفر SUMO.

---

# 1. التشغيل السريع دون SUMO

هذا المسار يثبت أن المشروع والخوارزميات والنماذج وتحليل الحساسية تعمل:

## Windows PowerShell

```powershell
cd V_PUFT_Research_Framework_v1.0.1.1
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
vpuft demo --config configs/demo.json --output-dir results/demo
```

دون تثبيت المشروع:

```powershell
$env:PYTHONPATH="src"
python -m vpuft.cli demo --config configs/demo.json --output-dir results/demo
```

## Linux/macOS

```bash
cd V_PUFT_Research_Framework_v1.0.1.1
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
vpuft demo --config configs/demo.json --output-dir results/demo
```

توجد نتيجة مرجعية جاهزة داخل:

```text
results/demo_reference/
```

هي بيانات اصطناعية لا تستخدم كنتيجة للرسالة، لكنها تثبت أن المسار البرمجي الكامل يعمل.

---

# إعادة إنتاج النسخة النهائية المجمدة — مهم

المرجع التاريخي:
`files/clean @ 10b7ab507351818a7d8a1685d13a6c6b5cfd867b`

بعد clone/checkout:
```powershell
git lfs install
git lfs pull
git lfs status
```

الإعداد الأساسي هو `configs/full_experiment.json`، لكن الأوزان النهائية المستخدمة في replay تأتي من:
`results/full_campaign_v7/sensitivity_shared_views_mixedfix/selected_weights.json`
وهي أوزان candidate 650. بقي `selection_feasible=false`.

لإعادة architecture replay من الآثار المجمدة من دون إعادة SUMO أو الكاشف أو المعايرة، اكتب إلى مجلد جديد:
```powershell
python replay_final_v7.py `
  --input-v4 results/full_campaign_v7 `
  --output reproduction_check/final_architectures `
  --config configs/full_experiment.json `
  --weights results/full_campaign_v7/sensitivity_shared_views_mixedfix/selected_weights.json
```

راجع `docs/reproducibility/FINAL_REPRODUCTION_RUNBOOK.md`.

---

# 2. تثبيت SUMO على Windows

الطريقة الأسهل:

```powershell
winget install --name sumo
```

ثم أغلق PowerShell وافتحه مجدداً، وتحقق:

```powershell
sumo --version
netconvert --version
```

ثبّت حزم بايثون المطلوبة:

```powershell
pip install -e ".[all]"
```

إذا لم يجد Python مكتبة TraCI رغم تثبيت SUMO، اضبط:

```powershell
$env:SUMO_HOME="C:\Program Files (x86)\Eclipse\Sumo"
$env:PYTHONPATH="$env:SUMO_HOME\tools;$env:PYTHONPATH"
```

قد يختلف مسار SUMO حسب طريقة التثبيت.

---

# 3. فحص البيئة

```powershell
vpuft doctor --config configs/sumo_smoke.json
```

القيمة المطلوبة:

```json
"ready_for_sumo": true
```

التقرير يتحقق من:

- `sumo`
- `netconvert`
- `traci`
- `sumolib`
- إصدار SUMO

---

# 4. تجهيز شبكة SUMO الصغيرة

المشروع يحتوي على:

```text
sumo/smoke/
├── smoke.nod.xml
├── smoke.edg.xml
├── smoke.rou.xml
├── smoke.sumocfg
├── rsus.add.xml
├── rsus.json
└── attacks.json
```

شغّل:

```powershell
vpuft prepare-sumo --config configs/sumo_smoke.json --force
```

سيُنشئ:

```text
sumo/smoke/smoke.net.xml
```

باستخدام `netconvert`.

---

# 5. تشغيل SUMO/TraCI فعلياً لSeed واحد

```powershell
vpuft sumo-trace `
  --config configs/sumo_smoke.json `
  --scenario-dir sumo/smoke `
  --seed 1001 `
  --output-dir results/sumo_seed_1001
```

المخرجات:

```text
results/sumo_seed_1001/
├── mobility_trace.csv
├── generated_messages.csv
├── attack_ground_truth.csv
├── local_detections.csv
├── shared_detection_trace.jsonl
├── shared_detection_trace.csv
├── evidence_campaign.csv
├── sumo_tripinfo.xml
├── scenario_manifest.json
└── run_summary.json
```

## الهجمات الموجودة في السيناريو

- Position spoofing
- Speed spoofing
- Replay
- Certificate tampering
- Flooding
- False DENM
- Mixed attack
- مركبات سليمة للمقارنة

---

# 6. تشغيل المسارات انطلاقاً من أثر كشف خام مشترك

```powershell
vpuft replay `
  --config configs/sumo_smoke.json `
  --trace results/sumo_seed_1001/shared_detection_trace.jsonl `
  --output-dir results/sumo_seed_1001_models
```

لا يعاد تشغيل الحركة لكل مسار، لكن الأثر الخام المشترك يُقسّم حسب `source_kind`: Centralized وDistributed يستهلكان منظور RSU، بينما Ahmed-Inspired يستهلك منظور الشهود. لذلك Centralized↔Distributed هي المقارنة الأنظف لدراسة أثر finalization الموزع مع منظور RSU مشترك، أما Ahmed↔RSU فهي integrated evidence-path comparison وليست ablation سببية أحادية المتغير.

---

# 7. حملة SUMO متعددة البذور

مثال أولي بخمس Seeds:

```powershell
vpuft sumo-campaign `
  --config configs/full_experiment.json `
  --scenario-dir sumo/smoke `
  --output-dir results/sumo_campaign_5 `
  --seeds 1001 1002 1003 1004 1005
```

تشغيل الحملة وتحليل الحساسية معاً:

```powershell
vpuft sumo-campaign `
  --config configs/full_experiment.json `
  --scenario-dir sumo/smoke `
  --output-dir results/sumo_campaign_10 `
  --seeds 1001 1002 1003 1004 1005 1006 1007 1008 1009 1010 `
  --sensitivity `
  --candidates 5000 `
  --bootstrap-repeats 500 `
  --min-recall 0.95 `
  --max-frr 0.05
```

لا يسمح المشروع بتحليل الحساسية بأقل من أربع Seeds مستقلة.

---

# 8. تحليل الحساسية منفصلاً

```powershell
vpuft sensitivity `
  --input results/sumo_campaign_10/architecture_campaign/evidence_campaign.csv `
  --config configs/full_experiment.json `
  --output-dir results/sumo_campaign_10/sensitivity_recheck `
  --candidates 5000 `
  --bootstrap-repeats 500 `
  --permutation-repeats 200 `
  --min-recall 0.95 `
  --max-frr 0.05
```

أهم المخرجات:

- `selected_weights.json`
- `selected_weights_config.json`
- `candidate_ranking.csv`
- `global_candidate_sensitivity.csv`
- `holdout_predictions.csv`
- `holdout_metrics_by_attack.csv`
- `bootstrap_reselection.csv`
- `bootstrap_parameter_summary.csv`
- `weight_stability.png`
- `local_weight_sensitivity.csv`
- `baseline_ablation_comparison.csv`
- `permutation_importance.csv`
- `METHODOLOGY_REPORT.md`

---

# 9. المقاييس التي يخرجها المشروع

## قرار الثقة

- TP, FP, TN, FN
- Trust Precision
- Malicious Vehicle Revocation Recall
- False Revocation Rate
- Malicious Acceptance Rate
- F1
- MCC

## الزمن

- Detection latency p95
- Evidence qualification latency p95
- Consensus latency p95
- End-to-end latency p50, p95, p99
- Ledger consistency delay p95

## الاتصال

- Total messages
- Messages per decision
- Total bytes
- Bytes per decision
- Packet Delivery Ratio
- Retransmissions
- Queue delay

## Blockchain وPBFT

- Consensus success rate
- Liveness failures
- حقل `safety_violation` للتجهيز القياسي فقط؛ لا يمثل إثبات Byzantine safety في baseline المجمد
- bounded view rotations / timeout transitions
- Ledger blocks
- Ledger consistency
- State recoveries

## الموارد

- CPU time
- Peak memory

## الأدلة

- Independent roots
- Correlated reports suppressed
- Correlation suppression rate
- Article native witness threshold vs Ahmed-inspired V-PUFT ablation

---

# 10. بنية المشروع

```text
src/vpuft/
├── architectures/
│   ├── centralized.py
│   ├── distributed_rsu.py
│   └── ahmed_witness.py
├── sumo/
│   ├── attacks.py
│   ├── detector.py
│   ├── doctor.py
│   ├── prepare.py
│   ├── runner.py
│   └── campaign.py
├── config.py
├── domain.py
├── crypto.py
├── evidence.py
├── weighting.py
├── qualification.py
├── state_machine.py
├── network.py
├── consensus.py
├── ledger.py
├── trace.py
├── simulation.py
├── runner.py
├── metrics.py
├── sensitivity.py
└── cli.py
```

---

# 11. الحدود العلمية الصريحة

- المشروع إطار محاكاة بحثي، وليس نظام VANET إنتاجياً.
- PBFT منفذ كمُنهٍ بحثي PBFT-style برسائل موقعة ونصاب PRE-PREPARE/PREPARE/COMMIT ودوران bounded للـview بعد timeout؛ ولا ينفذ VIEW-CHANGE/NEW-VIEW كاملاً ولا يقدم baseline المجمد اختبار Byzantine safety.
- كاشف SUMO يستخدم الحقيقة الأرضية المتاحة للمحاكاة لبناء plausibility evidence؛ يجب مقارنة نتائجه لاحقاً مع كاشف منشور أو VeReMi عند كتابة الرسالة النهائية.
- نموذج Ahmed مستوحى من المعمارية المنشورة، وليس إعادة تنفيذ حرفي للتوقيع الحلقي العتبي؛ هذه النقطة موثقة لمنع ادعاء غير صحيح.
- نتائج `demo_reference` ليست نتائج علمية للرسالة.
- الأوزان النهائية لا تعتمد إلا بعد حملة SUMO متعددة البذور وتثبيت القيود قبل فتح مجموعة الاختبار.

راجع أيضاً:

- `docs/METHODOLOGY.md`
- `docs/ARCHITECTURE.md`
- `docs/ARTICLE_MAPPING.md`
- `docs/THREAT_MODEL.md`
- `docs/LIMITATIONS.md`
- `docs/TEST_REPORT.md`

---

# 12. تشغيل أربع طبولوجيات

الطبولوجيات المرفقة:

```text
sumo/smoke         حلقة حضرية
sumo/corridor      ممر/طريق سريع ثنائي الاتجاه
sumo/intersection  تقاطع رباعي
sumo/grid          شبكة طرق 3×3
```

تشغيلها جميعاً على البذور نفسها، ثم اختيار أوزان واحدة مشتركة:

```powershell
vpuft topology-campaign `
  --config configs/full_experiment.json `
  --scenarios sumo/smoke sumo/corridor sumo/intersection sumo/grid `
  --output-dir results/four_topologies `
  --seeds 1001 1002 1003 1004 1005 1006 1007 1008 1009 1010 `
  --sensitivity `
  --candidates 5000 `
  --bootstrap-repeats 500 `
  --min-recall 0.95 `
  --max-frr 0.05
```

المخرجات الجامعة:

- `topology_architecture_summary.csv`
- `all_topologies_evidence_campaign.csv`
- `multi_topology_manifest.json`
- مجلد مستقل لكل طبولوجيا
- تحليل حساسية واحد عبر الطبولوجيات الأربع
