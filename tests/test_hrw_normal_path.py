from dataclasses import replace

from vpuft.crypto import KeyRegistry
from vpuft.final_rsu8 import build_hrw_ps_config
from vpuft.hrw_assignment import canonical_subject_id, rank_validators
from vpuft.simulation import generate_scenario
from vpuft.architectures.hrw_ps import DistributedHRWPSVPUFT


def test_hrw_normal_path_uses_one_primary_and_keeps_standby_collector_idle():
    base = build_hrw_ps_config()
    config = replace(base,
                     simulation=replace(base.simulation, cases_per_seed=2),
                     network=replace(base.network, packet_delivery_ratio=1.0))
    keys = KeyRegistry(config.security.deterministic_master_seed)
    cases = generate_scenario(config, keys, 710001).rsu_cases
    architecture = DistributedHRWPSVPUFT(config, keys)
    result = architecture.run(cases, 710001)
    assert len(result.decisions) == len(cases)
    assert config.pbft.resolved_quorum == 4
    assert result.extension_metrics["writable_validator_replicas"] == 5
    for case in cases:
        ranking = rank_validators(canonical_subject_id(case.pseudonym), config.pbft.validators)
        assert ranking[0] != ranking[1]
        assert result.decisions[[d.case_id for d in result.decisions].index(case.case_id)].metadata["evidence_coordinator"] == ranking[0]
        forwarding = [message for message in result.messages
                      if message.case_id == case.case_id
                      and message.message_type == "RSU_EVIDENCE_EXCHANGE"]
        assert all(message.receiver == ranking[0] for message in forwarding)
        assert all(message.receiver != ranking[1] for message in forwarding)
    assert not any("ELECTION" in message.message_type or "COORDINATOR_ANNOUNCE" in message.message_type
                   for message in result.messages)


def test_same_simulated_certificate_has_same_ranking_across_case_windows():
    config = build_hrw_ps_config()
    keys = KeyRegistry(config.security.deterministic_master_seed)
    architecture = DistributedHRWPSVPUFT(config, keys)
    cases = generate_scenario(replace(config, simulation=replace(config.simulation, cases_per_seed=1)),
                              keys, 710001).rsu_cases
    case = cases[0]
    later = replace(case, case_id="next-window-case", opened_at=case.opened_at + 15.0)
    assert architecture._select_coordinator(case) == architecture._select_coordinator(later)
    assert architecture._select_standby(case) == architecture._select_standby(later)
