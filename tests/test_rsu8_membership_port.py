from dataclasses import replace

import pytest

from vpuft.config import PBFTConfig, load_config


VALIDATORS = tuple(f"rsu-{index}" for index in range(1, 6))
SENSING_ONLY = ("rsu-6", "rsu-7", "rsu-8")


def test_five_validator_membership_requires_explicit_four_vote_quorum():
    config = PBFTConfig(validators=VALIDATORS, max_byzantine=1, quorum_size=4)
    config.validate()
    assert config.resolved_quorum == 4
    assert PBFTConfig().resolved_quorum == 3
    with pytest.raises(ValueError, match="intersection"):
        PBFTConfig(validators=VALIDATORS, max_byzantine=1, quorum_size=3).validate()


def test_membership_rejects_canonical_duplicate_validator_names():
    with pytest.raises(ValueError, match="unique"):
        PBFTConfig(validators=("rsu-1", " rsu-1 ", "rsu-3", "rsu-4", "rsu-5"),
                   quorum_size=4).validate()


def test_sensing_only_nodes_contribute_no_writable_replicas():
    from vpuft.architectures.distributed_extension import replica_membership

    base = load_config("results/urban_roundabout_campaign_corrected_final/effective_config.json")
    config = replace(
        base,
        pbft=replace(base.pbft, validators=VALIDATORS, quorum_size=4),
        simulation=replace(base.simulation, rsu_count=8),
        distributed_extension=replace(base.distributed_extension, sensing_only_rsu_ids=SENSING_ONLY),
    )
    config.validate()
    assert replica_membership(VALIDATORS, 8, SENSING_ONLY) == VALIDATORS
    with pytest.raises(ValueError, match="sensing-only"):
        replica_membership(VALIDATORS, 8, ("rsu-5", "rsu-6"))


def test_membership_digest_changes_with_epoch_or_member():
    config = PBFTConfig(validators=VALIDATORS, quorum_size=4)
    assert config.membership_digest == config.membership_digest
    assert config.membership_digest != replace(config, membership_epoch="next-epoch").membership_digest
    assert config.membership_digest != replace(
        config, validators=("rsu-1", "rsu-2", "rsu-3", "rsu-4", "rsu-9")
    ).membership_digest
