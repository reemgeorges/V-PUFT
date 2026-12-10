import pytest


def test_each_emitted_malicious_message_is_one_fixed_opportunity():
    from scripts.sensitivity_opportunities import evaluate_attack_opportunities

    messages = [
        {"message_id": "cam-710001-veh-1-000000", "seed": 710001,
         "sender_vehicle_id": "veh-1", "generated_at": 1.0, "ground_truth_malicious": True},
        {"message_id": "cam-710001-veh-1-000001", "seed": 710001,
         "sender_vehicle_id": "veh-1", "generated_at": 16.0, "ground_truth_malicious": True},
    ]
    observation = {"message_id": messages[0]["message_id"], "seed": 710001,
                   "vehicle_id": "veh-1", "case_id": "case-urban_roundabout-710001-veh-1-w0000",
                   "detected_at": 2.0, "source_kind": "rsu"}
    decisions = [{"case_id": observation["case_id"], "vehicle_id": "veh-1",
                  "committed": True, "new_state": "revoked", "finalized_at": 10.0}]
    metrics = evaluate_attack_opportunities(
        messages, [observation, observation], decisions, {}, seed=710001
    )
    assert metrics["attack_message_opportunities"] == 2
    assert metrics["observed_attack_messages"] == 1
    assert metrics["successfully_detected_attack_messages"] == 1
    assert metrics["protected_attack_messages"] == 1
    assert metrics["opportunity_detection_recall"] == 0.5


def test_duplicate_emitted_message_id_is_rejected():
    from scripts.sensitivity_opportunities import evaluate_attack_opportunities

    message = {"message_id": "cam-710001-veh-1-000000", "seed": 710001,
               "sender_vehicle_id": "veh-1", "generated_at": 1.0,
               "ground_truth_malicious": True}
    with pytest.raises(ValueError, match="duplicate emitted"):
        evaluate_attack_opportunities([message, message], [], [], {}, seed=710001)


def test_replay_opportunity_uses_current_transmission_time():
    from scripts.sensitivity_opportunities import emission_time_for_message

    replay = {"message_id": "replay-cam-710001-veh-1-000004", "seed": 710001,
              "sender_vehicle_id": "veh-1", "generated_at": 1.0}
    current_send = {"cam-710001-veh-1-000004": 12.0}
    assert emission_time_for_message(replay, current_send) == 12.0
