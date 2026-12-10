"""One-factor variants for the preregistered final C8 study."""

from __future__ import annotations

from dataclasses import asdict, replace
from math import isclose

from .config import ResearchConfig, WeightConfig


ATTACK_POLICIES = (
    "position_offset", "speed_offset", "replay", "certificate_tamper",
    "flood", "false_denm", "mixed",
)


def shift_attack_margins(base: ResearchConfig, shift: float) -> ResearchConfig:
    if shift not in (-0.10, -0.05, 0.05, 0.10):
        raise ValueError("Unregistered margin shift")
    if not set(ATTACK_POLICIES) <= set(base.policies):
        raise ValueError("Missing frozen attack policy")
    policies = dict(base.policies)
    for name in ATTACK_POLICIES:
        policy = policies[name]
        policies[name] = replace(policy, margin_threshold=round(policy.margin_threshold + shift, 10))
    variant = replace(base, policies=policies)
    variant.validate()
    return variant


def perturb_weight(base: ResearchConfig, name: str, delta: float) -> ResearchConfig:
    values = asdict(base.weights)
    if name not in values or delta not in (-0.20, 0.20):
        raise ValueError("Unregistered weight perturbation")
    original = values[name]
    selected = original * (1 + delta)
    scale = (1 - selected) / (1 - original)
    updated = {key: selected if key == name else value * scale
               for key, value in values.items()}
    weights = WeightConfig(**updated)
    weights.validate()
    if not isclose(updated[name], original * (1 + delta), abs_tol=1e-15):
        raise RuntimeError("Selected weight perturbation changed")
    variant = replace(base, weights=weights)
    variant.validate()
    return variant


def set_freshness(base: ResearchConfig, seconds: float) -> ResearchConfig:
    if seconds not in (12.0, 30.0):
        raise ValueError("Unregistered freshness level")
    policies = {name: replace(policy, freshness_window_seconds=seconds)
                for name, policy in base.policies.items()}
    variant = replace(base, policies=policies)
    variant.validate()
    return variant


def set_position_sources(base: ResearchConfig, sources: int) -> ResearchConfig:
    if sources not in (1, 3):
        raise ValueError("Unregistered required-sources level")
    policies = dict(base.policies)
    policies["position_offset"] = replace(policies["position_offset"], required_sources=sources)
    variant = replace(base, policies=policies)
    variant.validate()
    return variant


def set_pdr(base: ResearchConfig, pdr: float) -> ResearchConfig:
    if pdr not in (0.95, 1.0):
        raise ValueError("Unregistered PDR level")
    variant = replace(base, network=replace(base.network, packet_delivery_ratio=pdr))
    variant.validate()
    return variant
