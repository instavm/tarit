from typing import Literal

ResolvedEgressRuleKind = Literal["address", "domain"]

RESOLVED_EGRESS_RULE_KIND_VALUES: set[ResolvedEgressRuleKind] = {
    "address",
    "domain",
}


def check_resolved_egress_rule_kind(value: str) -> ResolvedEgressRuleKind:
    if value in RESOLVED_EGRESS_RULE_KIND_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {RESOLVED_EGRESS_RULE_KIND_VALUES!r}")
