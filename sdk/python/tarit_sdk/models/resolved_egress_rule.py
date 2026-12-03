from __future__ import annotations

import datetime
from collections.abc import Mapping
from typing import Any, TypeVar, cast

from attrs import define as _attrs_define

from ..models.resolved_egress_rule_kind import ResolvedEgressRuleKind, check_resolved_egress_rule_kind
from ..types import UNSET, Unset

T = TypeVar("T", bound="ResolvedEgressRule")


@_attrs_define
class ResolvedEgressRule:
    """
    Attributes:
        rule (str): The allowlist entry as stored in the policy.
        kind (ResolvedEgressRuleKind):
        addresses (list[str] | Unset): For a host name, the IPv4 addresses it currently opens.
        resolved_at (datetime.datetime | Unset): When the host name last resolved to at least one public address.
        error (str | Unset): Why the last lookup of the host name failed. Addresses from earlier lookups stay allowed
            until they expire.
    """

    rule: str
    kind: ResolvedEgressRuleKind
    addresses: list[str] | Unset = UNSET
    resolved_at: datetime.datetime | Unset = UNSET
    error: str | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        rule = self.rule

        kind: str = self.kind

        addresses: list[str] | Unset = UNSET
        if not isinstance(self.addresses, Unset):
            addresses = self.addresses

        resolved_at: str | Unset = UNSET
        if not isinstance(self.resolved_at, Unset):
            resolved_at = self.resolved_at.isoformat()

        error = self.error

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "rule": rule,
                "kind": kind,
            }
        )
        if addresses is not UNSET:
            field_dict["addresses"] = addresses
        if resolved_at is not UNSET:
            field_dict["resolved_at"] = resolved_at
        if error is not UNSET:
            field_dict["error"] = error

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        rule = d.pop("rule")

        kind = check_resolved_egress_rule_kind(d.pop("kind"))

        addresses = cast(list[str], d.pop("addresses", UNSET))

        _resolved_at = d.pop("resolved_at", UNSET)
        resolved_at: datetime.datetime | Unset
        if isinstance(_resolved_at, Unset):
            resolved_at = UNSET
        else:
            resolved_at = datetime.datetime.fromisoformat(_resolved_at)

        error = d.pop("error", UNSET)

        resolved_egress_rule = cls(
            rule=rule,
            kind=kind,
            addresses=addresses,
            resolved_at=resolved_at,
            error=error,
        )

        return resolved_egress_rule
