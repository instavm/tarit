from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeVar, cast
from uuid import UUID

from attrs import define as _attrs_define

from ..types import UNSET, Unset

if TYPE_CHECKING:
    from ..models.resolved_egress_rule import ResolvedEgressRule


T = TypeVar("T", bound="ResolvedEgressPolicy")


@_attrs_define
class ResolvedEgressPolicy:
    """
    Attributes:
        vm_id (UUID):
        revision (int): Revision of the stored policy this describes.
        allow_existing (bool):
        rules (list[ResolvedEgressRule]): One entry per allowlist entry, in the policy's order.
        refresh_interval_secs (int):
        hold_secs (int):
        applied (list[str] | Unset): The address rules installed on the host. Present only while the VM runs with
            orchestrator-provisioned networking.
    """

    vm_id: UUID
    revision: int
    allow_existing: bool
    rules: list[ResolvedEgressRule]
    refresh_interval_secs: int
    hold_secs: int
    applied: list[str] | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        vm_id = str(self.vm_id)

        revision = self.revision

        allow_existing = self.allow_existing

        rules = []
        for rules_item_data in self.rules:
            rules_item = rules_item_data.to_dict()
            rules.append(rules_item)

        refresh_interval_secs = self.refresh_interval_secs

        hold_secs = self.hold_secs

        applied: list[str] | Unset = UNSET
        if not isinstance(self.applied, Unset):
            applied = self.applied

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "vm_id": vm_id,
                "revision": revision,
                "allow_existing": allow_existing,
                "rules": rules,
                "refresh_interval_secs": refresh_interval_secs,
                "hold_secs": hold_secs,
            }
        )
        if applied is not UNSET:
            field_dict["applied"] = applied

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.resolved_egress_rule import ResolvedEgressRule  # noqa: PLC0415

        d = dict(src_dict)
        vm_id = UUID(d.pop("vm_id"))

        revision = d.pop("revision")

        allow_existing = d.pop("allow_existing")

        rules = []
        _rules = d.pop("rules")
        for rules_item_data in _rules:
            rules_item = ResolvedEgressRule.from_dict(rules_item_data)

            rules.append(rules_item)

        refresh_interval_secs = d.pop("refresh_interval_secs")

        hold_secs = d.pop("hold_secs")

        applied = cast(list[str], d.pop("applied", UNSET))

        resolved_egress_policy = cls(
            vm_id=vm_id,
            revision=revision,
            allow_existing=allow_existing,
            rules=rules,
            refresh_interval_secs=refresh_interval_secs,
            hold_secs=hold_secs,
            applied=applied,
        )

        return resolved_egress_policy
