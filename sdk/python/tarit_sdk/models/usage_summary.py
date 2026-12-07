from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

T = TypeVar("T", bound="UsageSummary")


@_attrs_define
class UsageSummary:
    """
    Attributes:
        api_key_id (str):
        owner_key (str):
        vm_runtime_seconds (float):
        vcpu_seconds (float): Runtime seconds times the VM's vCPU count, from the shape each runtime window recorded.
        memory_mib_seconds (float): Runtime seconds times the VM's configured memory in MiB, likewise.
        unshaped_runtime_seconds (float): Runtime from windows written before shapes were recorded; not in the two sums
            above.
        exec_count (int):
        exec_duration_ms (int):
        vm_id (UUID | Unset): The VM, when usage is grouped per VM.
    """

    api_key_id: str
    owner_key: str
    vm_runtime_seconds: float
    vcpu_seconds: float
    memory_mib_seconds: float
    unshaped_runtime_seconds: float
    exec_count: int
    exec_duration_ms: int
    vm_id: UUID | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        api_key_id = self.api_key_id

        owner_key = self.owner_key

        vm_runtime_seconds = self.vm_runtime_seconds

        vcpu_seconds = self.vcpu_seconds

        memory_mib_seconds = self.memory_mib_seconds

        unshaped_runtime_seconds = self.unshaped_runtime_seconds

        exec_count = self.exec_count

        exec_duration_ms = self.exec_duration_ms

        vm_id: str | Unset = UNSET
        if not isinstance(self.vm_id, Unset):
            vm_id = str(self.vm_id)

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "api_key_id": api_key_id,
                "owner_key": owner_key,
                "vm_runtime_seconds": vm_runtime_seconds,
                "vcpu_seconds": vcpu_seconds,
                "memory_mib_seconds": memory_mib_seconds,
                "unshaped_runtime_seconds": unshaped_runtime_seconds,
                "exec_count": exec_count,
                "exec_duration_ms": exec_duration_ms,
            }
        )
        if vm_id is not UNSET:
            field_dict["vm_id"] = vm_id

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        api_key_id = d.pop("api_key_id")

        owner_key = d.pop("owner_key")

        vm_runtime_seconds = d.pop("vm_runtime_seconds")

        vcpu_seconds = d.pop("vcpu_seconds")

        memory_mib_seconds = d.pop("memory_mib_seconds")

        unshaped_runtime_seconds = d.pop("unshaped_runtime_seconds")

        exec_count = d.pop("exec_count")

        exec_duration_ms = d.pop("exec_duration_ms")

        _vm_id = d.pop("vm_id", UNSET)
        vm_id: UUID | Unset
        if isinstance(_vm_id, Unset):
            vm_id = UNSET
        else:
            vm_id = UUID(_vm_id)

        usage_summary = cls(
            api_key_id=api_key_id,
            owner_key=owner_key,
            vm_runtime_seconds=vm_runtime_seconds,
            vcpu_seconds=vcpu_seconds,
            memory_mib_seconds=memory_mib_seconds,
            unshaped_runtime_seconds=unshaped_runtime_seconds,
            exec_count=exec_count,
            exec_duration_ms=exec_duration_ms,
            vm_id=vm_id,
        )

        usage_summary.additional_properties = d
        return usage_summary

    @property
    def additional_keys(self) -> list[str]:
        return list(self.additional_properties.keys())

    def __getitem__(self, key: str) -> Any:
        return self.additional_properties[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.additional_properties[key] = value

    def __delitem__(self, key: str) -> None:
        del self.additional_properties[key]

    def __contains__(self, key: str) -> bool:
        return key in self.additional_properties
