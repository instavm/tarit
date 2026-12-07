from __future__ import annotations

import datetime
from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..models.vm_event_previous_status import VmEventPreviousStatus, check_vm_event_previous_status
from ..models.vm_event_status import VmEventStatus, check_vm_event_status
from ..types import UNSET, Unset

T = TypeVar("T", bound="VmEvent")


@_attrs_define
class VmEvent:
    """
    Attributes:
        cursor (int): Position in this node's feed. Pass it as `after` to read on from here.
        type_ (str): `vm.status`. Other types may be added; skip the ones you do not know. Example: vm.status.
        vm_id (UUID):
        status (VmEventStatus):
        at (datetime.datetime):
        previous_status (VmEventPreviousStatus | Unset): The status before. Absent for the first status the tenant sees.
    """

    cursor: int
    type_: str
    vm_id: UUID
    status: VmEventStatus
    at: datetime.datetime
    previous_status: VmEventPreviousStatus | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        cursor = self.cursor

        type_ = self.type_

        vm_id = str(self.vm_id)

        status: str = self.status

        at = self.at.isoformat()

        previous_status: str | Unset = UNSET
        if not isinstance(self.previous_status, Unset):
            previous_status = self.previous_status

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "cursor": cursor,
                "type": type_,
                "vm_id": vm_id,
                "status": status,
                "at": at,
            }
        )
        if previous_status is not UNSET:
            field_dict["previous_status"] = previous_status

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        cursor = d.pop("cursor")

        type_ = d.pop("type")

        vm_id = UUID(d.pop("vm_id"))

        status = check_vm_event_status(d.pop("status"))

        at = datetime.datetime.fromisoformat(d.pop("at"))

        _previous_status = d.pop("previous_status", UNSET)
        previous_status: VmEventPreviousStatus | Unset
        if isinstance(_previous_status, Unset):
            previous_status = UNSET
        else:
            previous_status = check_vm_event_previous_status(_previous_status)

        vm_event = cls(
            cursor=cursor,
            type_=type_,
            vm_id=vm_id,
            status=status,
            at=at,
            previous_status=previous_status,
        )

        vm_event.additional_properties = d
        return vm_event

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
