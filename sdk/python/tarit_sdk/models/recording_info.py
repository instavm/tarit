from __future__ import annotations

import datetime
from collections.abc import Mapping
from typing import Any, TypeVar
from uuid import UUID

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..models.recording_info_kind import RecordingInfoKind, check_recording_info_kind
from ..types import UNSET, Unset

T = TypeVar("T", bound="RecordingInfo")


@_attrs_define
class RecordingInfo:
    """
    Attributes:
        id (UUID):
        kind (RecordingInfoKind):
        summary (str): The command, shell or file operation, cut to 256 characters.
        started_at (datetime.datetime):
        bytes_ (int):
        truncated (bool): The recording stops early: content past the 16 MiB limit was dropped, or the node could
            not write it in full (then `bytes` is what reached its disk).
        ended_at (datetime.datetime | Unset): Absent while the recording is still being written.
    """

    id: UUID
    kind: RecordingInfoKind
    summary: str
    started_at: datetime.datetime
    bytes_: int
    truncated: bool
    ended_at: datetime.datetime | Unset = UNSET
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        id = str(self.id)

        kind: str = self.kind

        summary = self.summary

        started_at = self.started_at.isoformat()

        bytes_ = self.bytes_

        truncated = self.truncated

        ended_at: str | Unset = UNSET
        if not isinstance(self.ended_at, Unset):
            ended_at = self.ended_at.isoformat()

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "id": id,
                "kind": kind,
                "summary": summary,
                "started_at": started_at,
                "bytes": bytes_,
                "truncated": truncated,
            }
        )
        if ended_at is not UNSET:
            field_dict["ended_at"] = ended_at

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        id = UUID(d.pop("id"))

        kind = check_recording_info_kind(d.pop("kind"))

        summary = d.pop("summary")

        started_at = datetime.datetime.fromisoformat(d.pop("started_at"))

        bytes_ = d.pop("bytes")

        truncated = d.pop("truncated")

        _ended_at = d.pop("ended_at", UNSET)
        ended_at: datetime.datetime | Unset
        if isinstance(_ended_at, Unset):
            ended_at = UNSET
        else:
            ended_at = datetime.datetime.fromisoformat(_ended_at)

        recording_info = cls(
            id=id,
            kind=kind,
            summary=summary,
            started_at=started_at,
            bytes_=bytes_,
            truncated=truncated,
            ended_at=ended_at,
        )

        recording_info.additional_properties = d
        return recording_info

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
