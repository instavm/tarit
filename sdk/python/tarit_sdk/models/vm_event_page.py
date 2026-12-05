from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeVar

from attrs import define as _attrs_define
from attrs import field as _attrs_field

if TYPE_CHECKING:
    from ..models.vm_event import VmEvent


T = TypeVar("T", bound="VmEventPage")


@_attrs_define
class VmEventPage:
    """
    Attributes:
        events (list[VmEvent]):
        cursor (int): Where to read on from: the last event's cursor, or, past dropped events with none after
            them, the cursor before the oldest kept, or else the one given.
        truncated (bool): Events after the given cursor were dropped by retention before they were read; the page
            starts at the oldest event kept. A reader that keeps state from the feed must rebuild it.
        node (str): The node whose feed this is. Cursors belong to one node's feed; pass this back as `node`
            and any other node refuses the request with `409` instead of reading the wrong feed.
    """

    events: list[VmEvent]
    cursor: int
    truncated: bool
    node: str
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        events = []
        for events_item_data in self.events:
            events_item = events_item_data.to_dict()
            events.append(events_item)

        cursor = self.cursor

        truncated = self.truncated

        node = self.node

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "events": events,
                "cursor": cursor,
                "truncated": truncated,
                "node": node,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.vm_event import VmEvent  # noqa: PLC0415

        d = dict(src_dict)
        events = []
        _events = d.pop("events")
        for events_item_data in _events:
            events_item = VmEvent.from_dict(events_item_data)

            events.append(events_item)

        cursor = d.pop("cursor")

        truncated = d.pop("truncated")

        node = d.pop("node")

        vm_event_page = cls(
            events=events,
            cursor=cursor,
            truncated=truncated,
            node=node,
        )

        vm_event_page.additional_properties = d
        return vm_event_page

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
