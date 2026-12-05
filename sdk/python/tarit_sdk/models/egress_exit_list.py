from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeVar

from attrs import define as _attrs_define
from attrs import field as _attrs_field

if TYPE_CHECKING:
    from ..models.egress_exit import EgressExit


T = TypeVar("T", bound="EgressExitList")


@_attrs_define
class EgressExitList:
    """
    Attributes:
        exits (list[EgressExit]):
    """

    exits: list[EgressExit]
    additional_properties: dict[str, Any] = _attrs_field(init=False, factory=dict)

    def to_dict(self) -> dict[str, Any]:
        exits = []
        for exits_item_data in self.exits:
            exits_item = exits_item_data.to_dict()
            exits.append(exits_item)

        field_dict: dict[str, Any] = {}
        field_dict.update(self.additional_properties)
        field_dict.update(
            {
                "exits": exits,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.egress_exit import EgressExit  # noqa: PLC0415

        d = dict(src_dict)
        exits = []
        _exits = d.pop("exits")
        for exits_item_data in _exits:
            exits_item = EgressExit.from_dict(exits_item_data)

            exits.append(exits_item)

        egress_exit_list = cls(
            exits=exits,
        )

        egress_exit_list.additional_properties = d
        return egress_exit_list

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
