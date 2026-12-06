from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, cast

from attrs import define as _attrs_define

T = TypeVar("T", bound="VmEgressExit")


@_attrs_define
class VmEgressExit:
    """
    Attributes:
        exit_ (None | str): A name from `GET /v1/egress-exits`, or `null` for the node's default address.
    """

    exit_: None | str

    def to_dict(self) -> dict[str, Any]:
        exit_: None | str
        exit_ = self.exit_

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "exit": exit_,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)

        def _parse_exit_(data: object) -> None | str:
            if data is None:
                return data
            return cast(None | str, data)

        exit_ = _parse_exit_(d.pop("exit"))

        vm_egress_exit = cls(
            exit_=exit_,
        )

        return vm_egress_exit
