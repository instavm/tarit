from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar

from attrs import define as _attrs_define

from ..types import UNSET, Unset

T = TypeVar("T", bound="MakeDirRequest")


@_attrs_define
class MakeDirRequest:
    """
    Attributes:
        path (str):
        parents (bool | Unset): Create missing parent directories, and succeed if the directory already exists. Default:
            False.
        mode (str | Unset): Permission bits in octal. Defaults to `0755`.
    """

    path: str
    parents: bool | Unset = False
    mode: str | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        path = self.path

        parents = self.parents

        mode = self.mode

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "path": path,
            }
        )
        if parents is not UNSET:
            field_dict["parents"] = parents
        if mode is not UNSET:
            field_dict["mode"] = mode

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        path = d.pop("path")

        parents = d.pop("parents", UNSET)

        mode = d.pop("mode", UNSET)

        make_dir_request = cls(
            path=path,
            parents=parents,
            mode=mode,
        )

        return make_dir_request
