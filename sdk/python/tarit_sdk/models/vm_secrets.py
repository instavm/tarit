from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, cast

from attrs import define as _attrs_define

T = TypeVar("T", bound="VmSecrets")


@_attrs_define
class VmSecrets:
    """
    Attributes:
        secrets (list[str]): Names of the tenant's secrets the egress proxy adds to this VM's HTTPS requests.
    """

    secrets: list[str]

    def to_dict(self) -> dict[str, Any]:
        secrets = self.secrets

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "secrets": secrets,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        secrets = cast(list[str], d.pop("secrets"))

        vm_secrets = cls(
            secrets=secrets,
        )

        return vm_secrets
