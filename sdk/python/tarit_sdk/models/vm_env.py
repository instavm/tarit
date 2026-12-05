from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeVar

from attrs import define as _attrs_define

if TYPE_CHECKING:
    from ..models.vm_env_env import VmEnvEnv


T = TypeVar("T", bound="VmEnv")


@_attrs_define
class VmEnv:
    """
    Attributes:
        env (VmEnvEnv): Names are letters, digits and `_`, not starting with a digit. The `export` statements they
            make, quoting included, total at most 3 KiB.
             Example: {'CI': '1', 'NODE_EXTRA_CA_CERTS': '/etc/tarit/egress-ca.pem'}.
    """

    env: VmEnvEnv

    def to_dict(self) -> dict[str, Any]:
        env = self.env.to_dict()

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "env": env,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.vm_env_env import VmEnvEnv  # noqa: PLC0415

        d = dict(src_dict)
        env = VmEnvEnv.from_dict(d.pop("env"))

        vm_env = cls(
            env=env,
        )

        return vm_env
