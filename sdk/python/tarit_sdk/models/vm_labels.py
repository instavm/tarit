from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TypeVar

from attrs import define as _attrs_define

if TYPE_CHECKING:
    from ..models.vm_labels_labels import VmLabelsLabels


T = TypeVar("T", bound="VmLabels")


@_attrs_define
class VmLabels:
    """
    Attributes:
        labels (VmLabelsLabels): Keys are 1-63 lower-case letters, digits, `.`, `_`, `/` or `-`, starting with a letter
            or
            digit. Values are at most 255 bytes without control characters.
             Example: {'user': 'u-123', 'session': 's-9'}.
    """

    labels: VmLabelsLabels

    def to_dict(self) -> dict[str, Any]:
        labels = self.labels.to_dict()

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "labels": labels,
            }
        )

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        from ..models.vm_labels_labels import VmLabelsLabels  # noqa: PLC0415

        d = dict(src_dict)
        labels = VmLabelsLabels.from_dict(d.pop("labels"))

        vm_labels = cls(
            labels=labels,
        )

        return vm_labels
