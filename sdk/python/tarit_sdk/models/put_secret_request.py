from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeVar, cast

from attrs import define as _attrs_define
from attrs import field as _attrs_field

from ..types import UNSET, Unset

T = TypeVar("T", bound="PutSecretRequest")


@_attrs_define
class PutSecretRequest:
    """
    Attributes:
        value (str): The secret, printable ASCII. No response ever contains it.
        hosts (list[str]): The only host names the secret is sent to, over HTTPS on port 443: DNS names without
            scheme, port or wildcard.
             Example: ['api.openai.com'].
        header (str | Unset): The request header that carries the secret; `Authorization` when absent. Hop-by-hop and
            framing headers are refused.
             Example: x-api-key.
        format_ (str | Unset): The header value, with exactly one `{value}` where the secret goes. When absent,
            `Bearer {value}` for `Authorization` and `{value}` for any other header.
             Example: token {value}.
    """

    # Never in the repr: logging the request must not print the secret.
    value: str = _attrs_field(repr=False)
    hosts: list[str]
    header: str | Unset = UNSET
    format_: str | Unset = UNSET

    def to_dict(self) -> dict[str, Any]:
        value = self.value

        hosts = self.hosts

        header = self.header

        format_ = self.format_

        field_dict: dict[str, Any] = {}

        field_dict.update(
            {
                "value": value,
                "hosts": hosts,
            }
        )
        if header is not UNSET:
            field_dict["header"] = header
        if format_ is not UNSET:
            field_dict["format"] = format_

        return field_dict

    @classmethod
    def from_dict(cls: type[T], src_dict: Mapping[str, Any]) -> T:
        d = dict(src_dict)
        value = d.pop("value")

        hosts = cast(list[str], d.pop("hosts"))

        header = d.pop("header", UNSET)

        format_ = d.pop("format", UNSET)

        put_secret_request = cls(
            value=value,
            hosts=hosts,
            header=header,
            format_=format_,
        )

        return put_secret_request
