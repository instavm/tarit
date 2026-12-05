import datetime
from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.get_usage_group_by import GetUsageGroupBy
from ...models.usage_summary import UsageSummary
from ...types import UNSET, Response, Unset


def _get_kwargs(
    *,
    from_: datetime.datetime | Unset = UNSET,
    to: datetime.datetime | Unset = UNSET,
    api_key_id: str | Unset = UNSET,
    group_by: GetUsageGroupBy | Unset = "key",
    vm_id: UUID | Unset = UNSET,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    json_from_: str | Unset = UNSET
    if not isinstance(from_, Unset):
        json_from_ = from_.isoformat()
    params["from"] = json_from_

    json_to: str | Unset = UNSET
    if not isinstance(to, Unset):
        json_to = to.isoformat()
    params["to"] = json_to

    params["api_key_id"] = api_key_id

    json_group_by: str | Unset = UNSET
    if not isinstance(group_by, Unset):
        json_group_by = group_by

    params["group_by"] = json_group_by

    json_vm_id: str | Unset = UNSET
    if not isinstance(vm_id, Unset):
        json_vm_id = str(vm_id)
    params["vm_id"] = json_vm_id

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/v1/usage",
        "params": params,
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | list[UsageSummary] | None:
    if response.status_code == 200:
        response_200 = []
        _response_200 = response.json()
        for response_200_item_data in _response_200:
            response_200_item = UsageSummary.from_dict(response_200_item_data)

            response_200.append(response_200_item)

        return response_200

    if response.status_code == 400:
        response_400 = cast(Any, None)
        return response_400

    if response.status_code == 401:
        response_401 = cast(Any, None)
        return response_401

    if response.status_code == 500:
        response_500 = cast(Any, None)
        return response_500

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | list[UsageSummary]]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient | Client,
    from_: datetime.datetime | Unset = UNSET,
    to: datetime.datetime | Unset = UNSET,
    api_key_id: str | Unset = UNSET,
    group_by: GetUsageGroupBy | Unset = "key",
    vm_id: UUID | Unset = UNSET,
) -> Response[Any | list[UsageSummary]]:
    """Aggregated usage stats per API key or per VM

     Raw metering (VM runtime seconds, exec counts and durations) from the primary store, or from
    the node's local outbox when no fleet database (TARIT_DATABASE_URL) is configured. Admins see
    every key, optionally filtered by api_key_id; a non-admin key sees only its own.

    Usage belongs to the key that caused it: a VM's runtime to the key that created it, a command
    to the key that ran it. `group_by=vm` gives one row per key and VM, with `vm_id`, so usage can
    be charged per sandbox; a VM that two keys used has a row for each, and its usage is their sum.
    Each runtime window records the VM's vCPU count and configured memory when it is written, so
    `vcpu_seconds` and `memory_mib_seconds` stay right after the VM is gone or its shape changed.
    Usage is written when each metering window closes, so the current window of a running VM is not
    included yet.

    Args:
        from_ (datetime.datetime | Unset):
        to (datetime.datetime | Unset):
        api_key_id (str | Unset):
        group_by (GetUsageGroupBy | Unset):  Default: 'key'.
        vm_id (UUID | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | list[UsageSummary]]
    """

    kwargs = _get_kwargs(
        from_=from_,
        to=to,
        api_key_id=api_key_id,
        group_by=group_by,
        vm_id=vm_id,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient | Client,
    from_: datetime.datetime | Unset = UNSET,
    to: datetime.datetime | Unset = UNSET,
    api_key_id: str | Unset = UNSET,
    group_by: GetUsageGroupBy | Unset = "key",
    vm_id: UUID | Unset = UNSET,
) -> Any | list[UsageSummary] | None:
    """Aggregated usage stats per API key or per VM

     Raw metering (VM runtime seconds, exec counts and durations) from the primary store, or from
    the node's local outbox when no fleet database (TARIT_DATABASE_URL) is configured. Admins see
    every key, optionally filtered by api_key_id; a non-admin key sees only its own.

    Usage belongs to the key that caused it: a VM's runtime to the key that created it, a command
    to the key that ran it. `group_by=vm` gives one row per key and VM, with `vm_id`, so usage can
    be charged per sandbox; a VM that two keys used has a row for each, and its usage is their sum.
    Each runtime window records the VM's vCPU count and configured memory when it is written, so
    `vcpu_seconds` and `memory_mib_seconds` stay right after the VM is gone or its shape changed.
    Usage is written when each metering window closes, so the current window of a running VM is not
    included yet.

    Args:
        from_ (datetime.datetime | Unset):
        to (datetime.datetime | Unset):
        api_key_id (str | Unset):
        group_by (GetUsageGroupBy | Unset):  Default: 'key'.
        vm_id (UUID | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | list[UsageSummary]
    """

    return sync_detailed(
        client=client,
        from_=from_,
        to=to,
        api_key_id=api_key_id,
        group_by=group_by,
        vm_id=vm_id,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient | Client,
    from_: datetime.datetime | Unset = UNSET,
    to: datetime.datetime | Unset = UNSET,
    api_key_id: str | Unset = UNSET,
    group_by: GetUsageGroupBy | Unset = "key",
    vm_id: UUID | Unset = UNSET,
) -> Response[Any | list[UsageSummary]]:
    """Aggregated usage stats per API key or per VM

     Raw metering (VM runtime seconds, exec counts and durations) from the primary store, or from
    the node's local outbox when no fleet database (TARIT_DATABASE_URL) is configured. Admins see
    every key, optionally filtered by api_key_id; a non-admin key sees only its own.

    Usage belongs to the key that caused it: a VM's runtime to the key that created it, a command
    to the key that ran it. `group_by=vm` gives one row per key and VM, with `vm_id`, so usage can
    be charged per sandbox; a VM that two keys used has a row for each, and its usage is their sum.
    Each runtime window records the VM's vCPU count and configured memory when it is written, so
    `vcpu_seconds` and `memory_mib_seconds` stay right after the VM is gone or its shape changed.
    Usage is written when each metering window closes, so the current window of a running VM is not
    included yet.

    Args:
        from_ (datetime.datetime | Unset):
        to (datetime.datetime | Unset):
        api_key_id (str | Unset):
        group_by (GetUsageGroupBy | Unset):  Default: 'key'.
        vm_id (UUID | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | list[UsageSummary]]
    """

    kwargs = _get_kwargs(
        from_=from_,
        to=to,
        api_key_id=api_key_id,
        group_by=group_by,
        vm_id=vm_id,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient | Client,
    from_: datetime.datetime | Unset = UNSET,
    to: datetime.datetime | Unset = UNSET,
    api_key_id: str | Unset = UNSET,
    group_by: GetUsageGroupBy | Unset = "key",
    vm_id: UUID | Unset = UNSET,
) -> Any | list[UsageSummary] | None:
    """Aggregated usage stats per API key or per VM

     Raw metering (VM runtime seconds, exec counts and durations) from the primary store, or from
    the node's local outbox when no fleet database (TARIT_DATABASE_URL) is configured. Admins see
    every key, optionally filtered by api_key_id; a non-admin key sees only its own.

    Usage belongs to the key that caused it: a VM's runtime to the key that created it, a command
    to the key that ran it. `group_by=vm` gives one row per key and VM, with `vm_id`, so usage can
    be charged per sandbox; a VM that two keys used has a row for each, and its usage is their sum.
    Each runtime window records the VM's vCPU count and configured memory when it is written, so
    `vcpu_seconds` and `memory_mib_seconds` stay right after the VM is gone or its shape changed.
    Usage is written when each metering window closes, so the current window of a running VM is not
    included yet.

    Args:
        from_ (datetime.datetime | Unset):
        to (datetime.datetime | Unset):
        api_key_id (str | Unset):
        group_by (GetUsageGroupBy | Unset):  Default: 'key'.
        vm_id (UUID | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | list[UsageSummary]
    """

    return (
        await asyncio_detailed(
            client=client,
            from_=from_,
            to=to,
            api_key_id=api_key_id,
            group_by=group_by,
            vm_id=vm_id,
        )
    ).parsed
