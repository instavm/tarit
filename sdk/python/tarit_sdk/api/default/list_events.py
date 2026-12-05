from http import HTTPStatus
from typing import Any, cast
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.error_body import ErrorBody
from ...models.vm_event_page import VmEventPage
from ...types import UNSET, Response, Unset


def _get_kwargs(
    *,
    after: int | Unset = UNSET,
    vm_id: UUID | Unset = UNSET,
    limit: int | Unset = 100,
    wait_secs: int | Unset = 0,
    node: str | Unset = UNSET,
    last_event_id: str | Unset = UNSET,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}
    if not isinstance(last_event_id, Unset):
        headers["Last-Event-ID"] = last_event_id

    params: dict[str, Any] = {}

    params["after"] = after

    json_vm_id: str | Unset = UNSET
    if not isinstance(vm_id, Unset):
        json_vm_id = str(vm_id)
    params["vm_id"] = json_vm_id

    params["limit"] = limit

    params["wait_secs"] = wait_secs

    params["node"] = node

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/v1/events",
        "params": params,
    }

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | ErrorBody | VmEventPage | None:
    if response.status_code == 200:
        response_200 = VmEventPage.from_dict(response.json())

        return response_200

    if response.status_code == 400:
        response_400 = ErrorBody.from_dict(response.json())

        return response_400

    if response.status_code == 401:
        response_401 = cast(Any, None)
        return response_401

    if response.status_code == 409:
        response_409 = ErrorBody.from_dict(response.json())

        return response_409

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | ErrorBody | VmEventPage]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient | Client,
    after: int | Unset = UNSET,
    vm_id: UUID | Unset = UNSET,
    limit: int | Unset = 100,
    wait_secs: int | Unset = 0,
    node: str | Unset = UNSET,
    last_event_id: str | Unset = UNSET,
) -> Response[Any | ErrorBody | VmEventPage]:
    """Follow the statuses of the tenant's VMs

     Every status a VM of the tenant takes on this node, in order, each once: created, running,
    hibernated, woken, stopped and so on. Read on from the `cursor` of the last event seen. Without
    `after` the feed starts now; `after=0` starts at the oldest event kept. Events are kept for
    7 days and at most 1,000,000 per node. A warm VM appears when the tenant gets it. An admin key
    reads every tenant's VMs.

    As JSON, `wait_secs` holds the request until an event arrives or the wait ends. With
    `Accept: text/event-stream` the response is a stream that stays open: each event is an SSE
    event of type `vm.status` whose `id` is its cursor and whose data is the event as JSON, so a
    client that reconnects with `Last-Event-ID` misses nothing. Whenever a stream finds that
    events past its position were dropped, at the start or after falling behind, it sends one
    `truncated` event before the events after the gap. A cursor above 2^63-1 is refused with
    `400`.

    Each node has its own feed; a VM that moves to another node continues in that node's feed.

    Args:
        after (int | Unset):
        vm_id (UUID | Unset):
        limit (int | Unset):  Default: 100.
        wait_secs (int | Unset):  Default: 0.
        node (str | Unset):
        last_event_id (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ErrorBody | VmEventPage]
    """

    kwargs = _get_kwargs(
        after=after,
        vm_id=vm_id,
        limit=limit,
        wait_secs=wait_secs,
        node=node,
        last_event_id=last_event_id,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient | Client,
    after: int | Unset = UNSET,
    vm_id: UUID | Unset = UNSET,
    limit: int | Unset = 100,
    wait_secs: int | Unset = 0,
    node: str | Unset = UNSET,
    last_event_id: str | Unset = UNSET,
) -> Any | ErrorBody | VmEventPage | None:
    """Follow the statuses of the tenant's VMs

     Every status a VM of the tenant takes on this node, in order, each once: created, running,
    hibernated, woken, stopped and so on. Read on from the `cursor` of the last event seen. Without
    `after` the feed starts now; `after=0` starts at the oldest event kept. Events are kept for
    7 days and at most 1,000,000 per node. A warm VM appears when the tenant gets it. An admin key
    reads every tenant's VMs.

    As JSON, `wait_secs` holds the request until an event arrives or the wait ends. With
    `Accept: text/event-stream` the response is a stream that stays open: each event is an SSE
    event of type `vm.status` whose `id` is its cursor and whose data is the event as JSON, so a
    client that reconnects with `Last-Event-ID` misses nothing. Whenever a stream finds that
    events past its position were dropped, at the start or after falling behind, it sends one
    `truncated` event before the events after the gap. A cursor above 2^63-1 is refused with
    `400`.

    Each node has its own feed; a VM that moves to another node continues in that node's feed.

    Args:
        after (int | Unset):
        vm_id (UUID | Unset):
        limit (int | Unset):  Default: 100.
        wait_secs (int | Unset):  Default: 0.
        node (str | Unset):
        last_event_id (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ErrorBody | VmEventPage
    """

    return sync_detailed(
        client=client,
        after=after,
        vm_id=vm_id,
        limit=limit,
        wait_secs=wait_secs,
        node=node,
        last_event_id=last_event_id,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient | Client,
    after: int | Unset = UNSET,
    vm_id: UUID | Unset = UNSET,
    limit: int | Unset = 100,
    wait_secs: int | Unset = 0,
    node: str | Unset = UNSET,
    last_event_id: str | Unset = UNSET,
) -> Response[Any | ErrorBody | VmEventPage]:
    """Follow the statuses of the tenant's VMs

     Every status a VM of the tenant takes on this node, in order, each once: created, running,
    hibernated, woken, stopped and so on. Read on from the `cursor` of the last event seen. Without
    `after` the feed starts now; `after=0` starts at the oldest event kept. Events are kept for
    7 days and at most 1,000,000 per node. A warm VM appears when the tenant gets it. An admin key
    reads every tenant's VMs.

    As JSON, `wait_secs` holds the request until an event arrives or the wait ends. With
    `Accept: text/event-stream` the response is a stream that stays open: each event is an SSE
    event of type `vm.status` whose `id` is its cursor and whose data is the event as JSON, so a
    client that reconnects with `Last-Event-ID` misses nothing. Whenever a stream finds that
    events past its position were dropped, at the start or after falling behind, it sends one
    `truncated` event before the events after the gap. A cursor above 2^63-1 is refused with
    `400`.

    Each node has its own feed; a VM that moves to another node continues in that node's feed.

    Args:
        after (int | Unset):
        vm_id (UUID | Unset):
        limit (int | Unset):  Default: 100.
        wait_secs (int | Unset):  Default: 0.
        node (str | Unset):
        last_event_id (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ErrorBody | VmEventPage]
    """

    kwargs = _get_kwargs(
        after=after,
        vm_id=vm_id,
        limit=limit,
        wait_secs=wait_secs,
        node=node,
        last_event_id=last_event_id,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient | Client,
    after: int | Unset = UNSET,
    vm_id: UUID | Unset = UNSET,
    limit: int | Unset = 100,
    wait_secs: int | Unset = 0,
    node: str | Unset = UNSET,
    last_event_id: str | Unset = UNSET,
) -> Any | ErrorBody | VmEventPage | None:
    """Follow the statuses of the tenant's VMs

     Every status a VM of the tenant takes on this node, in order, each once: created, running,
    hibernated, woken, stopped and so on. Read on from the `cursor` of the last event seen. Without
    `after` the feed starts now; `after=0` starts at the oldest event kept. Events are kept for
    7 days and at most 1,000,000 per node. A warm VM appears when the tenant gets it. An admin key
    reads every tenant's VMs.

    As JSON, `wait_secs` holds the request until an event arrives or the wait ends. With
    `Accept: text/event-stream` the response is a stream that stays open: each event is an SSE
    event of type `vm.status` whose `id` is its cursor and whose data is the event as JSON, so a
    client that reconnects with `Last-Event-ID` misses nothing. Whenever a stream finds that
    events past its position were dropped, at the start or after falling behind, it sends one
    `truncated` event before the events after the gap. A cursor above 2^63-1 is refused with
    `400`.

    Each node has its own feed; a VM that moves to another node continues in that node's feed.

    Args:
        after (int | Unset):
        vm_id (UUID | Unset):
        limit (int | Unset):  Default: 100.
        wait_secs (int | Unset):  Default: 0.
        node (str | Unset):
        last_event_id (str | Unset):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ErrorBody | VmEventPage
    """

    return (
        await asyncio_detailed(
            client=client,
            after=after,
            vm_id=vm_id,
            limit=limit,
            wait_secs=wait_secs,
            node=node,
            last_event_id=last_event_id,
        )
    ).parsed
