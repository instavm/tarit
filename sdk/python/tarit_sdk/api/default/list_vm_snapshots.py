from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.vm_snapshots import VmSnapshots
from ...types import Response


def _get_kwargs(
    id: UUID,
) -> dict[str, Any]:

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/v1/vms/{id}/snapshots".format(
            id=quote(str(id), safe=""),
        ),
    }

    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | VmSnapshots | None:
    if response.status_code == 200:
        response_200 = VmSnapshots.from_dict(response.json())

        return response_200

    if response.status_code == 401:
        response_401 = cast(Any, None)
        return response_401

    if response.status_code == 403:
        response_403 = cast(Any, None)
        return response_403

    if response.status_code == 404:
        response_404 = cast(Any, None)
        return response_404

    if response.status_code == 409:
        response_409 = cast(Any, None)
        return response_409

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Response[Any | VmSnapshots]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Response[Any | VmSnapshots]:
    """List the snapshots a VM can be rolled back to

     Every snapshot taken of this VM, plus the chain of snapshots it descends from: the snapshot it
    was restored or forked from, and that snapshot's ancestors. Newest first. Each entry names its
    parent, so the result is the VM's part of the tenant's snapshot tree. All keys can list only
    their own tenant's VMs, admin keys included.

    Args:
        id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | VmSnapshots]
    """

    kwargs = _get_kwargs(
        id=id,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Any | VmSnapshots | None:
    """List the snapshots a VM can be rolled back to

     Every snapshot taken of this VM, plus the chain of snapshots it descends from: the snapshot it
    was restored or forked from, and that snapshot's ancestors. Newest first. Each entry names its
    parent, so the result is the VM's part of the tenant's snapshot tree. All keys can list only
    their own tenant's VMs, admin keys included.

    Args:
        id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | VmSnapshots
    """

    return sync_detailed(
        id=id,
        client=client,
    ).parsed


async def asyncio_detailed(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Response[Any | VmSnapshots]:
    """List the snapshots a VM can be rolled back to

     Every snapshot taken of this VM, plus the chain of snapshots it descends from: the snapshot it
    was restored or forked from, and that snapshot's ancestors. Newest first. Each entry names its
    parent, so the result is the VM's part of the tenant's snapshot tree. All keys can list only
    their own tenant's VMs, admin keys included.

    Args:
        id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | VmSnapshots]
    """

    kwargs = _get_kwargs(
        id=id,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Any | VmSnapshots | None:
    """List the snapshots a VM can be rolled back to

     Every snapshot taken of this VM, plus the chain of snapshots it descends from: the snapshot it
    was restored or forked from, and that snapshot's ancestors. Newest first. Each entry names its
    parent, so the result is the VM's part of the tenant's snapshot tree. All keys can list only
    their own tenant's VMs, admin keys included.

    Args:
        id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | VmSnapshots
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
        )
    ).parsed
