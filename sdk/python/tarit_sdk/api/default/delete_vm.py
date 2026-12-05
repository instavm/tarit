from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.delete_vm_response_200 import DeleteVmResponse200
from ...types import UNSET, Response, Unset


def _get_kwargs(
    id: UUID,
    *,
    checkpoint: bool | Unset = False,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    params["checkpoint"] = checkpoint

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "delete",
        "url": "/v1/vms/{id}".format(
            id=quote(str(id), safe=""),
        ),
        "params": params,
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | DeleteVmResponse200 | None:
    if response.status_code == 200:
        response_200 = DeleteVmResponse200.from_dict(response.json())

        return response_200

    if response.status_code == 204:
        response_204 = cast(Any, None)
        return response_204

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


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | DeleteVmResponse200]:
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
    checkpoint: bool | Unset = False,
) -> Response[Any | DeleteVmResponse200]:
    """Stop and remove sandbox

     User keys can delete only their tenant's VMs; admin keys can delete any VM.

    With `checkpoint=true` the VM is checkpointed first, as with `POST /v1/vms/{id}/snapshot`
    and the name `before delete`, and the response carries the checkpoint, from which
    `POST /v1/restore` starts a new VM. If the checkpoint fails the VM is not deleted. Only the
    VM's own tenant may ask for one, and only on the node that runs the VM.

    Args:
        id (UUID):
        checkpoint (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | DeleteVmResponse200]
    """

    kwargs = _get_kwargs(
        id=id,
        checkpoint=checkpoint,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
    checkpoint: bool | Unset = False,
) -> Any | DeleteVmResponse200 | None:
    """Stop and remove sandbox

     User keys can delete only their tenant's VMs; admin keys can delete any VM.

    With `checkpoint=true` the VM is checkpointed first, as with `POST /v1/vms/{id}/snapshot`
    and the name `before delete`, and the response carries the checkpoint, from which
    `POST /v1/restore` starts a new VM. If the checkpoint fails the VM is not deleted. Only the
    VM's own tenant may ask for one, and only on the node that runs the VM.

    Args:
        id (UUID):
        checkpoint (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | DeleteVmResponse200
    """

    return sync_detailed(
        id=id,
        client=client,
        checkpoint=checkpoint,
    ).parsed


async def asyncio_detailed(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
    checkpoint: bool | Unset = False,
) -> Response[Any | DeleteVmResponse200]:
    """Stop and remove sandbox

     User keys can delete only their tenant's VMs; admin keys can delete any VM.

    With `checkpoint=true` the VM is checkpointed first, as with `POST /v1/vms/{id}/snapshot`
    and the name `before delete`, and the response carries the checkpoint, from which
    `POST /v1/restore` starts a new VM. If the checkpoint fails the VM is not deleted. Only the
    VM's own tenant may ask for one, and only on the node that runs the VM.

    Args:
        id (UUID):
        checkpoint (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | DeleteVmResponse200]
    """

    kwargs = _get_kwargs(
        id=id,
        checkpoint=checkpoint,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
    checkpoint: bool | Unset = False,
) -> Any | DeleteVmResponse200 | None:
    """Stop and remove sandbox

     User keys can delete only their tenant's VMs; admin keys can delete any VM.

    With `checkpoint=true` the VM is checkpointed first, as with `POST /v1/vms/{id}/snapshot`
    and the name `before delete`, and the response carries the checkpoint, from which
    `POST /v1/restore` starts a new VM. If the checkpoint fails the VM is not deleted. Only the
    VM's own tenant may ask for one, and only on the node that runs the VM.

    Args:
        id (UUID):
        checkpoint (bool | Unset):  Default: False.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | DeleteVmResponse200
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            checkpoint=checkpoint,
        )
    ).parsed
