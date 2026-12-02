from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.rollback_request import RollbackRequest
from ...models.vm_record import VmRecord
from ...types import Response


def _get_kwargs(
    id: UUID,
    *,
    body: RollbackRequest,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/v1/vms/{id}/rollback".format(
            id=quote(str(id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | VmRecord | None:
    if response.status_code == 200:
        response_200 = VmRecord.from_dict(response.json())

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

    if response.status_code == 422:
        response_422 = cast(Any, None)
        return response_422

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Response[Any | VmRecord]:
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
    body: RollbackRequest,
) -> Response[Any | VmRecord]:
    """Return a running VM to one of its snapshots, in place

     Replaces the VM's memory and disk with those of the snapshot. The VM keeps its id, egress
    policy, shares, SSH access and idle timeout. Everything the VM did since the snapshot is
    discarded; take a snapshot first to be able to come back. Commands, file transfers and
    terminal sessions in progress end.

    The snapshot must be one of those listed by `GET /v1/vms/{id}/snapshots`. It is not consumed:
    a VM can be rolled back to the same snapshot any number of times. The snapshot becomes the
    VM's head, so the next snapshot of the VM branches from it.

    The VM is stopped and then started from the snapshot. If the start fails, the VM is left
    hibernated on the snapshot and starts from it on its next use.

    Not available for a VM with data volumes attached, or on a node that is part of a fleet.
    All keys can roll back only their own tenant's VMs, admin keys included. The VM starts from
    the snapshot through the same identity repair as every restore before it serves anything.

    Args:
        id (UUID):
        body (RollbackRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | VmRecord]
    """

    kwargs = _get_kwargs(
        id=id,
        body=body,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: RollbackRequest,
) -> Any | VmRecord | None:
    """Return a running VM to one of its snapshots, in place

     Replaces the VM's memory and disk with those of the snapshot. The VM keeps its id, egress
    policy, shares, SSH access and idle timeout. Everything the VM did since the snapshot is
    discarded; take a snapshot first to be able to come back. Commands, file transfers and
    terminal sessions in progress end.

    The snapshot must be one of those listed by `GET /v1/vms/{id}/snapshots`. It is not consumed:
    a VM can be rolled back to the same snapshot any number of times. The snapshot becomes the
    VM's head, so the next snapshot of the VM branches from it.

    The VM is stopped and then started from the snapshot. If the start fails, the VM is left
    hibernated on the snapshot and starts from it on its next use.

    Not available for a VM with data volumes attached, or on a node that is part of a fleet.
    All keys can roll back only their own tenant's VMs, admin keys included. The VM starts from
    the snapshot through the same identity repair as every restore before it serves anything.

    Args:
        id (UUID):
        body (RollbackRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | VmRecord
    """

    return sync_detailed(
        id=id,
        client=client,
        body=body,
    ).parsed


async def asyncio_detailed(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: RollbackRequest,
) -> Response[Any | VmRecord]:
    """Return a running VM to one of its snapshots, in place

     Replaces the VM's memory and disk with those of the snapshot. The VM keeps its id, egress
    policy, shares, SSH access and idle timeout. Everything the VM did since the snapshot is
    discarded; take a snapshot first to be able to come back. Commands, file transfers and
    terminal sessions in progress end.

    The snapshot must be one of those listed by `GET /v1/vms/{id}/snapshots`. It is not consumed:
    a VM can be rolled back to the same snapshot any number of times. The snapshot becomes the
    VM's head, so the next snapshot of the VM branches from it.

    The VM is stopped and then started from the snapshot. If the start fails, the VM is left
    hibernated on the snapshot and starts from it on its next use.

    Not available for a VM with data volumes attached, or on a node that is part of a fleet.
    All keys can roll back only their own tenant's VMs, admin keys included. The VM starts from
    the snapshot through the same identity repair as every restore before it serves anything.

    Args:
        id (UUID):
        body (RollbackRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | VmRecord]
    """

    kwargs = _get_kwargs(
        id=id,
        body=body,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: RollbackRequest,
) -> Any | VmRecord | None:
    """Return a running VM to one of its snapshots, in place

     Replaces the VM's memory and disk with those of the snapshot. The VM keeps its id, egress
    policy, shares, SSH access and idle timeout. Everything the VM did since the snapshot is
    discarded; take a snapshot first to be able to come back. Commands, file transfers and
    terminal sessions in progress end.

    The snapshot must be one of those listed by `GET /v1/vms/{id}/snapshots`. It is not consumed:
    a VM can be rolled back to the same snapshot any number of times. The snapshot becomes the
    VM's head, so the next snapshot of the VM branches from it.

    The VM is stopped and then started from the snapshot. If the start fails, the VM is left
    hibernated on the snapshot and starts from it on its next use.

    Not available for a VM with data volumes attached, or on a node that is part of a fleet.
    All keys can roll back only their own tenant's VMs, admin keys included. The VM starts from
    the snapshot through the same identity repair as every restore before it serves anything.

    Args:
        id (UUID):
        body (RollbackRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | VmRecord
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
        )
    ).parsed
