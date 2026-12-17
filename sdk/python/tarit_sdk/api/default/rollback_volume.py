from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.rollback_volume_request import RollbackVolumeRequest
from ...models.volume import Volume
from ...types import Response


def _get_kwargs(
    id: UUID,
    *,
    body: RollbackVolumeRequest,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/v1/volumes/{id}/rollback".format(
            id=quote(str(id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | Volume | None:
    if response.status_code == 200:
        response_200 = Volume.from_dict(response.json())

        return response_200

    if response.status_code == 400:
        response_400 = cast(Any, None)
        return response_400

    if response.status_code == 401:
        response_401 = cast(Any, None)
        return response_401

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


def _build_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Response[Any | Volume]:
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
    body: RollbackVolumeRequest,
) -> Response[Any | Volume]:
    """Replace a detached disk with the contents of another detached disk

     Preserves the destination ID and the source. Replaces all destination data.
    Both disks must be available to this tenant on the same provider and host,
    have the same size and have no attachments. A successful response follows
    file and directory sync. After an interrupted request, inspect both disks
    before retrying. A stale expected_revision is refused.

    Args:
        id (UUID):
        body (RollbackVolumeRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | Volume]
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
    body: RollbackVolumeRequest,
) -> Any | Volume | None:
    """Replace a detached disk with the contents of another detached disk

     Preserves the destination ID and the source. Replaces all destination data.
    Both disks must be available to this tenant on the same provider and host,
    have the same size and have no attachments. A successful response follows
    file and directory sync. After an interrupted request, inspect both disks
    before retrying. A stale expected_revision is refused.

    Args:
        id (UUID):
        body (RollbackVolumeRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | Volume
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
    body: RollbackVolumeRequest,
) -> Response[Any | Volume]:
    """Replace a detached disk with the contents of another detached disk

     Preserves the destination ID and the source. Replaces all destination data.
    Both disks must be available to this tenant on the same provider and host,
    have the same size and have no attachments. A successful response follows
    file and directory sync. After an interrupted request, inspect both disks
    before retrying. A stale expected_revision is refused.

    Args:
        id (UUID):
        body (RollbackVolumeRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | Volume]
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
    body: RollbackVolumeRequest,
) -> Any | Volume | None:
    """Replace a detached disk with the contents of another detached disk

     Preserves the destination ID and the source. Replaces all destination data.
    Both disks must be available to this tenant on the same provider and host,
    have the same size and have no attachments. A successful response follows
    file and directory sync. After an interrupted request, inspect both disks
    before retrying. A stale expected_revision is refused.

    Args:
        id (UUID):
        body (RollbackVolumeRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | Volume
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
        )
    ).parsed
