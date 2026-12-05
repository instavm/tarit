from http import HTTPStatus
from io import BytesIO
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...types import File, Response


def _get_kwargs(
    id: UUID,
    recording_id: UUID,
) -> dict[str, Any]:

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/v1/vms/{id}/recordings/{recording_id}".format(
            id=quote(str(id), safe=""),
            recording_id=quote(str(recording_id), safe=""),
        ),
    }

    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | File | None:
    if response.status_code == 200:
        # Commands and PTY sessions are several JSON documents: read bytes.
        response_200 = File(payload=BytesIO(response.content))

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


def _build_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Response[Any | File]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    id: UUID,
    recording_id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Response[Any | File]:
    """Download a recording

     The recording as stored: newline-delimited JSON for a command, asciicast v2 for a PTY or
    SSH session, one JSON object for a file operation. Several JSON documents in one body, so
    clients should read it as bytes.

    Args:
        id (UUID):
        recording_id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | File]
    """

    kwargs = _get_kwargs(
        id=id,
        recording_id=recording_id,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: UUID,
    recording_id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Any | File | None:
    """Download a recording

     The recording as stored: newline-delimited JSON for a command, asciicast v2 for a PTY or
    SSH session, one JSON object for a file operation. Several JSON documents in one body, so
    clients should read it as bytes.

    Args:
        id (UUID):
        recording_id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | File
    """

    return sync_detailed(
        id=id,
        recording_id=recording_id,
        client=client,
    ).parsed


async def asyncio_detailed(
    id: UUID,
    recording_id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Response[Any | File]:
    """Download a recording

     The recording as stored: newline-delimited JSON for a command, asciicast v2 for a PTY or
    SSH session, one JSON object for a file operation. Several JSON documents in one body, so
    clients should read it as bytes.

    Args:
        id (UUID):
        recording_id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | File]
    """

    kwargs = _get_kwargs(
        id=id,
        recording_id=recording_id,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: UUID,
    recording_id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Any | File | None:
    """Download a recording

     The recording as stored: newline-delimited JSON for a command, asciicast v2 for a PTY or
    SSH session, one JSON object for a file operation. Several JSON documents in one body, so
    clients should read it as bytes.

    Args:
        id (UUID):
        recording_id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | File
    """

    return (
        await asyncio_detailed(
            id=id,
            recording_id=recording_id,
            client=client,
        )
    ).parsed
