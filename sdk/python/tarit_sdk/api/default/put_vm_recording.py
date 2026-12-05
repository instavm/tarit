from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.recording_policy import RecordingPolicy
from ...types import Response


def _get_kwargs(
    id: UUID,
    *,
    body: RecordingPolicy,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "put",
        "url": "/v1/vms/{id}/recording".format(
            id=quote(str(id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | RecordingPolicy | None:
    if response.status_code == 200:
        response_200 = RecordingPolicy.from_dict(response.json())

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


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | RecordingPolicy]:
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
    body: RecordingPolicy,
) -> Response[Any | RecordingPolicy]:
    """Turn a VM's recording on or off

     While on, every command started with `POST /v1/vms/{id}/exec`, every PTY and SSH session, and
    every file write, move, removal and directory creation through `/v1/vms/{id}/files` becomes a
    recording. Commands are newline-delimited JSON (a header with the command, cwd and the names of
    its environment variables, then timestamped output, then the exit code); shells are asciicast
    v2 with output, and with input only when `pty_input` is set; file operations are one JSON
    document with the path and size, not the content. What the guest does on its own is not recorded. A
    fork inherits the setting.

    Recordings are capped at 16 MiB each, kept for 7 days and at most 1,000 per VM, and stay
    readable after the VM is deleted until they expire. Recording is best effort: one that cannot
    be written is logged and the operation goes on.

    Args:
        id (UUID):
        body (RecordingPolicy):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | RecordingPolicy]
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
    body: RecordingPolicy,
) -> Any | RecordingPolicy | None:
    """Turn a VM's recording on or off

     While on, every command started with `POST /v1/vms/{id}/exec`, every PTY and SSH session, and
    every file write, move, removal and directory creation through `/v1/vms/{id}/files` becomes a
    recording. Commands are newline-delimited JSON (a header with the command, cwd and the names of
    its environment variables, then timestamped output, then the exit code); shells are asciicast
    v2 with output, and with input only when `pty_input` is set; file operations are one JSON
    document with the path and size, not the content. What the guest does on its own is not recorded. A
    fork inherits the setting.

    Recordings are capped at 16 MiB each, kept for 7 days and at most 1,000 per VM, and stay
    readable after the VM is deleted until they expire. Recording is best effort: one that cannot
    be written is logged and the operation goes on.

    Args:
        id (UUID):
        body (RecordingPolicy):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | RecordingPolicy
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
    body: RecordingPolicy,
) -> Response[Any | RecordingPolicy]:
    """Turn a VM's recording on or off

     While on, every command started with `POST /v1/vms/{id}/exec`, every PTY and SSH session, and
    every file write, move, removal and directory creation through `/v1/vms/{id}/files` becomes a
    recording. Commands are newline-delimited JSON (a header with the command, cwd and the names of
    its environment variables, then timestamped output, then the exit code); shells are asciicast
    v2 with output, and with input only when `pty_input` is set; file operations are one JSON
    document with the path and size, not the content. What the guest does on its own is not recorded. A
    fork inherits the setting.

    Recordings are capped at 16 MiB each, kept for 7 days and at most 1,000 per VM, and stay
    readable after the VM is deleted until they expire. Recording is best effort: one that cannot
    be written is logged and the operation goes on.

    Args:
        id (UUID):
        body (RecordingPolicy):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | RecordingPolicy]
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
    body: RecordingPolicy,
) -> Any | RecordingPolicy | None:
    """Turn a VM's recording on or off

     While on, every command started with `POST /v1/vms/{id}/exec`, every PTY and SSH session, and
    every file write, move, removal and directory creation through `/v1/vms/{id}/files` becomes a
    recording. Commands are newline-delimited JSON (a header with the command, cwd and the names of
    its environment variables, then timestamped output, then the exit code); shells are asciicast
    v2 with output, and with input only when `pty_input` is set; file operations are one JSON
    document with the path and size, not the content. What the guest does on its own is not recorded. A
    fork inherits the setting.

    Recordings are capped at 16 MiB each, kept for 7 days and at most 1,000 per VM, and stay
    readable after the VM is deleted until they expire. Recording is best effort: one that cannot
    be written is logged and the operation goes on.

    Args:
        id (UUID):
        body (RecordingPolicy):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | RecordingPolicy
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
        )
    ).parsed
