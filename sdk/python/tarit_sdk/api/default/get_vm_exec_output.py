from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.exec_output import ExecOutput
from ...types import UNSET, Response, Unset


def _get_kwargs(
    id: UUID,
    exec_id: str,
    *,
    stdout_offset: int | Unset = 0,
    stderr_offset: int | Unset = 0,
    max_bytes: int | Unset = 1048576,
    wait_ms: int | Unset = 0,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    params["stdout_offset"] = stdout_offset

    params["stderr_offset"] = stderr_offset

    params["max_bytes"] = max_bytes

    params["wait_ms"] = wait_ms

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/v1/vms/{id}/exec/{exec_id}/output".format(
            id=quote(str(id), safe=""),
            exec_id=quote(str(exec_id), safe=""),
        ),
        "params": params,
    }

    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | ExecOutput | None:
    if response.status_code == 200:
        response_200 = ExecOutput.from_dict(response.json())

        return response_200

    if response.status_code == 400:
        response_400 = cast(Any, None)
        return response_400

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


def _build_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Response[Any | ExecOutput]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    id: UUID,
    exec_id: str,
    *,
    client: AuthenticatedClient | Client,
    stdout_offset: int | Unset = 0,
    stderr_offset: int | Unset = 0,
    max_bytes: int | Unset = 1048576,
    wait_ms: int | Unset = 0,
) -> Response[Any | ExecOutput]:
    """Read a background command's output

     Standard output and standard error from the given byte offsets, with the command's status. Pass the
    returned `*_next_offset` values to the next call to read on from where this one ended; with
    `wait_ms`, a call waits for output past the offsets or for the command to end. Stop when `complete`
    is true.

    Each stream keeps its newest 1 MiB. When the bytes at an offset have been dropped, the response
    starts at the oldest byte still kept and says so in `*_offset`.

    Args:
        id (UUID):
        exec_id (str):
        stdout_offset (int | Unset):  Default: 0.
        stderr_offset (int | Unset):  Default: 0.
        max_bytes (int | Unset):  Default: 1048576.
        wait_ms (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ExecOutput]
    """

    kwargs = _get_kwargs(
        id=id,
        exec_id=exec_id,
        stdout_offset=stdout_offset,
        stderr_offset=stderr_offset,
        max_bytes=max_bytes,
        wait_ms=wait_ms,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: UUID,
    exec_id: str,
    *,
    client: AuthenticatedClient | Client,
    stdout_offset: int | Unset = 0,
    stderr_offset: int | Unset = 0,
    max_bytes: int | Unset = 1048576,
    wait_ms: int | Unset = 0,
) -> Any | ExecOutput | None:
    """Read a background command's output

     Standard output and standard error from the given byte offsets, with the command's status. Pass the
    returned `*_next_offset` values to the next call to read on from where this one ended; with
    `wait_ms`, a call waits for output past the offsets or for the command to end. Stop when `complete`
    is true.

    Each stream keeps its newest 1 MiB. When the bytes at an offset have been dropped, the response
    starts at the oldest byte still kept and says so in `*_offset`.

    Args:
        id (UUID):
        exec_id (str):
        stdout_offset (int | Unset):  Default: 0.
        stderr_offset (int | Unset):  Default: 0.
        max_bytes (int | Unset):  Default: 1048576.
        wait_ms (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ExecOutput
    """

    return sync_detailed(
        id=id,
        exec_id=exec_id,
        client=client,
        stdout_offset=stdout_offset,
        stderr_offset=stderr_offset,
        max_bytes=max_bytes,
        wait_ms=wait_ms,
    ).parsed


async def asyncio_detailed(
    id: UUID,
    exec_id: str,
    *,
    client: AuthenticatedClient | Client,
    stdout_offset: int | Unset = 0,
    stderr_offset: int | Unset = 0,
    max_bytes: int | Unset = 1048576,
    wait_ms: int | Unset = 0,
) -> Response[Any | ExecOutput]:
    """Read a background command's output

     Standard output and standard error from the given byte offsets, with the command's status. Pass the
    returned `*_next_offset` values to the next call to read on from where this one ended; with
    `wait_ms`, a call waits for output past the offsets or for the command to end. Stop when `complete`
    is true.

    Each stream keeps its newest 1 MiB. When the bytes at an offset have been dropped, the response
    starts at the oldest byte still kept and says so in `*_offset`.

    Args:
        id (UUID):
        exec_id (str):
        stdout_offset (int | Unset):  Default: 0.
        stderr_offset (int | Unset):  Default: 0.
        max_bytes (int | Unset):  Default: 1048576.
        wait_ms (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ExecOutput]
    """

    kwargs = _get_kwargs(
        id=id,
        exec_id=exec_id,
        stdout_offset=stdout_offset,
        stderr_offset=stderr_offset,
        max_bytes=max_bytes,
        wait_ms=wait_ms,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: UUID,
    exec_id: str,
    *,
    client: AuthenticatedClient | Client,
    stdout_offset: int | Unset = 0,
    stderr_offset: int | Unset = 0,
    max_bytes: int | Unset = 1048576,
    wait_ms: int | Unset = 0,
) -> Any | ExecOutput | None:
    """Read a background command's output

     Standard output and standard error from the given byte offsets, with the command's status. Pass the
    returned `*_next_offset` values to the next call to read on from where this one ended; with
    `wait_ms`, a call waits for output past the offsets or for the command to end. Stop when `complete`
    is true.

    Each stream keeps its newest 1 MiB. When the bytes at an offset have been dropped, the response
    starts at the oldest byte still kept and says so in `*_offset`.

    Args:
        id (UUID):
        exec_id (str):
        stdout_offset (int | Unset):  Default: 0.
        stderr_offset (int | Unset):  Default: 0.
        max_bytes (int | Unset):  Default: 1048576.
        wait_ms (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ExecOutput
    """

    return (
        await asyncio_detailed(
            id=id,
            exec_id=exec_id,
            client=client,
            stdout_offset=stdout_offset,
            stderr_offset=stderr_offset,
            max_bytes=max_bytes,
            wait_ms=wait_ms,
        )
    ).parsed
