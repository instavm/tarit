from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.file_write_result import FileWriteResult
from ...types import UNSET, File, Response, Unset


def _get_kwargs(
    id: UUID,
    *,
    body: File,
    path: str,
    mode: str | Unset = UNSET,
    parents: bool | Unset = False,
    uid: int | Unset = UNSET,
    gid: int | Unset = UNSET,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    params: dict[str, Any] = {}

    params["path"] = path

    params["mode"] = mode

    params["parents"] = parents

    params["uid"] = uid

    params["gid"] = gid

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "put",
        "url": "/v1/vms/{id}/files".format(
            id=quote(str(id), safe=""),
        ),
        "params": params,
    }

    _kwargs["content"] = body.payload
    headers["Content-Type"] = "application/octet-stream"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | FileWriteResult | None:
    if response.status_code == 200:
        response_200 = FileWriteResult.from_dict(response.json())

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

    if response.status_code == 429:
        response_429 = cast(Any, None)
        return response_429

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | FileWriteResult]:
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
    body: File,
    path: str,
    mode: str | Unset = UNSET,
    parents: bool | Unset = False,
    uid: int | Unset = UNSET,
    gid: int | Unset = UNSET,
) -> Response[Any | FileWriteResult]:
    """Write a file in a VM

     Replaces the file with the request body. The body is streamed and is not subject to the JSON body
    limit; it is bounded by `TARIT_FILE_MAX_BYTES` (default 512 MiB).

    The content is written beside the target and renamed over it, so a reader sees the old file or the
    new one, never part of each, and an upload that fails leaves the old file in place. An existing
    file keeps its mode and owner unless `mode`, `uid` or `gid` say otherwise. A symbolic link is
    followed: the file it points at is replaced in the same way and the link is kept.

    Args:
        id (UUID):
        path (str):
        mode (str | Unset):
        parents (bool | Unset):  Default: False.
        uid (int | Unset):
        gid (int | Unset):
        body (File):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | FileWriteResult]
    """

    kwargs = _get_kwargs(
        id=id,
        body=body,
        path=path,
        mode=mode,
        parents=parents,
        uid=uid,
        gid=gid,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: File,
    path: str,
    mode: str | Unset = UNSET,
    parents: bool | Unset = False,
    uid: int | Unset = UNSET,
    gid: int | Unset = UNSET,
) -> Any | FileWriteResult | None:
    """Write a file in a VM

     Replaces the file with the request body. The body is streamed and is not subject to the JSON body
    limit; it is bounded by `TARIT_FILE_MAX_BYTES` (default 512 MiB).

    The content is written beside the target and renamed over it, so a reader sees the old file or the
    new one, never part of each, and an upload that fails leaves the old file in place. An existing
    file keeps its mode and owner unless `mode`, `uid` or `gid` say otherwise. A symbolic link is
    followed: the file it points at is replaced in the same way and the link is kept.

    Args:
        id (UUID):
        path (str):
        mode (str | Unset):
        parents (bool | Unset):  Default: False.
        uid (int | Unset):
        gid (int | Unset):
        body (File):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | FileWriteResult
    """

    return sync_detailed(
        id=id,
        client=client,
        body=body,
        path=path,
        mode=mode,
        parents=parents,
        uid=uid,
        gid=gid,
    ).parsed


async def asyncio_detailed(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: File,
    path: str,
    mode: str | Unset = UNSET,
    parents: bool | Unset = False,
    uid: int | Unset = UNSET,
    gid: int | Unset = UNSET,
) -> Response[Any | FileWriteResult]:
    """Write a file in a VM

     Replaces the file with the request body. The body is streamed and is not subject to the JSON body
    limit; it is bounded by `TARIT_FILE_MAX_BYTES` (default 512 MiB).

    The content is written beside the target and renamed over it, so a reader sees the old file or the
    new one, never part of each, and an upload that fails leaves the old file in place. An existing
    file keeps its mode and owner unless `mode`, `uid` or `gid` say otherwise. A symbolic link is
    followed: the file it points at is replaced in the same way and the link is kept.

    Args:
        id (UUID):
        path (str):
        mode (str | Unset):
        parents (bool | Unset):  Default: False.
        uid (int | Unset):
        gid (int | Unset):
        body (File):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | FileWriteResult]
    """

    kwargs = _get_kwargs(
        id=id,
        body=body,
        path=path,
        mode=mode,
        parents=parents,
        uid=uid,
        gid=gid,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
    body: File,
    path: str,
    mode: str | Unset = UNSET,
    parents: bool | Unset = False,
    uid: int | Unset = UNSET,
    gid: int | Unset = UNSET,
) -> Any | FileWriteResult | None:
    """Write a file in a VM

     Replaces the file with the request body. The body is streamed and is not subject to the JSON body
    limit; it is bounded by `TARIT_FILE_MAX_BYTES` (default 512 MiB).

    The content is written beside the target and renamed over it, so a reader sees the old file or the
    new one, never part of each, and an upload that fails leaves the old file in place. An existing
    file keeps its mode and owner unless `mode`, `uid` or `gid` say otherwise. A symbolic link is
    followed: the file it points at is replaced in the same way and the link is kept.

    Args:
        id (UUID):
        path (str):
        mode (str | Unset):
        parents (bool | Unset):  Default: False.
        uid (int | Unset):
        gid (int | Unset):
        body (File):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | FileWriteResult
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
            path=path,
            mode=mode,
            parents=parents,
            uid=uid,
            gid=gid,
        )
    ).parsed
