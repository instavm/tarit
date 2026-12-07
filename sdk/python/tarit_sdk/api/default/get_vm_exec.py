from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.exec_info import ExecInfo
from ...types import UNSET, Response, Unset


def _get_kwargs(
    id: UUID,
    exec_id: str,
    *,
    wait_ms: int | Unset = 0,
) -> dict[str, Any]:

    params: dict[str, Any] = {}

    params["wait_ms"] = wait_ms

    params = {k: v for k, v in params.items() if v is not UNSET and v is not None}

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/v1/vms/{id}/exec/{exec_id}".format(
            id=quote(str(id), safe=""),
            exec_id=quote(str(exec_id), safe=""),
        ),
        "params": params,
    }

    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | ExecInfo | None:
    if response.status_code == 200:
        response_200 = ExecInfo.from_dict(response.json())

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


def _build_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Response[Any | ExecInfo]:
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
    wait_ms: int | Unset = 0,
) -> Response[Any | ExecInfo]:
    """Get a background command

     The command's status and exit code. With `wait_ms`, the answer comes once the command ends or the
    wait is over, whichever is first.

    Args:
        id (UUID):
        exec_id (str):
        wait_ms (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ExecInfo]
    """

    kwargs = _get_kwargs(
        id=id,
        exec_id=exec_id,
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
    wait_ms: int | Unset = 0,
) -> Any | ExecInfo | None:
    """Get a background command

     The command's status and exit code. With `wait_ms`, the answer comes once the command ends or the
    wait is over, whichever is first.

    Args:
        id (UUID):
        exec_id (str):
        wait_ms (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ExecInfo
    """

    return sync_detailed(
        id=id,
        exec_id=exec_id,
        client=client,
        wait_ms=wait_ms,
    ).parsed


async def asyncio_detailed(
    id: UUID,
    exec_id: str,
    *,
    client: AuthenticatedClient | Client,
    wait_ms: int | Unset = 0,
) -> Response[Any | ExecInfo]:
    """Get a background command

     The command's status and exit code. With `wait_ms`, the answer comes once the command ends or the
    wait is over, whichever is first.

    Args:
        id (UUID):
        exec_id (str):
        wait_ms (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ExecInfo]
    """

    kwargs = _get_kwargs(
        id=id,
        exec_id=exec_id,
        wait_ms=wait_ms,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: UUID,
    exec_id: str,
    *,
    client: AuthenticatedClient | Client,
    wait_ms: int | Unset = 0,
) -> Any | ExecInfo | None:
    """Get a background command

     The command's status and exit code. With `wait_ms`, the answer comes once the command ends or the
    wait is over, whichever is first.

    Args:
        id (UUID):
        exec_id (str):
        wait_ms (int | Unset):  Default: 0.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ExecInfo
    """

    return (
        await asyncio_detailed(
            id=id,
            exec_id=exec_id,
            client=client,
            wait_ms=wait_ms,
        )
    ).parsed
