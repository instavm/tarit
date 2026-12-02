from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.exec_request import ExecRequest
from ...models.exec_result import ExecResult
from ...types import Response


def _get_kwargs(
    id: UUID,
    *,
    body: ExecRequest,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "post",
        "url": "/v1/vms/{id}/exec".format(
            id=quote(str(id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | ExecResult | None:
    if response.status_code == 200:
        # A streamed command answers with server-sent events, not JSON.
        if response.headers.get("content-type", "").startswith("text/event-stream"):
            return response.text
        response_200 = ExecResult.from_dict(response.json())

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


def _build_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Response[Any | ExecResult]:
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
    body: ExecRequest,
) -> Response[Any | ExecResult]:
    """Run a command in a VM

     Runs one command and returns its output and exit code, or streams them as server-sent events.
    Any number of commands and file transfers run in one VM at the same time, and a snapshot or fork
    can be taken while they run. A hibernated VM is woken first.

    A command that exits non-zero or runs out of time is still a 200: read `exit_code` and `timed_out`.
    A command that could not be started (missing `cwd`, unknown user) is a 4xx.

    When streamed, the response is `text/event-stream` with these events, each carrying a JSON object:
    `start` (`pid`), then any number of `stdout` and `stderr` (`data`), then exactly one of
    `exit` (`exit_code`, `timed_out`, `duration_ms`) and `error` (`error`). Closing the connection
    kills the command.

    The command leads its own process group, and that group is killed on timeout or disconnect.
    After the command exits, output from processes it left behind is collected until they go quiet
    (at most 2 seconds), so `server &` returns promptly; use `background` to start a long-lived process.

    Args:
        id (UUID):
        body (ExecRequest): A command to run in a VM. Give exactly one of `command` and `argv`.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ExecResult]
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
    body: ExecRequest,
) -> Any | ExecResult | None:
    """Run a command in a VM

     Runs one command and returns its output and exit code, or streams them as server-sent events.
    Any number of commands and file transfers run in one VM at the same time, and a snapshot or fork
    can be taken while they run. A hibernated VM is woken first.

    A command that exits non-zero or runs out of time is still a 200: read `exit_code` and `timed_out`.
    A command that could not be started (missing `cwd`, unknown user) is a 4xx.

    When streamed, the response is `text/event-stream` with these events, each carrying a JSON object:
    `start` (`pid`), then any number of `stdout` and `stderr` (`data`), then exactly one of
    `exit` (`exit_code`, `timed_out`, `duration_ms`) and `error` (`error`). Closing the connection
    kills the command.

    The command leads its own process group, and that group is killed on timeout or disconnect.
    After the command exits, output from processes it left behind is collected until they go quiet
    (at most 2 seconds), so `server &` returns promptly; use `background` to start a long-lived process.

    Args:
        id (UUID):
        body (ExecRequest): A command to run in a VM. Give exactly one of `command` and `argv`.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ExecResult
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
    body: ExecRequest,
) -> Response[Any | ExecResult]:
    """Run a command in a VM

     Runs one command and returns its output and exit code, or streams them as server-sent events.
    Any number of commands and file transfers run in one VM at the same time, and a snapshot or fork
    can be taken while they run. A hibernated VM is woken first.

    A command that exits non-zero or runs out of time is still a 200: read `exit_code` and `timed_out`.
    A command that could not be started (missing `cwd`, unknown user) is a 4xx.

    When streamed, the response is `text/event-stream` with these events, each carrying a JSON object:
    `start` (`pid`), then any number of `stdout` and `stderr` (`data`), then exactly one of
    `exit` (`exit_code`, `timed_out`, `duration_ms`) and `error` (`error`). Closing the connection
    kills the command.

    The command leads its own process group, and that group is killed on timeout or disconnect.
    After the command exits, output from processes it left behind is collected until they go quiet
    (at most 2 seconds), so `server &` returns promptly; use `background` to start a long-lived process.

    Args:
        id (UUID):
        body (ExecRequest): A command to run in a VM. Give exactly one of `command` and `argv`.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ExecResult]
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
    body: ExecRequest,
) -> Any | ExecResult | None:
    """Run a command in a VM

     Runs one command and returns its output and exit code, or streams them as server-sent events.
    Any number of commands and file transfers run in one VM at the same time, and a snapshot or fork
    can be taken while they run. A hibernated VM is woken first.

    A command that exits non-zero or runs out of time is still a 200: read `exit_code` and `timed_out`.
    A command that could not be started (missing `cwd`, unknown user) is a 4xx.

    When streamed, the response is `text/event-stream` with these events, each carrying a JSON object:
    `start` (`pid`), then any number of `stdout` and `stderr` (`data`), then exactly one of
    `exit` (`exit_code`, `timed_out`, `duration_ms`) and `error` (`error`). Closing the connection
    kills the command.

    The command leads its own process group, and that group is killed on timeout or disconnect.
    After the command exits, output from processes it left behind is collected until they go quiet
    (at most 2 seconds), so `server &` returns promptly; use `background` to start a long-lived process.

    Args:
        id (UUID):
        body (ExecRequest): A command to run in a VM. Give exactly one of `command` and `argv`.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ExecResult
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
        )
    ).parsed
