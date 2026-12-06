from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.error_body import ErrorBody
from ...models.vm_env import VmEnv
from ...types import Response


def _get_kwargs(
    id: UUID,
    *,
    body: VmEnv,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "put",
        "url": "/v1/vms/{id}/env".format(
            id=quote(str(id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | ErrorBody | VmEnv | None:
    if response.status_code == 200:
        response_200 = VmEnv.from_dict(response.json())

        return response_200

    if response.status_code == 400:
        response_400 = ErrorBody.from_dict(response.json())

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

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | ErrorBody | VmEnv]:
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
    body: VmEnv,
) -> Response[Any | ErrorBody | VmEnv]:
    """Set a VM's environment variables

     Replaces the variables given to every command started with `POST /v1/vms/{id}/exec` and to
    every PTY and SSH shell opened afterwards. A command's own `env` wins over the VM's. Running
    commands and shells keep what they had. An empty object removes them. Works on a hibernated VM
    without waking it. A fork gets its source's variables.

    taritd keeps the variables and adds them to each request; nothing is written into the guest.
    They are not secret: the guest sees them and this API returns them.

    Args:
        id (UUID):
        body (VmEnv):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ErrorBody | VmEnv]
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
    body: VmEnv,
) -> Any | ErrorBody | VmEnv | None:
    """Set a VM's environment variables

     Replaces the variables given to every command started with `POST /v1/vms/{id}/exec` and to
    every PTY and SSH shell opened afterwards. A command's own `env` wins over the VM's. Running
    commands and shells keep what they had. An empty object removes them. Works on a hibernated VM
    without waking it. A fork gets its source's variables.

    taritd keeps the variables and adds them to each request; nothing is written into the guest.
    They are not secret: the guest sees them and this API returns them.

    Args:
        id (UUID):
        body (VmEnv):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ErrorBody | VmEnv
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
    body: VmEnv,
) -> Response[Any | ErrorBody | VmEnv]:
    """Set a VM's environment variables

     Replaces the variables given to every command started with `POST /v1/vms/{id}/exec` and to
    every PTY and SSH shell opened afterwards. A command's own `env` wins over the VM's. Running
    commands and shells keep what they had. An empty object removes them. Works on a hibernated VM
    without waking it. A fork gets its source's variables.

    taritd keeps the variables and adds them to each request; nothing is written into the guest.
    They are not secret: the guest sees them and this API returns them.

    Args:
        id (UUID):
        body (VmEnv):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ErrorBody | VmEnv]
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
    body: VmEnv,
) -> Any | ErrorBody | VmEnv | None:
    """Set a VM's environment variables

     Replaces the variables given to every command started with `POST /v1/vms/{id}/exec` and to
    every PTY and SSH shell opened afterwards. A command's own `env` wins over the VM's. Running
    commands and shells keep what they had. An empty object removes them. Works on a hibernated VM
    without waking it. A fork gets its source's variables.

    taritd keeps the variables and adds them to each request; nothing is written into the guest.
    They are not secret: the guest sees them and this API returns them.

    Args:
        id (UUID):
        body (VmEnv):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ErrorBody | VmEnv
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
        )
    ).parsed
