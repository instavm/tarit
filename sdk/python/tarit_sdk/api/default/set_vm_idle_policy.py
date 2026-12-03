from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.idle_policy import IdlePolicy
from ...models.idle_policy_request import IdlePolicyRequest
from ...types import Response


def _get_kwargs(
    id: UUID,
    *,
    body: IdlePolicyRequest,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "put",
        "url": "/v1/vms/{id}/idle-policy".format(
            id=quote(str(id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | IdlePolicy | None:
    if response.status_code == 200:
        response_200 = IdlePolicy.from_dict(response.json())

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

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Response[Any | IdlePolicy]:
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
    body: IdlePolicyRequest,
) -> Response[Any | IdlePolicy]:
    """Set or clear a VM's idle timeout

     A VM with an idle timeout is hibernated once nothing has used it for that long, and is woken by
    the next exec, file, PTY, SSH or share request. Hibernation keeps the VM's memory and disk, so
    processes continue where they stopped.

    Use is what the API can see: a command or file transfer in progress, an open PTY or SSH
    connection, a share request or tunnel being proxied, and any request that reaches the VM. A
    process inside the guest with none of those open does not keep the VM awake; it is frozen with
    the VM and continues on wake. Setting the policy counts as use.

    Only the VM's own tenant can set it, admin keys included, as for hibernation.

    The timeout survives hibernation and is inherited by forks of the VM made on the same node.

    Args:
        id (UUID):
        body (IdlePolicyRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | IdlePolicy]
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
    body: IdlePolicyRequest,
) -> Any | IdlePolicy | None:
    """Set or clear a VM's idle timeout

     A VM with an idle timeout is hibernated once nothing has used it for that long, and is woken by
    the next exec, file, PTY, SSH or share request. Hibernation keeps the VM's memory and disk, so
    processes continue where they stopped.

    Use is what the API can see: a command or file transfer in progress, an open PTY or SSH
    connection, a share request or tunnel being proxied, and any request that reaches the VM. A
    process inside the guest with none of those open does not keep the VM awake; it is frozen with
    the VM and continues on wake. Setting the policy counts as use.

    Only the VM's own tenant can set it, admin keys included, as for hibernation.

    The timeout survives hibernation and is inherited by forks of the VM made on the same node.

    Args:
        id (UUID):
        body (IdlePolicyRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | IdlePolicy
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
    body: IdlePolicyRequest,
) -> Response[Any | IdlePolicy]:
    """Set or clear a VM's idle timeout

     A VM with an idle timeout is hibernated once nothing has used it for that long, and is woken by
    the next exec, file, PTY, SSH or share request. Hibernation keeps the VM's memory and disk, so
    processes continue where they stopped.

    Use is what the API can see: a command or file transfer in progress, an open PTY or SSH
    connection, a share request or tunnel being proxied, and any request that reaches the VM. A
    process inside the guest with none of those open does not keep the VM awake; it is frozen with
    the VM and continues on wake. Setting the policy counts as use.

    Only the VM's own tenant can set it, admin keys included, as for hibernation.

    The timeout survives hibernation and is inherited by forks of the VM made on the same node.

    Args:
        id (UUID):
        body (IdlePolicyRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | IdlePolicy]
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
    body: IdlePolicyRequest,
) -> Any | IdlePolicy | None:
    """Set or clear a VM's idle timeout

     A VM with an idle timeout is hibernated once nothing has used it for that long, and is woken by
    the next exec, file, PTY, SSH or share request. Hibernation keeps the VM's memory and disk, so
    processes continue where they stopped.

    Use is what the API can see: a command or file transfer in progress, an open PTY or SSH
    connection, a share request or tunnel being proxied, and any request that reaches the VM. A
    process inside the guest with none of those open does not keep the VM awake; it is frozen with
    the VM and continues on wake. Setting the policy counts as use.

    Only the VM's own tenant can set it, admin keys included, as for hibernation.

    The timeout survives hibernation and is inherited by forks of the VM made on the same node.

    Args:
        id (UUID):
        body (IdlePolicyRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | IdlePolicy
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
        )
    ).parsed
