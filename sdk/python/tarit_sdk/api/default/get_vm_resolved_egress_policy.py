from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.resolved_egress_policy import ResolvedEgressPolicy
from ...types import Response


def _get_kwargs(
    id: UUID,
) -> dict[str, Any]:

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/v1/vms/{id}/egress-policy/resolved".format(
            id=quote(str(id), safe=""),
        ),
    }

    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | ResolvedEgressPolicy | None:
    if response.status_code == 200:
        response_200 = ResolvedEgressPolicy.from_dict(response.json())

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
) -> Response[Any | ResolvedEgressPolicy]:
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
) -> Response[Any | ResolvedEgressPolicy]:
    """Show what a VM's egress policy allows right now

     For each allowlist entry that names a host: the addresses it currently opens, when it last
    resolved, and the last lookup error if there was one. `applied` lists the address rules
    installed on the host for a running VM. Use it to find out why a connection from a VM is
    refused.

    The server resolves host names with the resolvers the guests are given (`TARIT_GUEST_DNS`),
    or the host's resolver when none are configured, every `refresh_interval_secs`. An address
    stays allowed for `hold_secs` after a lookup last returned it. A name never opens a private,
    loopback, link-local or other special-purpose address; allow those by CIDR. A name that does
    not resolve allows nothing.

    The guest resolves names on its own, so the policy must also let it reach its resolver
    (for example `1.1.1.1:53/udp`). A name served from a large rotating address pool can give
    the guest an address the server has not seen yet; that connection is refused until the next
    refresh. For such destinations allow the provider's published CIDRs.

    Args:
        id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ResolvedEgressPolicy]
    """

    kwargs = _get_kwargs(
        id=id,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Any | ResolvedEgressPolicy | None:
    """Show what a VM's egress policy allows right now

     For each allowlist entry that names a host: the addresses it currently opens, when it last
    resolved, and the last lookup error if there was one. `applied` lists the address rules
    installed on the host for a running VM. Use it to find out why a connection from a VM is
    refused.

    The server resolves host names with the resolvers the guests are given (`TARIT_GUEST_DNS`),
    or the host's resolver when none are configured, every `refresh_interval_secs`. An address
    stays allowed for `hold_secs` after a lookup last returned it. A name never opens a private,
    loopback, link-local or other special-purpose address; allow those by CIDR. A name that does
    not resolve allows nothing.

    The guest resolves names on its own, so the policy must also let it reach its resolver
    (for example `1.1.1.1:53/udp`). A name served from a large rotating address pool can give
    the guest an address the server has not seen yet; that connection is refused until the next
    refresh. For such destinations allow the provider's published CIDRs.

    Args:
        id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ResolvedEgressPolicy
    """

    return sync_detailed(
        id=id,
        client=client,
    ).parsed


async def asyncio_detailed(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Response[Any | ResolvedEgressPolicy]:
    """Show what a VM's egress policy allows right now

     For each allowlist entry that names a host: the addresses it currently opens, when it last
    resolved, and the last lookup error if there was one. `applied` lists the address rules
    installed on the host for a running VM. Use it to find out why a connection from a VM is
    refused.

    The server resolves host names with the resolvers the guests are given (`TARIT_GUEST_DNS`),
    or the host's resolver when none are configured, every `refresh_interval_secs`. An address
    stays allowed for `hold_secs` after a lookup last returned it. A name never opens a private,
    loopback, link-local or other special-purpose address; allow those by CIDR. A name that does
    not resolve allows nothing.

    The guest resolves names on its own, so the policy must also let it reach its resolver
    (for example `1.1.1.1:53/udp`). A name served from a large rotating address pool can give
    the guest an address the server has not seen yet; that connection is refused until the next
    refresh. For such destinations allow the provider's published CIDRs.

    Args:
        id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ResolvedEgressPolicy]
    """

    kwargs = _get_kwargs(
        id=id,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    id: UUID,
    *,
    client: AuthenticatedClient | Client,
) -> Any | ResolvedEgressPolicy | None:
    """Show what a VM's egress policy allows right now

     For each allowlist entry that names a host: the addresses it currently opens, when it last
    resolved, and the last lookup error if there was one. `applied` lists the address rules
    installed on the host for a running VM. Use it to find out why a connection from a VM is
    refused.

    The server resolves host names with the resolvers the guests are given (`TARIT_GUEST_DNS`),
    or the host's resolver when none are configured, every `refresh_interval_secs`. An address
    stays allowed for `hold_secs` after a lookup last returned it. A name never opens a private,
    loopback, link-local or other special-purpose address; allow those by CIDR. A name that does
    not resolve allows nothing.

    The guest resolves names on its own, so the policy must also let it reach its resolver
    (for example `1.1.1.1:53/udp`). A name served from a large rotating address pool can give
    the guest an address the server has not seen yet; that connection is refused until the next
    refresh. For such destinations allow the provider's published CIDRs.

    Args:
        id (UUID):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ResolvedEgressPolicy
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
        )
    ).parsed
