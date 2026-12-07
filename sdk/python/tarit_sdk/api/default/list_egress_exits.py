from http import HTTPStatus
from typing import Any, cast

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.egress_exit_list import EgressExitList
from ...types import Response


def _get_kwargs() -> dict[str, Any]:

    _kwargs: dict[str, Any] = {
        "method": "get",
        "url": "/v1/egress-exits",
    }

    return _kwargs


def _parse_response(*, client: AuthenticatedClient | Client, response: httpx.Response) -> Any | EgressExitList | None:
    if response.status_code == 200:
        response_200 = EgressExitList.from_dict(response.json())

        return response_200

    if response.status_code == 401:
        response_401 = cast(Any, None)
        return response_401

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | EgressExitList]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient | Client,
) -> Response[Any | EgressExitList]:
    """List the node's named egress exits

     The source addresses the operator gave this node (`TARIT_EGRESS_EXITS`). A VM on an exit sends
    its traffic from that address, so a third party can allowlist it. Empty when none are set.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | EgressExitList]
    """

    kwargs = _get_kwargs()

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient | Client,
) -> Any | EgressExitList | None:
    """List the node's named egress exits

     The source addresses the operator gave this node (`TARIT_EGRESS_EXITS`). A VM on an exit sends
    its traffic from that address, so a third party can allowlist it. Empty when none are set.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | EgressExitList
    """

    return sync_detailed(
        client=client,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient | Client,
) -> Response[Any | EgressExitList]:
    """List the node's named egress exits

     The source addresses the operator gave this node (`TARIT_EGRESS_EXITS`). A VM on an exit sends
    its traffic from that address, so a third party can allowlist it. Empty when none are set.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | EgressExitList]
    """

    kwargs = _get_kwargs()

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient | Client,
) -> Any | EgressExitList | None:
    """List the node's named egress exits

     The source addresses the operator gave this node (`TARIT_EGRESS_EXITS`). A VM on an exit sends
    its traffic from that address, so a third party can allowlist it. Empty when none are set.

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | EgressExitList
    """

    return (
        await asyncio_detailed(
            client=client,
        )
    ).parsed
