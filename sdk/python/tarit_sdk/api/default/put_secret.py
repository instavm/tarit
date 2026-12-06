from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.error_body import ErrorBody
from ...models.put_secret_request import PutSecretRequest
from ...models.secret_info import SecretInfo
from ...types import Response


def _get_kwargs(
    name: str,
    *,
    body: PutSecretRequest,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "put",
        "url": "/v1/secrets/{name}".format(
            name=quote(str(name), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | ErrorBody | SecretInfo | None:
    if response.status_code == 200:
        response_200 = SecretInfo.from_dict(response.json())

        return response_200

    if response.status_code == 400:
        response_400 = ErrorBody.from_dict(response.json())

        return response_400

    if response.status_code == 401:
        response_401 = cast(Any, None)
        return response_401

    if response.status_code == 422:
        response_422 = ErrorBody.from_dict(response.json())

        return response_422

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | ErrorBody | SecretInfo]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    name: str,
    *,
    client: AuthenticatedClient | Client,
    body: PutSecretRequest,
) -> Response[Any | ErrorBody | SecretInfo]:
    """Store a secret for the egress proxy

     Stores or replaces a tenant secret and says where it may be sent. A VM bound to the secret
    (`PUT /v1/vms/{id}/secrets`, or `secrets` at create) sends HTTPS requests to the secret's hosts
    through the
    node's egress proxy, which adds the secret as the given header; the guest is never given it.
    The proxy asks the host for unencoded responses, refuses an encoded one (`502`), and
    replaces the secret's exact value in what it returns. A host that sends the value back in
    another form, such as base64, passes it to the guest: bind a secret only to hosts you trust
    not to echo it. A replacement takes effect on the next request.

    The value is encrypted with a key held outside the database (`TARIT_SECRETS_KEY_FILE`) and
    is never returned. Without that key this returns 422.

    Args:
        name (str):
        body (PutSecretRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ErrorBody | SecretInfo]
    """

    kwargs = _get_kwargs(
        name=name,
        body=body,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    name: str,
    *,
    client: AuthenticatedClient | Client,
    body: PutSecretRequest,
) -> Any | ErrorBody | SecretInfo | None:
    """Store a secret for the egress proxy

     Stores or replaces a tenant secret and says where it may be sent. A VM bound to the secret
    (`PUT /v1/vms/{id}/secrets`, or `secrets` at create) sends HTTPS requests to the secret's hosts
    through the
    node's egress proxy, which adds the secret as the given header; the guest is never given it.
    The proxy asks the host for unencoded responses, refuses an encoded one (`502`), and
    replaces the secret's exact value in what it returns. A host that sends the value back in
    another form, such as base64, passes it to the guest: bind a secret only to hosts you trust
    not to echo it. A replacement takes effect on the next request.

    The value is encrypted with a key held outside the database (`TARIT_SECRETS_KEY_FILE`) and
    is never returned. Without that key this returns 422.

    Args:
        name (str):
        body (PutSecretRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ErrorBody | SecretInfo
    """

    return sync_detailed(
        name=name,
        client=client,
        body=body,
    ).parsed


async def asyncio_detailed(
    name: str,
    *,
    client: AuthenticatedClient | Client,
    body: PutSecretRequest,
) -> Response[Any | ErrorBody | SecretInfo]:
    """Store a secret for the egress proxy

     Stores or replaces a tenant secret and says where it may be sent. A VM bound to the secret
    (`PUT /v1/vms/{id}/secrets`, or `secrets` at create) sends HTTPS requests to the secret's hosts
    through the
    node's egress proxy, which adds the secret as the given header; the guest is never given it.
    The proxy asks the host for unencoded responses, refuses an encoded one (`502`), and
    replaces the secret's exact value in what it returns. A host that sends the value back in
    another form, such as base64, passes it to the guest: bind a secret only to hosts you trust
    not to echo it. A replacement takes effect on the next request.

    The value is encrypted with a key held outside the database (`TARIT_SECRETS_KEY_FILE`) and
    is never returned. Without that key this returns 422.

    Args:
        name (str):
        body (PutSecretRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ErrorBody | SecretInfo]
    """

    kwargs = _get_kwargs(
        name=name,
        body=body,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    name: str,
    *,
    client: AuthenticatedClient | Client,
    body: PutSecretRequest,
) -> Any | ErrorBody | SecretInfo | None:
    """Store a secret for the egress proxy

     Stores or replaces a tenant secret and says where it may be sent. A VM bound to the secret
    (`PUT /v1/vms/{id}/secrets`, or `secrets` at create) sends HTTPS requests to the secret's hosts
    through the
    node's egress proxy, which adds the secret as the given header; the guest is never given it.
    The proxy asks the host for unencoded responses, refuses an encoded one (`502`), and
    replaces the secret's exact value in what it returns. A host that sends the value back in
    another form, such as base64, passes it to the guest: bind a secret only to hosts you trust
    not to echo it. A replacement takes effect on the next request.

    The value is encrypted with a key held outside the database (`TARIT_SECRETS_KEY_FILE`) and
    is never returned. Without that key this returns 422.

    Args:
        name (str):
        body (PutSecretRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ErrorBody | SecretInfo
    """

    return (
        await asyncio_detailed(
            name=name,
            client=client,
            body=body,
        )
    ).parsed
