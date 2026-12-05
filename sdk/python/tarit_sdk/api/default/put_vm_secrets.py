from http import HTTPStatus
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.error_body import ErrorBody
from ...models.vm_secrets import VmSecrets
from ...types import Response


def _get_kwargs(
    id: UUID,
    *,
    body: VmSecrets,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "put",
        "url": "/v1/vms/{id}/secrets".format(
            id=quote(str(id), safe=""),
        ),
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Any | ErrorBody | VmSecrets | None:
    if response.status_code == 200:
        response_200 = VmSecrets.from_dict(response.json())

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
        response_409 = ErrorBody.from_dict(response.json())

        return response_409

    if response.status_code == 422:
        response_422 = ErrorBody.from_dict(response.json())

        return response_422

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[Any | ErrorBody | VmSecrets]:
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
    body: VmSecrets,
) -> Response[Any | ErrorBody | VmSecrets]:
    """Bind secrets to a VM

     Replaces the secrets the egress proxy adds to this VM's HTTPS requests. An empty list
    removes them. Needs orchestrator networking. The secrets must belong to the VM's tenant, and
    no two may share a host. A fork inherits its source's bindings.

    For a running VM this returns once the binding works: taritd listens on the VM's TAP host
    address, port 443, and writes the guest's `/etc/hosts` so the secrets' hosts resolve to it.
    It also adds the node's egress CA to the guest's CA bundles and to
    `/etc/tarit/egress-ca.pem`. Clients with their own CA list need it too, for example
    `NODE_EXTRA_CA_CERTS=/etc/tarit/egress-ca.pem` for Node.js or
    `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` for Python's `httpx`. A hibernated VM gets
    the same when it next runs.

    The proxy serves only the bound hosts, and only those the VM's egress policy names for HTTPS
    (`host`, `host:443` or `host:443/tcp`). On every request it checks the stored secret still lists
    the host, the VM is still bound to it, and the policy still allows it, so a rotation, unbinding
    or policy change applies to the next request (`403` otherwise). It checks that each request
    names the TLS connection's host, replaces any header of the secret's name with the secret, and
    sends the
    request to the real host, verified against public roots, at a public address outside the
    operator's denied ranges. It does not follow redirects and does not proxy protocol upgrades
    such as WebSocket. The secret's value is replaced in response headers and in uncompressed
    response bodies. A guest that ignores `/etc/hosts` reaches the host directly, without the
    secret, and only if its egress policy allows it.

    Args:
        id (UUID):
        body (VmSecrets):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ErrorBody | VmSecrets]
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
    body: VmSecrets,
) -> Any | ErrorBody | VmSecrets | None:
    """Bind secrets to a VM

     Replaces the secrets the egress proxy adds to this VM's HTTPS requests. An empty list
    removes them. Needs orchestrator networking. The secrets must belong to the VM's tenant, and
    no two may share a host. A fork inherits its source's bindings.

    For a running VM this returns once the binding works: taritd listens on the VM's TAP host
    address, port 443, and writes the guest's `/etc/hosts` so the secrets' hosts resolve to it.
    It also adds the node's egress CA to the guest's CA bundles and to
    `/etc/tarit/egress-ca.pem`. Clients with their own CA list need it too, for example
    `NODE_EXTRA_CA_CERTS=/etc/tarit/egress-ca.pem` for Node.js or
    `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` for Python's `httpx`. A hibernated VM gets
    the same when it next runs.

    The proxy serves only the bound hosts, and only those the VM's egress policy names for HTTPS
    (`host`, `host:443` or `host:443/tcp`). On every request it checks the stored secret still lists
    the host, the VM is still bound to it, and the policy still allows it, so a rotation, unbinding
    or policy change applies to the next request (`403` otherwise). It checks that each request
    names the TLS connection's host, replaces any header of the secret's name with the secret, and
    sends the
    request to the real host, verified against public roots, at a public address outside the
    operator's denied ranges. It does not follow redirects and does not proxy protocol upgrades
    such as WebSocket. The secret's value is replaced in response headers and in uncompressed
    response bodies. A guest that ignores `/etc/hosts` reaches the host directly, without the
    secret, and only if its egress policy allows it.

    Args:
        id (UUID):
        body (VmSecrets):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ErrorBody | VmSecrets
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
    body: VmSecrets,
) -> Response[Any | ErrorBody | VmSecrets]:
    """Bind secrets to a VM

     Replaces the secrets the egress proxy adds to this VM's HTTPS requests. An empty list
    removes them. Needs orchestrator networking. The secrets must belong to the VM's tenant, and
    no two may share a host. A fork inherits its source's bindings.

    For a running VM this returns once the binding works: taritd listens on the VM's TAP host
    address, port 443, and writes the guest's `/etc/hosts` so the secrets' hosts resolve to it.
    It also adds the node's egress CA to the guest's CA bundles and to
    `/etc/tarit/egress-ca.pem`. Clients with their own CA list need it too, for example
    `NODE_EXTRA_CA_CERTS=/etc/tarit/egress-ca.pem` for Node.js or
    `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` for Python's `httpx`. A hibernated VM gets
    the same when it next runs.

    The proxy serves only the bound hosts, and only those the VM's egress policy names for HTTPS
    (`host`, `host:443` or `host:443/tcp`). On every request it checks the stored secret still lists
    the host, the VM is still bound to it, and the policy still allows it, so a rotation, unbinding
    or policy change applies to the next request (`403` otherwise). It checks that each request
    names the TLS connection's host, replaces any header of the secret's name with the secret, and
    sends the
    request to the real host, verified against public roots, at a public address outside the
    operator's denied ranges. It does not follow redirects and does not proxy protocol upgrades
    such as WebSocket. The secret's value is replaced in response headers and in uncompressed
    response bodies. A guest that ignores `/etc/hosts` reaches the host directly, without the
    secret, and only if its egress policy allows it.

    Args:
        id (UUID):
        body (VmSecrets):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[Any | ErrorBody | VmSecrets]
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
    body: VmSecrets,
) -> Any | ErrorBody | VmSecrets | None:
    """Bind secrets to a VM

     Replaces the secrets the egress proxy adds to this VM's HTTPS requests. An empty list
    removes them. Needs orchestrator networking. The secrets must belong to the VM's tenant, and
    no two may share a host. A fork inherits its source's bindings.

    For a running VM this returns once the binding works: taritd listens on the VM's TAP host
    address, port 443, and writes the guest's `/etc/hosts` so the secrets' hosts resolve to it.
    It also adds the node's egress CA to the guest's CA bundles and to
    `/etc/tarit/egress-ca.pem`. Clients with their own CA list need it too, for example
    `NODE_EXTRA_CA_CERTS=/etc/tarit/egress-ca.pem` for Node.js or
    `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` for Python's `httpx`. A hibernated VM gets
    the same when it next runs.

    The proxy serves only the bound hosts, and only those the VM's egress policy names for HTTPS
    (`host`, `host:443` or `host:443/tcp`). On every request it checks the stored secret still lists
    the host, the VM is still bound to it, and the policy still allows it, so a rotation, unbinding
    or policy change applies to the next request (`403` otherwise). It checks that each request
    names the TLS connection's host, replaces any header of the secret's name with the secret, and
    sends the
    request to the real host, verified against public roots, at a public address outside the
    operator's denied ranges. It does not follow redirects and does not proxy protocol upgrades
    such as WebSocket. The secret's value is replaced in response headers and in uncompressed
    response bodies. A guest that ignores `/etc/hosts` reaches the host directly, without the
    secret, and only if its egress policy allows it.

    Args:
        id (UUID):
        body (VmSecrets):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Any | ErrorBody | VmSecrets
    """

    return (
        await asyncio_detailed(
            id=id,
            client=client,
            body=body,
        )
    ).parsed
