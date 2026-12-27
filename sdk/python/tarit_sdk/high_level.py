from __future__ import annotations

import asyncio
import json
import math
import ssl
import threading
import time
from concurrent.futures import Future, wait
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Self, TypeVar
from urllib.parse import quote, urlencode, urlsplit, urlunsplit
from uuid import UUID, uuid4

import httpx
from websockets.asyncio.client import ClientConnection as AsyncWebSocketConnection
from websockets.asyncio.client import connect as async_websocket_connect
from websockets.exceptions import ConnectionClosed
from websockets.sync.client import ClientConnection as SyncWebSocketConnection
from websockets.sync.client import connect as sync_websocket_connect

from .api.default import delete_pty_session as delete_pty_session_api
from .api.default import execute_async as execute_async_api
from .api.default import fork_vm as fork_vm_api
from .api.default import get_execution as get_execution_api
from .client import AuthenticatedClient
from .models.create_pty_session_body import CreatePtySessionBody
from .models.create_pty_session_response_201 import CreatePtySessionResponse201
from .models.execute_request import ExecuteRequest
from .models.execution_record import ExecutionRecord
from .models.fork_vm_request import ForkVmRequest
from .models.fork_vm_response import ForkVmResponse
from .types import Response

T = TypeVar("T")
RETRYABLE_STATUS = {429, 502, 503, 504}
# A custom sync transport or DNS resolver can outlive the caller's deadline.
# Bound outstanding cleanup workers across clients, including timed-out calls.
_CLEANUP_SLOTS = threading.BoundedSemaphore(16)
TERMINAL_EXECUTION_STATUS = {"completed", "failed"}


class TaritApiError(Exception):
    """The server refused a request, or answered with something unusable."""

    # Not a frozen dataclass: contextlib and unittest assign `__traceback__` on the exceptions
    # that pass through them, and a frozen instance turns that into FrozenInstanceError.
    def __init__(self, operation: str, status_code: int, message: str, *, code: str | None = None) -> None:
        super().__init__(operation, status_code, message)
        self.operation = operation
        self.status_code = status_code
        self.message = message
        self.code = code
        """The server's machine-readable reason, such as ``no_warm_vm``. ``None`` if it gave none."""

    def __str__(self) -> str:
        return f"{self.operation} failed with HTTP {self.status_code}: {self.message}"

    def __eq__(self, other: object) -> bool:
        return type(other) is type(self) and other.args == self.args

    def __hash__(self) -> int:
        return hash(self.args)


class TaritDeadlineExceeded(TimeoutError):
    """Waiting stopped; known execution/child IDs allow later reconciliation."""

    def __init__(self, message: str, *, child_id: UUID | None = None, execution_id: UUID | None = None) -> None:
        self.child_id = child_id
        self.execution_id = execution_id
        if child_id is not None:
            message = f"{message}; fork may have completed as child {child_id}"
        if execution_id is not None:
            message = f"{message}; execution ID {execution_id}"
        super().__init__(message)


class TaritPtyClosed(ConnectionError):
    pass


class TaritPtyProtocolError(ValueError):
    pass


class TaritPtyConnectionError(ConnectionError):
    pass


@dataclass(frozen=True)
class PtyData:
    data: bytes


@dataclass(frozen=True)
class PtyExit:
    exit_code: int


PtyMessage = PtyData | PtyExit


def _error_message(content: bytes) -> str:
    try:
        body: object = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return content.decode("utf-8", errors="replace")[:1024] or "empty response"
    if isinstance(body, dict):
        value = body.get("error")
        if isinstance(value, str):
            return value[:1024]
    return json.dumps(body, separators=(",", ":"))[:1024]


def _error_code(content: bytes) -> str | None:
    try:
        body: object = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    code = body.get("code") if isinstance(body, dict) else None
    return code if isinstance(code, str) else None


def _parsed(response: Response[object], expected: type[T], operation: str) -> T:
    if isinstance(response.parsed, expected):
        return response.parsed
    raise TaritApiError(
        operation=operation,
        status_code=int(response.status_code),
        message=_error_message(response.content),
        code=_error_code(response.content),
    )


def _fork_result(client: AuthenticatedClient, response: httpx.Response, child_id: UUID) -> ForkVmResponse:
    try:
        return _parsed(fork_vm_api._build_response(client=client, response=response), ForkVmResponse, "fork VM")
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as error:
        # Existing callers can still catch the decoder's original exception.
        error.__dict__["child_id"] = child_id
        error.add_note(f"Fork may have completed as child {child_id}")
        raise


def _retry_delay(attempt: int) -> float:
    delays = (0.1, 0.2, 0.4, 0.8, 1.0)
    return delays[min(max(attempt, 0), len(delays) - 1)]


def _deadline(deadline_seconds: float) -> float:
    if not math.isfinite(deadline_seconds) or deadline_seconds <= 0:
        raise ValueError("deadline_seconds must be finite and greater than zero")
    return time.monotonic() + deadline_seconds


def _remaining(deadline: float, operation: str) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TaritDeadlineExceeded(f"{operation} exceeded its deadline")
    return remaining


def _validate_poll_interval(poll_interval: float) -> None:
    if not math.isfinite(poll_interval) or poll_interval < 0:
        raise ValueError("poll_interval must be finite and nonnegative")


def _request_timeout(timeout: httpx.Timeout, remaining: float) -> httpx.Timeout:
    # A per-request override avoids mutating the shared generated client.
    return httpx.Timeout(
        **{phase: remaining if value is None else min(value, remaining) for phase, value in timeout.as_dict().items()}
    )


def _validate_api_key(api_key: str) -> None:
    if not api_key:
        raise ValueError("api_key must not be empty")
    if "\r" in api_key or "\n" in api_key:
        raise ValueError("api_key must not contain CR or LF")


def _validate_pty_options(cols: int, rows: int, deadline_seconds: float, max_message_bytes: int) -> None:
    if not 1 <= cols <= 65_535 or not 1 <= rows <= 65_535:
        raise ValueError("PTY cols and rows must be between 1 and 65535")
    if not math.isfinite(deadline_seconds) or deadline_seconds <= 0:
        raise ValueError("PTY deadline_seconds must be greater than zero")
    if max_message_bytes <= 0:
        raise ValueError("PTY max_message_bytes must be greater than zero")


def _pty_request(cols: int, rows: int, shell: str | None) -> CreatePtySessionBody:
    if shell is None:
        return CreatePtySessionBody(cols=cols, rows=rows)
    return CreatePtySessionBody(cols=cols, rows=rows, shell=shell)


def _pty_session_from_response(response: httpx.Response) -> CreatePtySessionResponse201:
    if response.status_code != 201:
        raise TaritApiError(
            operation="create PTY session",
            status_code=response.status_code,
            message=_error_message(response.content),
            code=_error_code(response.content),
        )
    try:
        return CreatePtySessionResponse201.from_dict(response.json())
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
        raise TaritPtyProtocolError("create PTY session returned an invalid response") from error


def _pty_websocket_url(base_url: str, vm_id: UUID, pty_id: UUID, token: str) -> str:
    parts = urlsplit(base_url)
    if parts.scheme == "http":
        scheme = "ws"
    elif parts.scheme == "https":
        scheme = "wss"
    else:
        raise ValueError("base_url must use http or https")
    base_path = parts.path.rstrip("/")
    path = f"{base_path}/v1/vms/{quote(str(vm_id), safe='')}/pty/{quote(str(pty_id), safe='')}/connect"
    return urlunsplit((scheme, parts.netloc, path, urlencode({"token": token}), ""))


def _websocket_ssl_context(base_url: str, verify_ssl: bool) -> ssl.SSLContext | None:
    if urlsplit(base_url).scheme != "https" or verify_ssl:
        return None
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _parse_pty_message(message: str | bytes) -> PtyMessage:
    if isinstance(message, bytes):
        return PtyData(message)
    try:
        control = json.loads(message)
    except json.JSONDecodeError as error:
        raise TaritPtyProtocolError("PTY server sent malformed control JSON") from error
    if not isinstance(control, dict) or control.get("type") != "exit":
        raise TaritPtyProtocolError("PTY server sent an unknown control message")
    exit_code = control.get("exit_code")
    if not isinstance(exit_code, int) or isinstance(exit_code, bool) or not -(2**31) <= exit_code < 2**31:
        raise TaritPtyProtocolError("PTY server sent an invalid exit code")
    return PtyExit(exit_code)


class PtyConnection:
    """One authenticated PTY WebSocket plus its server-side session lease."""

    def __init__(
        self,
        client: TaritClient,
        vm_id: UUID,
        pty_id: UUID,
        websocket: SyncWebSocketConnection,
    ) -> None:
        self.vm_id = vm_id
        self.pty_id = pty_id
        self._client = client
        self._websocket = websocket
        self._closed = False

    def write(self, data: bytes | str) -> None:
        payload = data.encode() if isinstance(data, str) else data
        self._websocket.send(payload)

    def resize(self, cols: int, rows: int) -> None:
        _validate_pty_options(cols, rows, 1, 1)
        self._websocket.send(json.dumps({"type": "resize", "cols": cols, "rows": rows}, separators=(",", ":")))

    def read(self, *, timeout: float | None = 30.0) -> PtyMessage:
        try:
            return _parse_pty_message(self._websocket.recv(timeout=timeout))
        except TimeoutError as error:
            raise TaritDeadlineExceeded(f"PTY session {self.pty_id} read exceeded its deadline") from error
        except ConnectionClosed as error:
            raise TaritPtyClosed(f"PTY session {self.pty_id} closed before an exit frame") from error

    def close(self, *, delete_session: bool = True) -> None:
        if self._closed:
            return
        self._closed = True
        close_error: Exception | None = None
        try:
            self._websocket.close()
        except Exception as error:  # noqa: BLE001
            close_error = error
        try:
            if delete_session:
                self._client.delete_pty_session(self.vm_id, self.pty_id)
        finally:
            if close_error is not None:
                raise TaritPtyConnectionError("PTY WebSocket close failed") from close_error

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


class AsyncPtyConnection:
    """Asyncio variant of :class:`PtyConnection`."""

    def __init__(
        self,
        client: AsyncTaritClient,
        vm_id: UUID,
        pty_id: UUID,
        websocket: AsyncWebSocketConnection,
    ) -> None:
        self.vm_id = vm_id
        self.pty_id = pty_id
        self._client = client
        self._websocket = websocket
        self._closed = False

    async def write(self, data: bytes | str) -> None:
        payload = data.encode() if isinstance(data, str) else data
        await self._websocket.send(payload)

    async def resize(self, cols: int, rows: int) -> None:
        _validate_pty_options(cols, rows, 1, 1)
        await self._websocket.send(json.dumps({"type": "resize", "cols": cols, "rows": rows}, separators=(",", ":")))

    async def read(self, *, timeout: float | None = 30.0) -> PtyMessage:
        try:
            if timeout is None:
                message = await self._websocket.recv()
            else:
                message = await asyncio.wait_for(self._websocket.recv(), timeout)
            return _parse_pty_message(message)
        except TimeoutError as error:
            raise TaritDeadlineExceeded(f"PTY session {self.pty_id} read exceeded its deadline") from error
        except ConnectionClosed as error:
            raise TaritPtyClosed(f"PTY session {self.pty_id} closed before an exit frame") from error

    async def close(self, *, delete_session: bool = True) -> None:
        if self._closed:
            return
        self._closed = True
        close_error: Exception | None = None
        try:
            await self._websocket.close()
        except asyncio.CancelledError:
            if delete_session:
                with suppress(Exception):
                    await self._client.delete_pty_session(self.vm_id, self.pty_id)
            raise
        except Exception as error:  # noqa: BLE001
            close_error = error
        try:
            if delete_session:
                await self._client.delete_pty_session(self.vm_id, self.pty_id)
        finally:
            if close_error is not None:
                raise TaritPtyConnectionError("PTY WebSocket close failed") from close_error

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()


class TaritClient:
    """Deadline-bounded helpers over the generated synchronous client."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        request_timeout: float = 30.0,
        verify_ssl: bool = True,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        _validate_api_key(api_key)
        self._base_url = base_url.rstrip("/")
        self._verify_ssl = verify_ssl
        self.raw = AuthenticatedClient(
            base_url=self._base_url,
            token=api_key,
            prefix="",
            auth_header_name="X-API-Key",
            timeout=httpx.Timeout(request_timeout),
            verify_ssl=verify_ssl,
            raise_on_unexpected_status=False,
            httpx_args={"transport": transport} if transport is not None else {},
        )

    def close(self) -> None:
        client = self.raw.get_httpx_client()
        if not client.is_closed:
            client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def delete_pty_session(self, vm_id: UUID, pty_id: UUID, *, deadline_seconds: float = 5.0) -> None:
        """Delete a PTY lease; a lease that is already gone is not an error."""
        deadline = _deadline(deadline_seconds)
        operation = f"delete PTY session {pty_id}"
        client = self.raw.get_httpx_client()
        result: Future[None] = Future()

        def delete() -> None:
            try:
                timeout = _request_timeout(client.timeout, _remaining(deadline, operation))
                with client.stream(**delete_pty_session_api._get_kwargs(vm_id, pty_id), timeout=timeout) as response:
                    _remaining(deadline, operation)
                    if response.status_code not in {204, 404}:
                        body = bytearray()
                        for chunk in response.iter_bytes():
                            _remaining(deadline, operation)
                            body.extend(chunk[: 1024 - len(body)])
                            if len(body) == 1024:
                                break
                        raise TaritApiError(
                            "delete PTY session",
                            response.status_code,
                            _error_message(bytes(body)),
                            code=_error_code(bytes(body)),
                        )
                result.set_result(None)
            except BaseException as error:  # noqa: BLE001 - forward the worker failure to the caller
                result.set_exception(error)
            finally:
                _CLEANUP_SLOTS.release()

        if not _CLEANUP_SLOTS.acquire(timeout=_remaining(deadline, operation)):
            raise TaritDeadlineExceeded(f"{operation} exceeded its deadline")
        try:
            threading.Thread(target=delete, name="tarit-pty-cleanup", daemon=True).start()
        except BaseException:
            _CLEANUP_SLOTS.release()
            raise
        done, _ = wait([result], timeout=_remaining(deadline, operation))
        if not done:
            raise TaritDeadlineExceeded(f"{operation} exceeded its deadline")
        _remaining(deadline, operation)
        result.result()

    def open_pty(
        self,
        vm_id: UUID,
        *,
        cols: int = 80,
        rows: int = 24,
        shell: str | None = None,
        deadline_seconds: float = 30.0,
        max_message_bytes: int = 1024 * 1024,
    ) -> PtyConnection:
        """Activate a VM if needed, create a PTY lease, and attach its WebSocket."""
        _validate_pty_options(cols, rows, deadline_seconds, max_message_bytes)
        deadline = time.monotonic() + deadline_seconds
        try:
            response = self._request(
                deadline,
                f"open PTY for VM {vm_id}",
                check_response_deadline=False,
                method="POST",
                url=f"/v1/vms/{vm_id}/pty/sessions",
                json=_pty_request(cols, rows, shell).to_dict(),
            )
        except httpx.TimeoutException as error:
            raise TaritDeadlineExceeded(f"open PTY for VM {vm_id} exceeded its deadline") from error
        session = _pty_session_from_response(response)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            with suppress(Exception):
                self.delete_pty_session(vm_id, session.pty_id)
            raise TaritDeadlineExceeded(f"open PTY for VM {vm_id} exceeded its deadline")
        url = _pty_websocket_url(self._base_url, vm_id, session.pty_id, session.connect_token)
        try:
            websocket = sync_websocket_connect(
                url,
                open_timeout=remaining,
                close_timeout=min(remaining, 5.0),
                max_size=max_message_bytes,
                ssl=_websocket_ssl_context(self._base_url, self._verify_ssl),
            )
        except Exception as error:
            try:
                self.delete_pty_session(vm_id, session.pty_id)
            except Exception:  # noqa: BLE001,S110
                pass
            raise TaritPtyConnectionError("PTY WebSocket connection failed") from error
        return PtyConnection(self, vm_id, session.pty_id, websocket)

    def _request(
        self, deadline: float, operation: str, *, check_response_deadline: bool = True, **kwargs: Any
    ) -> httpx.Response:
        client = self.raw.get_httpx_client()
        timeout = _request_timeout(client.timeout, _remaining(deadline, operation))
        try:
            response = client.request(**kwargs, timeout=timeout)
        except httpx.TimeoutException:
            _remaining(deadline, operation)
            raise
        if check_response_deadline:
            _remaining(deadline, operation)
        return response

    def fork(
        self,
        vm_id: UUID,
        *,
        child_id: UUID | None = None,
        deadline_seconds: float = 30.0,
        accept_late_response: bool = True,
    ) -> ForkVmResponse:
        """Fork with one retry id, also exposed on TaritDeadlineExceeded.child_id."""
        deadline = _deadline(deadline_seconds)
        child_id = child_id or uuid4()
        operation = f"fork VM {vm_id}"
        attempt = 0
        try:
            while True:
                try:
                    response = self._request(
                        deadline,
                        operation,
                        check_response_deadline=not accept_late_response,
                        **fork_vm_api._get_kwargs(vm_id, body=ForkVmRequest(id=child_id)),
                    )
                except httpx.TransportError:
                    response = None
                if response is not None and response.status_code not in RETRYABLE_STATUS:
                    result = _fork_result(self.raw, response, child_id)
                    if not accept_late_response:
                        _remaining(deadline, operation)
                    return result
                time.sleep(min(_retry_delay(attempt), _remaining(deadline, operation)))
                attempt += 1
        except TaritDeadlineExceeded as error:
            raise TaritDeadlineExceeded(str(error), child_id=child_id) from error

    def execute(
        self,
        vm_id: UUID,
        command: str,
        *,
        timeout_ms: int = 30_000,
        deadline_seconds: float | None = None,
        poll_interval: float = 0.1,
    ) -> ExecutionRecord:
        """Submit and poll an execution within one deadline, including submission."""
        deadline = _deadline(max(timeout_ms / 1000 + 5, 5) if deadline_seconds is None else deadline_seconds)
        _validate_poll_interval(poll_interval)
        execution_id = None
        try:
            response = self._request(
                deadline,
                "execute command",
                # Decode an already received submission before rejecting a late
                # response, so its server-issued ID remains available to callers.
                check_response_deadline=False,
                **execute_async_api._get_kwargs(
                    body=ExecuteRequest(vm_id=vm_id, command=command, timeout_ms=timeout_ms)
                ),
            )
            record = _parsed(
                execute_async_api._build_response(client=self.raw, response=response),
                ExecutionRecord,
                "execute command",
            )
            execution_id = record.id
            _remaining(deadline, "execute command")
            return self._wait_execution(execution_id, deadline, poll_interval)
        except TaritDeadlineExceeded as error:
            message = "execute command exceeded its deadline"
            if execution_id is None:
                message += "; execution ID unavailable; submission may have been accepted"
            raise TaritDeadlineExceeded(message, execution_id=execution_id) from error

    def wait_execution(
        self,
        execution_id: UUID,
        *,
        deadline_seconds: float = 35.0,
        poll_interval: float = 0.1,
    ) -> ExecutionRecord:
        deadline = _deadline(deadline_seconds)
        _validate_poll_interval(poll_interval)
        return self._wait_execution(execution_id, deadline, poll_interval)

    def _wait_execution(self, execution_id: UUID, deadline: float, poll_interval: float) -> ExecutionRecord:
        operation = f"execution {execution_id}"
        attempt = 0
        try:
            while True:
                response = self._request(deadline, operation, **get_execution_api._get_kwargs(execution_id))
                if int(response.status_code) in RETRYABLE_STATUS:
                    time.sleep(min(max(poll_interval, _retry_delay(attempt)), _remaining(deadline, operation)))
                    attempt += 1
                    continue
                attempt = 0
                record = _parsed(
                    get_execution_api._build_response(client=self.raw, response=response),
                    ExecutionRecord,
                    "get execution",
                )
                _remaining(deadline, operation)
                if record.status in TERMINAL_EXECUTION_STATUS:
                    return record
                time.sleep(min(poll_interval, _remaining(deadline, operation)))
        except TaritDeadlineExceeded as error:
            raise TaritDeadlineExceeded(
                "waiting for execution exceeded its deadline", execution_id=execution_id
            ) from error


class AsyncTaritClient:
    """Deadline-bounded helpers over the generated asynchronous client."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        request_timeout: float = 30.0,
        verify_ssl: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        _validate_api_key(api_key)
        self._base_url = base_url.rstrip("/")
        self._verify_ssl = verify_ssl
        self.raw = AuthenticatedClient(
            base_url=self._base_url,
            token=api_key,
            prefix="",
            auth_header_name="X-API-Key",
            timeout=httpx.Timeout(request_timeout),
            verify_ssl=verify_ssl,
            raise_on_unexpected_status=False,
            httpx_args={"transport": transport} if transport is not None else {},
        )

    async def close(self) -> None:
        client = self.raw.get_async_httpx_client()
        if not client.is_closed:
            await client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()

    async def delete_pty_session(self, vm_id: UUID, pty_id: UUID, *, deadline_seconds: float = 5.0) -> None:
        """Delete a PTY lease; a lease that is already gone is not an error."""
        response = await self._request(
            _deadline(deadline_seconds),
            f"delete PTY session {pty_id}",
            **delete_pty_session_api._get_kwargs(vm_id, pty_id),
        )
        if int(response.status_code) not in {204, 404}:
            raise TaritApiError(
                operation="delete PTY session",
                status_code=int(response.status_code),
                message=_error_message(response.content),
                code=_error_code(response.content),
            )

    async def open_pty(
        self,
        vm_id: UUID,
        *,
        cols: int = 80,
        rows: int = 24,
        shell: str | None = None,
        deadline_seconds: float = 30.0,
        max_message_bytes: int = 1024 * 1024,
    ) -> AsyncPtyConnection:
        """Activate a VM if needed, create a PTY lease, and attach its WebSocket."""
        _validate_pty_options(cols, rows, deadline_seconds, max_message_bytes)
        deadline = time.monotonic() + deadline_seconds
        try:
            response = await self._request(
                deadline,
                f"open PTY for VM {vm_id}",
                check_response_deadline=False,
                method="POST",
                url=f"/v1/vms/{vm_id}/pty/sessions",
                json=_pty_request(cols, rows, shell).to_dict(),
            )
        except httpx.TimeoutException as error:
            raise TaritDeadlineExceeded(f"open PTY for VM {vm_id} exceeded its deadline") from error
        session = _pty_session_from_response(response)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            with suppress(Exception):
                await self.delete_pty_session(vm_id, session.pty_id)
            raise TaritDeadlineExceeded(f"open PTY for VM {vm_id} exceeded its deadline")
        url = _pty_websocket_url(self._base_url, vm_id, session.pty_id, session.connect_token)
        try:
            websocket = await async_websocket_connect(
                url,
                open_timeout=remaining,
                close_timeout=min(remaining, 5.0),
                max_size=max_message_bytes,
                ssl=_websocket_ssl_context(self._base_url, self._verify_ssl),
            )
        except asyncio.CancelledError:
            # The lease is known; release it without turning cancellation into an API error.
            with suppress(Exception):
                await self.delete_pty_session(vm_id, session.pty_id)
            raise
        except Exception as error:
            with suppress(Exception):
                await self.delete_pty_session(vm_id, session.pty_id)
            raise TaritPtyConnectionError("PTY WebSocket connection failed") from error
        return AsyncPtyConnection(self, vm_id, session.pty_id, websocket)

    async def _request(
        self, deadline: float, operation: str, *, check_response_deadline: bool = True, **kwargs: Any
    ) -> httpx.Response:
        client = self.raw.get_async_httpx_client()
        remaining = _remaining(deadline, operation)
        timeout = _request_timeout(client.timeout, remaining)
        try:
            async with asyncio.timeout(remaining):
                response = await client.request(**kwargs, timeout=timeout)
        except TimeoutError as error:
            raise TaritDeadlineExceeded(f"{operation} exceeded its deadline") from error
        except httpx.TimeoutException:
            _remaining(deadline, operation)
            raise
        if check_response_deadline:
            _remaining(deadline, operation)
        return response

    async def fork(
        self,
        vm_id: UUID,
        *,
        child_id: UUID | None = None,
        deadline_seconds: float = 30.0,
        accept_late_response: bool = True,
    ) -> ForkVmResponse:
        deadline = _deadline(deadline_seconds)
        child_id = child_id or uuid4()
        operation = f"fork VM {vm_id}"
        attempt = 0
        try:
            while True:
                try:
                    response = await self._request(
                        deadline,
                        operation,
                        check_response_deadline=not accept_late_response,
                        **fork_vm_api._get_kwargs(vm_id, body=ForkVmRequest(id=child_id)),
                    )
                except httpx.TransportError:
                    response = None
                if response is not None and response.status_code not in RETRYABLE_STATUS:
                    result = _fork_result(self.raw, response, child_id)
                    if not accept_late_response:
                        _remaining(deadline, operation)
                    return result
                await asyncio.sleep(min(_retry_delay(attempt), _remaining(deadline, operation)))
                attempt += 1
        except TaritDeadlineExceeded as error:
            raise TaritDeadlineExceeded(str(error), child_id=child_id) from error

    async def execute(
        self,
        vm_id: UUID,
        command: str,
        *,
        timeout_ms: int = 30_000,
        deadline_seconds: float | None = None,
        poll_interval: float = 0.1,
    ) -> ExecutionRecord:
        deadline = _deadline(max(timeout_ms / 1000 + 5, 5) if deadline_seconds is None else deadline_seconds)
        _validate_poll_interval(poll_interval)
        execution_id = None
        try:
            response = await self._request(
                deadline,
                "execute command",
                check_response_deadline=False,
                **execute_async_api._get_kwargs(
                    body=ExecuteRequest(vm_id=vm_id, command=command, timeout_ms=timeout_ms)
                ),
            )
            record = _parsed(
                execute_async_api._build_response(client=self.raw, response=response),
                ExecutionRecord,
                "execute command",
            )
            execution_id = record.id
            _remaining(deadline, "execute command")
            return await self._wait_execution(execution_id, deadline, poll_interval)
        except TaritDeadlineExceeded as error:
            message = "execute command exceeded its deadline"
            if execution_id is None:
                message += "; execution ID unavailable; submission may have been accepted"
            raise TaritDeadlineExceeded(message, execution_id=execution_id) from error

    async def wait_execution(
        self,
        execution_id: UUID,
        *,
        deadline_seconds: float = 35.0,
        poll_interval: float = 0.1,
    ) -> ExecutionRecord:
        deadline = _deadline(deadline_seconds)
        _validate_poll_interval(poll_interval)
        return await self._wait_execution(execution_id, deadline, poll_interval)

    async def _wait_execution(self, execution_id: UUID, deadline: float, poll_interval: float) -> ExecutionRecord:
        operation = f"execution {execution_id}"
        attempt = 0
        try:
            while True:
                response = await self._request(deadline, operation, **get_execution_api._get_kwargs(execution_id))
                if int(response.status_code) in RETRYABLE_STATUS:
                    await asyncio.sleep(min(max(poll_interval, _retry_delay(attempt)), _remaining(deadline, operation)))
                    attempt += 1
                    continue
                attempt = 0
                record = _parsed(
                    get_execution_api._build_response(client=self.raw, response=response),
                    ExecutionRecord,
                    "get execution",
                )
                _remaining(deadline, operation)
                if record.status in TERMINAL_EXECUTION_STATUS:
                    return record
                await asyncio.sleep(min(poll_interval, _remaining(deadline, operation)))
        except TaritDeadlineExceeded as error:
            raise TaritDeadlineExceeded(
                "waiting for execution exceeded its deadline", execution_id=execution_id
            ) from error
