import asyncio
import functools
import time
from collections.abc import Callable, Mapping
from http.cookiejar import CookieJar
from typing import TYPE_CHECKING, ParamSpec, Protocol, Self, TypeVar, cast

from ._conformance import _HookError, _observer
from ._device import (
    _device_store,
    _DeviceStore,
    _persist_settings,
    _register_request,
    _RequestRegistration,
)
from ._http_common import (
    _HEADERS,
    _Body,
    _check_environment,
    _NoCookies,
    _operation,
    _response,
    _serialize,
    _timeout,
)
from ._offline import (
    ReadMetadata,
    _CacheTicket,
    _ReadCall,
)
from ._origin import canonical_origin
from ._request_logs import _request_logs
from ._request_state import _RequestState
from ._write_queue import _MEDIA_TYPE, _Delivery, _write_response, _WriteRejection
from .errors import ClientError, OperationError, _local_error
from .session import (
    _SESSION_ISSUERS,
    SessionCredentials,
    _Failure,
    _finish_auth,
    _logout_access_token,
    _read_credentials,
    _refresh_candidate,
    _SessionStore,
    _valid_token,
)

if TYPE_CHECKING:
    import httpx


_P = ParamSpec("_P")
_T = TypeVar("_T")


async def _session_io(
    store: _SessionStore, call: Callable[_P, _T], /, *args: _P.args, **kwargs: _P.kwargs
) -> _T:
    if isinstance(store, _DeviceStore):
        return await store._async_call(call, *args, **kwargs)
    return call(*args, **kwargs)


def _settle_store(store: _SessionStore, action: Callable[[], None]) -> None:
    if not isinstance(store, _DeviceStore):
        action()
    elif store._condition.acquire(blocking=False):
        try:
            action()
        finally:
            store._condition.release()
    else:
        asyncio.get_running_loop().run_in_executor(None, action)


async def _register_async_request(
    store: _SessionStore,
    device: _DeviceStore | None,
    offline: _ReadCall | None,
    public: bool,
    logout: bool,
    deadline: float,
) -> _RequestRegistration:
    sync_deadline = time.monotonic() + (deadline - asyncio.get_running_loop().time())
    if device is None:
        return _register_request(store, None, offline, public, logout, sync_deadline)

    registration = asyncio.create_task(
        device._async_call(
            _register_request, store, device, offline, public, logout, sync_deadline
        )
    )

    def release_abandoned(task: asyncio.Task[_RequestRegistration]) -> None:
        if not task.cancelled() and task.exception() is None:
            _settle_store(
                store, functools.partial(store._release, task.result().generation)
            )

    try:
        return await asyncio.shield(registration)
    except asyncio.CancelledError:
        registration.add_done_callback(release_abandoned)
        raise


def _check_deadline(deadline: float) -> None:
    if asyncio.get_running_loop().time() >= deadline:
        raise ClientError("deadline_exceeded")


class AsyncTransport(Protocol):
    """The shared async operation contract consumed by generated clients."""

    async def invoke(
        self, operation: str, payload: bytes | Mapping[str, object]
    ) -> object:
        """Invoke one operation and return its parsed JSON value."""
        ...


class AsyncHttpTransport:
    """An anonymous origin-bound transport owning the lifetime of its HTTP pool."""

    def __init__(
        self,
        origin: str,
        *,
        timeout: float = 30.0,
        persist: bool | Mapping[str, object] = True,
    ) -> None:
        _check_environment()
        self._origin = canonical_origin(origin)
        self._timeout = _timeout(timeout)
        self._persist = _persist_settings(persist)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._client: httpx.AsyncClient | None = None
        self._closed = False

    def _check_loop(self) -> None:
        _check_environment()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is None or (self._loop is not None and self._loop is not loop):
            raise _local_error("failed_precondition", "wrong_event_loop")
        self._loop = loop
        if self._closed:
            raise _local_error("failed_precondition", "transport_closed")

    def _http_client(self) -> "httpx.AsyncClient":
        self._check_loop()
        if self._client is None:
            import httpx

            self._client = httpx.AsyncClient(
                transport=httpx.AsyncHTTPTransport(
                    retries=0, verify=True, trust_env=False
                ),
                follow_redirects=False,
                trust_env=False,
                verify=True,
                timeout=self._timeout,
                cookies=CookieJar(policy=_NoCookies()),
                headers=_HEADERS,
            )
        return self._client

    async def __aenter__(self) -> Self:
        self._http_client()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._closed:
            return
        self._check_loop()
        self._closed = True
        if self._client is not None:
            await self._client.aclose()

    def _device_store(
        self, *, app: str, project: str, environment: str
    ) -> _DeviceStore:
        return _device_store(
            self._origin,
            app=app,
            project=project,
            environment=environment,
            persist=self._persist,
        )

    def with_bearer(self, token: str) -> AsyncTransport:
        if not _valid_token(token):
            raise _local_error("invalid_argument", "invalid_token")
        return _Authenticated(self, token=token)

    def with_session(self, store: _SessionStore) -> AsyncTransport:
        if not isinstance(store, _SessionStore):
            raise ClientError("failed_precondition")
        store._attach("async", self._origin)
        return _Authenticated(self, store=store)

    async def invoke(
        self, operation: str, payload: bytes | Mapping[str, object]
    ) -> object:
        return await self._invoke(operation, payload, None, None)

    async def invoke_public(
        self, operation: str, payload: bytes | Mapping[str, object]
    ) -> object:
        """Invoke an operation declared public by the generated SDK."""
        return await self._invoke(operation, payload, None, None, public=True)

    async def _invoke(
        self,
        operation: str,
        payload: bytes | Mapping[str, object],
        token: str | None,
        store: _SessionStore | None,
        *,
        public: bool = False,
        offline: _ReadCall | None = None,
        write: _Delivery | None = None,
    ) -> object:
        observation = _observer.get()
        if observation is not None:
            observation.notify("entered")
            await observation.aarrive("sdk-entered", {"entered": True})
        self._check_loop()
        deadline = asyncio.get_running_loop().time() + 3 * self._timeout
        _operation(operation)
        body = write.payload if write is not None else _serialize(payload)
        attempt = (
            self._attempt
            if write is None
            else functools.partial(self._attempt, write=write)
        )
        _check_deadline(deadline)
        snapshot: SessionCredentials | None = None
        generation = 0
        refresh_allowed = True
        device = store if isinstance(store, _DeviceStore) else None
        ticket: _CacheTicket | None = None
        logout = (
            device is not None
            and device._memory_record is None
            and operation == "auth.logout"
        )
        logout_failure: ClientError | None = None
        logout_refresh: SessionCredentials | None = None
        registered = False
        timed_out = False
        try:
            try:
                async with asyncio.timeout_at(deadline):
                    if store is not None:
                        registration = await _register_async_request(
                            store, device, offline, public, logout, deadline
                        )
                        registered = True
                        snapshot = registration.snapshot
                        generation = registration.generation
                        refresh_allowed = registration.refresh_allowed
                        ticket = registration.ticket
                        logout_refresh = registration.logout_refresh
                        logout_failure = registration.logout_failure
                        token = snapshot.access_token if snapshot is not None else None
                    if write is not None:
                        assert device is not None and snapshot is not None
                        current = await _session_io(
                            device, device._write_credentials, write.ticket
                        )
                        if write.access_expired(current):
                            if not refresh_allowed:
                                raise ClientError("unauthenticated")
                            await self._refresh(device, snapshot, generation)
                            refresh_allowed = False
                            current = await _session_io(
                                device, device._write_credentials, write.ticket
                            )
                            if write.access_expired(current):
                                raise ClientError("unauthenticated")
                        token = current.access_token
                    try:
                        result = await attempt(
                            operation,
                            body,
                            None if operation == "auth.refresh" else token,
                            deadline=deadline,
                        )
                    except OperationError as failure:
                        if (
                            store is None
                            or snapshot is None
                            or not refresh_allowed
                            or (
                                write is not None
                                and not isinstance(failure, _WriteRejection)
                            )
                            or not _refresh_candidate(operation, failure)
                        ):
                            raise
                        if write is not None:
                            assert isinstance(failure, _WriteRejection)
                            await _session_io(store, write.before_auth_refresh, failure)
                        if observation is not None:
                            await observation.aarrive(
                                "both-originals-rejected", {"httpStatus": 401}
                            )
                        if logout:
                            if logout_refresh is None:
                                raise
                            refreshed = await self._attempt(
                                "auth.refresh",
                                _serialize(
                                    {"refresh_token": logout_refresh.refresh_token}
                                ),
                                None,
                                credentials=True,
                                deadline=deadline,
                            )
                            retry_token = _logout_access_token(
                                logout_refresh, refreshed
                            )
                        else:
                            await self._refresh(store, snapshot, generation)

                            def latest_credentials() -> SessionCredentials | None:
                                with store._locked():
                                    return store._new_credentials(generation)

                            latest = await _session_io(store, latest_credentials)
                            if latest is None:
                                raise
                            retry_token = latest.access_token
                            if write is not None:
                                assert device is not None
                                latest = await _session_io(
                                    device, device._write_credentials, write.ticket
                                )
                                if write.access_expired(latest):
                                    raise ClientError("unauthenticated")
                                retry_token = latest.access_token
                        result = await attempt(
                            operation,
                            body,
                            retry_token,
                            deadline=deadline,
                        )
                    except ClientError as failure:
                        if (
                            offline is None
                            or not offline.allows_fallback(failure)
                            or device is None
                            or ticket is None
                        ):
                            raise
                        return await asyncio.to_thread(
                            device._cache_result,
                            ticket,
                            operation,
                            body,
                            offline,
                            from_cache=True,
                        )
                    if logout_failure is not None:
                        raise logout_failure
                    if store is not None and (
                        operation in _SESSION_ISSUERS or operation == "auth.logout"
                    ):
                        await _session_io(
                            store,
                            _finish_auth,
                            store,
                            operation,
                            result,
                            snapshot,
                            generation,
                            cleared=logout,
                            request=body,
                        )
                    if offline is not None:
                        if device is not None and ticket is not None:
                            return await asyncio.to_thread(
                                device._cache_result,
                                ticket,
                                operation,
                                body,
                                offline,
                                result=result,
                            )
                        return offline.decode(result, ReadMetadata())
                    return result
            except TimeoutError:
                timed_out = True
            except ClientError as remote_error:
                if logout_failure is not None and logout_failure is not remote_error:
                    raise logout_failure from remote_error
                raise
            if logout_failure is not None:
                raise logout_failure
        finally:
            if registered and store is not None:
                _settle_store(store, functools.partial(store._release, generation))
        if timed_out:
            raise ClientError("deadline_exceeded")
        raise AssertionError

    async def _refresh(
        self,
        store: _SessionStore,
        snapshot: SessionCredentials,
        generation: int,
    ) -> None:
        def needs_rotation() -> bool:
            with store._locked():
                if generation in store._flights or store._new_credentials(generation):
                    return False
                if not store._current(snapshot, generation):
                    return False
                if store._blocked_generation == generation:
                    raise ClientError("unauthenticated")
                return True

        flight = store._flights.get(generation)
        elected = False
        if flight is None:
            rotate = await _session_io(store, needs_rotation)
            # A concurrent caller may have elected a flight during device I/O.
            flight = store._flights.get(generation)
            if flight is None:
                if not rotate:
                    return
                flight = asyncio.create_task(
                    self._rotate(
                        store,
                        snapshot,
                        generation,
                        asyncio.get_running_loop().time() + self._timeout,
                    )
                )
                store._flights[generation] = flight
                flight.add_done_callback(
                    lambda task: _settle_store(
                        store, functools.partial(store._settled, generation, task)
                    )
                )
                elected = True
        observation = _observer.get()
        if observation is not None:
            observation.flight = flight
            if not elected and observation.flight_ref is not None and not flight.done():
                await observation.aarrive(
                    "refresh-joined", {"refreshRef": observation.flight_ref(flight)}
                )
        failure = await asyncio.shield(flight)
        if failure is not None:
            raise failure.error()

    async def _rotate(
        self,
        store: _SessionStore,
        snapshot: SessionCredentials,
        generation: int,
        deadline: float,
    ) -> _Failure | None:
        failure: _Failure | None = None
        credentials: SessionCredentials | None = None
        try:
            await _session_io(store, store._begin_refresh, snapshot, generation)
            value = await self._attempt(
                "auth.refresh",
                _serialize({"refresh_token": snapshot.refresh_token}),
                None,
                credentials=True,
                deadline=deadline,
            )
            credentials = cast(SessionCredentials, value)
        except ClientError as error:
            failure = _Failure.from_error(error)
        except _HookError:
            failure = _Failure("unavailable", retryable=True, hook_failed=True)
        loop = asyncio.get_running_loop()

        def apply() -> None:
            nonlocal failure, credentials
            with store._locked():
                if loop.time() >= deadline:
                    failure = _Failure(
                        "deadline_exceeded",
                        failure.status if failure is not None else None,
                        outcome_unknown=failure.outcome_unknown
                        if failure is not None
                        else False,
                        hook_failed=failure.hook_failed
                        if failure is not None
                        else False,
                    )
                    credentials = None
                store._apply_refresh(snapshot, generation, credentials, failure)

        await _session_io(store, apply)
        # Python 3.14's shield logs the inner exception after cancellation, so share the failure.
        return failure

    async def _attempt(
        self,
        operation: str,
        body: bytes,
        token: str | None,
        *,
        credentials: bool = False,
        write: _Delivery | None = None,
        deadline: float | None = None,
    ) -> object:
        now = asyncio.get_running_loop().time()
        deadline = min(
            deadline if deadline is not None else now + self._timeout,
            now + self._timeout,
        )
        observation = _observer.get()
        if observation is not None:
            deadline = min(deadline, observation.deadline)
        refresh = operation == "auth.refresh"
        state = _RequestState()
        with _request_logs():
            import httpx

            headers = {
                "Content-Type": _MEDIA_TYPE if write is not None else "application/json"
            }
            if write is not None:
                headers["Accept"] = _MEDIA_TYPE
            if token is not None:
                headers["Authorization"] = "Bearer " + token
            status: int | None = None
            failure: ClientError | None = None
            value: object = None
            try:
                async with asyncio.timeout_at(deadline):
                    _check_deadline(deadline)
                    client = self._http_client()
                    _check_deadline(deadline)
                    if write is not None:
                        await write.start_async()
                    async with client.stream(
                        "POST",
                        self._origin + "/" + operation,
                        content=body,
                        headers=headers,
                        extensions={
                            "trace": functools.partial(
                                observation.atrace, state, refresh=credentials
                            )
                            if observation is not None
                            else state.atrace
                        },
                    ) as response:
                        status = response.status_code
                        if observation is not None:
                            observation.notify("headers", response)
                            observation.record_headers(
                                status, response.headers.values()
                            )
                        if 300 <= status < 400:
                            if observation is not None:
                                observation.notify("redirect", response)
                            if not refresh:
                                state.finish()
                            raise _local_error("internal", "operation_failed", status)
                        data = await _read_body(response)
                        if observation is not None:
                            observation.record_body(data)
                        if not refresh:
                            state.finish()
                        _check_deadline(deadline)
                        value = (
                            _write_response(
                                data,
                                status,
                                response.headers.get("content-type", ""),
                                write.key,
                            )
                            if write is not None
                            else _response(data, status)
                        )
                        if refresh:
                            try:
                                decoded = _read_credentials(value)
                            except ClientError:
                                failure = ClientError("internal", status)
                            else:
                                if credentials:
                                    value = decoded
                        _check_deadline(deadline)
                    _check_deadline(deadline)
                    if refresh and failure is None:
                        state.finish()
            except (TimeoutError, httpx.TimeoutException) as error:
                if observation is not None:
                    observation.details.extend((type(error).__name__, str(error)))
                failure = ClientError("deadline_exceeded", status)
            except (httpx.HTTPError, OSError, RuntimeError) as error:
                if observation is not None:
                    observation.details.extend((type(error).__name__, str(error)))
                failure = ClientError("unavailable", status)
                failure._connection_lost = status is None and state.connection_lost
            except ClientError as error:
                if (
                    refresh
                    and isinstance(error, OperationError)
                    and error._valid_error_envelope
                    and error.status == 401
                ):
                    state.finish()
                failure = error
            if asyncio.get_running_loop().time() >= deadline:
                failure = ClientError("deadline_exceeded", status)
            if failure is not None:
                failure._outcome_unknown = state.outcome_unknown
                raise failure
            return value


class _Authenticated:
    def __init__(
        self,
        owner: AsyncHttpTransport,
        *,
        token: str | None = None,
        store: _SessionStore | None = None,
    ) -> None:
        self._owner = owner
        self._token = token
        self._store = store

    async def invoke(
        self, operation: str, payload: bytes | Mapping[str, object]
    ) -> object:
        return await self._owner._invoke(operation, payload, self._token, self._store)

    async def invoke_public(
        self, operation: str, payload: bytes | Mapping[str, object]
    ) -> object:
        return await self._owner._invoke(
            operation, payload, self._token, self._store, public=True
        )


async def _read_body(response: "httpx.Response") -> bytes:
    body = _Body(
        response.headers.get("content-encoding", "identity"), response.status_code
    )
    async for chunk in response.aiter_raw():
        body.feed(chunk)
    return body.finish()
