from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from threading import Lock
from typing import TYPE_CHECKING, Any, TypeVar, cast

from ._device import _DeviceStore, _signup_response, _signup_selection, _time
from .errors import ClientError
from .session import _read_credentials
from .wire import read_record, read_string

if TYPE_CHECKING:
    from ._sync_http import Transport
    from .http import AsyncTransport

# Match server trimming without importing the server authentication core.
_EMAIL_WHITESPACE = (
    "\t\n\v\f\r \u00a0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000\ufeff"
)
_Output = TypeVar("_Output")
_Transport = TypeVar("_Transport")
_TARGET_OPERATIONS = {"auth.verify_email", "auth.send_verification_email"}
_SIGNUP_OPERATIONS = _TARGET_OPERATIONS | {"auth.signup", "auth.signin", "auth.logout"}


def _signup_transport(
    transport: _Transport, project: str, sdk_path: str | None = None
) -> _Transport:
    # SDKs generated before app scoping supplied only a project and a package path.
    return transport


def _sender(transport: object, operation: str) -> Callable[..., Any]:
    # Every bound operation except logout is public: an empty session store must send it.
    invoke = getattr(transport, "invoke")
    if operation == "auth.logout":
        return cast(Callable[..., Any], invoke)
    return cast(Callable[..., Any], getattr(transport, "invoke_public", invoke))


def _attempts(state: Mapping[str, object]) -> dict[str, dict[str, object]]:
    return cast(dict[str, dict[str, object]], state["attempts"])


def _prepare_device(
    store: _DeviceStore,
    operation: str,
    payload: Mapping[str, object],
) -> tuple[dict[str, object], dict[str, object], str]:
    state = store._snapshot()
    started = datetime.now(timezone.utc).isoformat()
    now = _time(started)
    result = dict(payload)
    attempts = _attempts(state)
    expired = tuple(
        key
        for key, attempt in attempts.items()
        if now - _time(cast(str, attempt["started_at"])) >= 86_400_000_000
    )
    if expired:
        for _ in range(3):
            if store._remove_attempts(
                expired,
                expected_generation=cast(int, state["generation"]),
                expected_auth_generation=cast(int, state["auth_generation"]),
            ):
                break
            state = store._snapshot()
            attempts = _attempts(state)
            expired = tuple(
                key
                for key, attempt in attempts.items()
                if now - _time(cast(str, attempt["started_at"])) >= 86_400_000_000
            )
            if not expired:
                break
        state = store._snapshot()
        attempts = _attempts(state)
    if (
        operation in _TARGET_OPERATIONS
        and "email" not in result
        and "attempt" not in result
    ):
        live = [
            attempt
            for attempt in store._signup_attempts(state).values()
            if now - _time(cast(str, attempt["started_at"])) < 86_400_000_000
        ]
        if (
            now < cast(int, state.get("signup_overflow_until", 0))
            or len(live) != 1
            or now < _time(cast(str, live[0]["started_at"]))
        ):
            raise ClientError("invalid_argument")
        result["attempt"] = live[0]["attempt"]
    if operation == "auth.logout" and state["session"] is None:
        store._transition(
            None,
            expected_generation=cast(int, state["generation"]),
            expected_auth_generation=cast(int, state["auth_generation"]),
            screens=None,
        )
    return result, state, started


def _complete_device(
    store: _DeviceStore,
    operation: str,
    payload: Mapping[str, object],
    response: object,
    state: Mapping[str, object],
    started: str,
) -> None:
    if operation == "auth.signup":
        record = read_record(response)
        attempt = read_string(record.get("attempt"))
        if record.get("accepted") is not True or not attempt:
            raise ClientError("internal")
        for _ in range(3):
            try:
                current = store._snapshot()
            except ClientError as error:
                if not store._location_ready or not store._recoverable(error):
                    raise
                current = dict(state)
            if current["auth_generation"] != state["auth_generation"]:
                return
            generation = cast(int, current["generation"])
            try:
                if store._save_attempt(
                    attempt,
                    {
                        "attempt": attempt,
                        "email": _normalize_email(payload.get("email")),
                        "started_at": started,
                        "sequence": generation + 1,
                    },
                    expected_generation=generation,
                    expected_auth_generation=cast(int, state["auth_generation"]),
                    allow_overflow=True,
                ):
                    return
            except ClientError as error:
                if store._location_ready and store._recoverable(error):
                    return
                raise


def _normalize_email(value: object) -> str:
    return read_string(value).strip(_EMAIL_WHITESPACE).lower()


def _decode_signup_response(
    operation: str,
    value: object,
    decode: Callable[[object], _Output],
    target: list[_Output],
) -> None:
    if operation == "auth.signup":
        raise ClientError("internal")
    target.append(decode(value))


class SignupBinding:
    """Bind required-verification requests to this client's pending signup."""

    def __init__(self) -> None:
        self._attempt: str | None = None
        self._email: str | None = None
        self._active_signups: dict[object, str] = {}
        self._lock = Lock()

    def _prepare(
        self, operation: str, payload: Mapping[str, object]
    ) -> tuple[dict[str, object], str | None, object | None]:
        result = dict(payload)
        target_operation = operation in {
            "auth.verify_email",
            "auth.send_verification_email",
        }
        if target_operation:
            if "email" in result and "attempt" in result:
                raise ClientError("invalid_argument")
        email: str | None = None
        signup: object | None = None
        with self._lock:
            if operation in {"auth.signup", "auth.signin"}:
                email = _normalize_email(result.get("email"))
                if operation == "auth.signup":
                    signup = object()
                    self._active_signups[signup] = email
            if target_operation:
                if (
                    "email" not in result
                    and "attempt" not in result
                    and self._attempt is not None
                ):
                    result["attempt"] = self._attempt
                if "email" not in result and "attempt" not in result:
                    raise ClientError("invalid_argument")
                if "email" in result:
                    email = _normalize_email(result["email"])
                elif result["attempt"] == self._attempt:
                    email = self._email
        return result, email, signup

    def _clear(self, email: str | None) -> None:
        with self._lock:
            if email is None or email == self._email:
                self._attempt = self._email = None
            self._active_signups = {
                request: pending_email
                for request, pending_email in self._active_signups.items()
                if email is not None and pending_email != email
            }

    def _accept(
        self, operation: str, response: object, email: str | None, signup: object | None
    ) -> None:
        if operation == "auth.signup":
            record = read_record(response)
            attempt = read_string(record.get("attempt"))
            if record.get("accepted") is not True or not attempt:
                raise ClientError("internal")
            with self._lock:
                if signup not in self._active_signups:
                    return
                self._attempt = attempt
                self._email = email
        elif operation in {"auth.verify_email", "auth.signin"}:
            _read_credentials(response)
            if email is not None:
                self._clear(email)
        elif operation == "auth.logout":
            read_string(read_record(response).get("status"))
            self._clear(None)

    def invoke(
        self,
        transport: "Transport",
        operation: str,
        payload: Mapping[str, object],
        decode: Callable[[object], _Output],
    ) -> _Output:
        """Invoke a synchronous SDK operation without changing its public result."""
        store = getattr(transport, "_store", None)
        if isinstance(store, _DeviceStore) and operation in _SIGNUP_OPERATIONS:
            request, state, started = _prepare_device(store, operation, payload)
            if (
                operation in _TARGET_OPERATIONS
                and "attempt" in request
                and "email" in request
            ):
                raise ClientError("invalid_argument")
            send = _sender(transport, operation)
            selection = (
                (store, cast(int, state["auth_generation"]))
                if operation in _TARGET_OPERATIONS
                and "attempt" in request
                and "attempt" not in payload
                else None
            )
            token = _signup_selection.set(selection)
            decoded: list[_Output] = []
            response_token = _signup_response.set(
                lambda value: _decode_signup_response(operation, value, decode, decoded)
            )
            try:
                response = send(operation, request)
            finally:
                _signup_response.reset(response_token)
                _signup_selection.reset(token)
            result = decoded[0] if decoded else decode(response)
            _complete_device(store, operation, request, response, state, started)
            return result
        prepared, email, signup = self._prepare(operation, payload)
        try:
            response = _sender(transport, operation)(operation, prepared)
            output = decode(response)
            self._accept(operation, response, email, signup)
            return output
        finally:
            with self._lock:
                self._active_signups.pop(signup, None)

    async def invoke_async(
        self,
        transport: "AsyncTransport",
        operation: str,
        payload: Mapping[str, object],
        decode: Callable[[object], _Output],
    ) -> _Output:
        """Invoke an asynchronous SDK operation using the same signup binding."""
        store = getattr(transport, "_store", None)
        if isinstance(store, _DeviceStore) and operation in _SIGNUP_OPERATIONS:
            request, state, started = await store._async_call(
                _prepare_device, store, operation, payload
            )
            if (
                operation in _TARGET_OPERATIONS
                and "attempt" in request
                and "email" in request
            ):
                raise ClientError("invalid_argument")
            send = _sender(transport, operation)
            selection = (
                (store, cast(int, state["auth_generation"]))
                if operation in _TARGET_OPERATIONS
                and "attempt" in request
                and "attempt" not in payload
                else None
            )
            token = _signup_selection.set(selection)
            decoded: list[_Output] = []
            response_token = _signup_response.set(
                lambda value: _decode_signup_response(operation, value, decode, decoded)
            )
            try:
                response = await send(operation, request)
            finally:
                _signup_response.reset(response_token)
                _signup_selection.reset(token)
            result = decoded[0] if decoded else decode(response)
            await store._async_call(
                _complete_device, store, operation, request, response, state, started
            )
            return result
        prepared, email, signup = self._prepare(operation, payload)
        try:
            response = await _sender(transport, operation)(operation, prepared)
            output = decode(response)
            self._accept(operation, response, email, signup)
            return output
        finally:
            with self._lock:
                self._active_signups.pop(signup, None)
