"""Private native offline write bridge for generated clients."""

import json
import re
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from time import time_ns
from typing import TYPE_CHECKING, Literal, cast
from uuid import RFC_4122, UUID, uuid4

from ._http_common import _json_value, _operation, _response, _serialize
from ._offline import _CacheTicket
from .errors import ClientError, OperationError, _storage_error

if TYPE_CHECKING:
    from ._device import _DeviceStore
    from ._sync_http import Transport
    from .http import AsyncTransport
    from .session import SessionCredentials

_MEDIA_TYPE = "application/vnd.chickinfry.offline-write.v1+json"
_PERIOD = 7 * 86_400_000
_LIMIT = 16 << 20
_MAX_ATTEMPTS = (1 << 53) - 1
_REVISION = re.compile(r"[0-9a-f]{64}")
_ATTEMPT_ID = re.compile(r"[0-9a-f]{32}")
_USER_ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
_Verify = Callable[[str, str, object], object]
_Kind = Literal["pending", "applied", "rejected", "unknown", "expired"]


def _now() -> int:
    return time_ns() // 1_000_000


def _key(accepted_at: int) -> str:
    if not 0 <= accepted_at < 1 << 48:
        raise ClientError("failed_precondition")
    value = bytearray(uuid4().bytes)
    value[:6] = accepted_at.to_bytes(6, "big")
    value[6] = (value[6] & 0x0F) | 0x70
    return str(UUID(bytes=bytes(value)))


def _valid_operation(operation: str) -> None:
    _operation(operation)
    if operation.startswith("auth."):
        raise ClientError("invalid_argument")


@dataclass(frozen=True)
class _Receipt:
    key: str
    operation: str
    kind: _Kind = "pending"
    status: int | None = None
    code: str | None = None


@dataclass
class _Entry:
    key: str
    operation: str
    revision: str
    accepted_at: int
    body: str | None = field(repr=False)
    unconfirmed: bool = False
    attempts: int = 0
    kind: _Kind = "pending"
    status: int | None = None
    code: str | None = None

    @property
    def possibly_applied(self) -> bool:
        return self.unconfirmed or self.attempts > 0

    def payload(self, user_id: str) -> bytes:
        header = json.dumps(
            {"key": self.key, "userId": user_id, "revision": self.revision},
            separators=(",", ":"),
        )
        return _serialize(
            (header[:-1] + ',"input":' + cast(str, self.body) + "}").encode()
        )

    def receipt(self) -> _Receipt:
        return _Receipt(self.key, self.operation, self.kind, self.status, self.code)


def _decode(raw: bytes | None) -> tuple[int, list[_Entry]]:
    if raw is None:
        return 0, []
    try:
        value = _json_value(raw, unique_keys=True)
        if not isinstance(value, dict) or set(value) != {
            "version",
            "observed",
            "entries",
        }:
            raise ValueError
        if type(value["version"]) is not int:
            raise ValueError
        version = value["version"]
        if version not in {1, 2, 3}:
            raise _storage_error("unimplemented")
        observed = value["observed"]
        if (
            type(observed) is not int
            or not 0 <= observed < 1 << 48
            or not isinstance(value["entries"], list)
        ):
            raise ValueError
        entries: list[_Entry] = []
        keys: set[str] = set()
        accepted_at = 0
        for fields in value["entries"]:
            if not isinstance(fields, dict):
                raise ValueError
            if version == 1:
                attempts = fields.pop("attempts", 0)
                if (
                    type(attempts) is not int
                    or not 0 <= attempts <= _MAX_ATTEMPTS
                    or {"unconfirmed", "attempt_ids"} & fields.keys()
                ):
                    raise ValueError
                fields["unconfirmed"] = bool(attempts)
            elif version == 2:
                attempt_ids = fields.pop("attempt_ids", None)
                unconfirmed = fields.get("unconfirmed")
                if (
                    type(unconfirmed) is not bool
                    or "attempts" in fields
                    or not isinstance(attempt_ids, list)
                    or any(
                        not isinstance(attempt_id, str)
                        or not _ATTEMPT_ID.fullmatch(attempt_id)
                        for attempt_id in attempt_ids
                    )
                    or len(set(attempt_ids)) != len(attempt_ids)
                ):
                    raise ValueError
                fields["unconfirmed"] = unconfirmed or bool(attempt_ids)
            elif not {"unconfirmed", "attempts"} <= fields.keys():
                raise ValueError
            entry = _Entry(**fields)
            key = UUID(entry.key)
            _valid_operation(entry.operation)
            if (
                str(key) != entry.key
                or key.version != 7
                or key.variant != RFC_4122
                or entry.key in keys
                or not _REVISION.fullmatch(entry.revision)
                or type(entry.accepted_at) is not int
                or key.int >> 80 != entry.accepted_at
                or not accepted_at <= entry.accepted_at <= observed
                or type(entry.unconfirmed) is not bool
                or type(entry.attempts) is not int
                or not 0 <= entry.attempts <= _MAX_ATTEMPTS
                or entry.kind
                not in {"pending", "applied", "rejected", "unknown", "expired"}
                or (entry.body is None) != (entry.kind == "applied")
                or ((entry.status is None) != (entry.code is None))
                or (
                    entry.status is not None
                    and (
                        type(entry.status) is not int
                        or not 400 <= entry.status <= 599
                        or not re.fullmatch(r"[a-z_]{1,96}", cast(str, entry.code))
                        or entry.kind not in {"rejected", "unknown"}
                    )
                )
                or (entry.kind == "rejected" and entry.status is None)
            ):
                raise ValueError
            if entry.body is not None:
                _serialize(entry.body.encode("utf-8"))
            keys.add(entry.key)
            accepted_at = entry.accepted_at
            entries.append(entry)
        return observed, entries
    except ClientError as error:
        if error._storage_failure:
            raise
    except (ValueError, AttributeError, TypeError, RecursionError):
        pass
    raise _storage_error("data_loss")


class _WriteRejection(OperationError):
    def __init__(self, code: str, status: int, outcome: str) -> None:
        super().__init__(code, status)
        self.outcome = outcome


def _write_response(data: bytes, status: int, content_type: str, key: str) -> object:
    if content_type.split(";", 1)[0].strip().lower() == _MEDIA_TYPE:
        try:
            value = _json_value(data, unique_keys=True)
        except ClientError:
            raise ClientError("internal", status) from None
        if isinstance(value, dict) and value.get("key") == key:
            outcome, code = value.get("outcome"), value.get("error")
            if (
                status == 200
                and outcome == "committed"
                and set(value) == {"key", "outcome", "output"}
            ):
                if isinstance(value["output"], dict):
                    return value["output"]
            if (
                400 <= status <= 599
                and outcome in ("not_started", "rolled_back", "unknown")
                and set(value) == {"key", "outcome", "error"}
                and isinstance(code, str)
                and re.fullmatch(r"[a-z_]{1,96}", code)
            ):
                raise _WriteRejection(code, status, outcome)
        raise ClientError("internal", status)
    _response(data, status)
    raise ClientError("internal", status)


class _WriteWindowClosed(ClientError):
    def __init__(self, observed_at: int) -> None:
        super().__init__("failed_precondition")
        self.observed_at = observed_at


@dataclass(repr=False)
class _Delivery:
    operation: str
    payload: bytes
    key: str
    ticket: _CacheTicket
    accepted_at: int
    queue: "_WriteQueue"
    started: bool = False

    def check_age(self) -> int:
        now = _now()
        if not 0 <= now - self.accepted_at < _PERIOD:
            raise _WriteWindowClosed(now)
        return now

    def start(self) -> None:
        if self.started:
            self.check_age()
        else:
            self.queue._start(self)

    async def start_async(self) -> None:
        await self.queue._device._async_call(self.start)

    def before_auth_refresh(self, failure: _WriteRejection) -> None:
        self.queue._settle(self, failure, refreshing=True)
        self.started = False

    @staticmethod
    def access_expired(session: "SessionCredentials") -> bool:
        return datetime.fromisoformat(session.expires_at) <= datetime.now(timezone.utc)


class _WriteQueue:
    def __init__(self, device: "_DeviceStore", ticket: _CacheTicket) -> None:
        self._device = device
        self._ticket = ticket

    @contextmanager
    def _transaction(
        self, *, admitting: bool = False, settling_rejection: bool = False
    ) -> Iterator[tuple[int, list[_Entry], Callable[[int, list[_Entry]], None]]]:
        storage_limit = 2 * _LIMIT
        with self._device._write_transaction(
            self._ticket, storage_limit, settling_rejection=settling_rejection
        ) as (raw, write):
            observed, entries = _decode(raw)

            def commit(now: int, current: list[_Entry]) -> None:
                blob = json.dumps(
                    {
                        "version": 3,
                        "observed": now,
                        "entries": [asdict(entry) for entry in current],
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode()
                if len(blob) > (_LIMIT if admitting else storage_limit):
                    raise _storage_error("resource_exhausted")
                write(blob)

            yield observed, entries, commit

    def accept(
        self, operation: str, revision: str, payload: Mapping[str, object]
    ) -> str:
        _valid_operation(operation)
        if not _REVISION.fullmatch(revision):
            raise ClientError("invalid_argument")
        body = _serialize(payload).decode("utf-8")
        with self._transaction(admitting=True) as (observed, entries, commit):
            now = _now()
            if now < observed:
                raise ClientError("failed_precondition")
            entry = _Entry(_key(now), operation, revision, now, body)
            entry.payload(self._ticket[1])
            entries.append(entry)
            commit(now, entries)
            return entry.key

    async def accept_async(
        self, operation: str, revision: str, payload: Mapping[str, object]
    ) -> str:
        return await self._device._async_call(self.accept, operation, revision, payload)

    def results(self) -> tuple[_Receipt, ...]:
        with self._transaction() as (_, entries, _):
            return tuple(entry.receipt() for entry in entries)

    async def results_async(self) -> tuple[_Receipt, ...]:
        return await self._device._async_call(self.results)

    def _next(self) -> _Delivery | None:
        with self._transaction() as (observed, entries, commit):
            now = _now()
            if now < observed:
                raise ClientError("failed_precondition")
            expired = False
            for entry in entries:
                if entry.kind == "pending" and now - entry.accepted_at >= _PERIOD:
                    entry.kind = "unknown" if entry.possibly_applied else "expired"
                    expired = True
            first = next((entry for entry in entries if entry.kind != "applied"), None)
            if expired:
                commit(now, entries)
            if first is None or first.kind != "pending":
                return None
            return _Delivery(
                first.operation,
                first.payload(self._ticket[1]),
                first.key,
                self._ticket,
                first.accepted_at,
                self,
            )

    def _start(self, delivery: _Delivery) -> None:
        with self._transaction() as (observed, entries, commit):
            now = delivery.check_age()
            first = next((entry for entry in entries if entry.kind != "applied"), None)
            if (
                now < observed
                or first is None
                or first.key != delivery.key
                or first.kind != "pending"
            ):
                raise ClientError("failed_precondition")
            if first.attempts == _MAX_ATTEMPTS:
                raise _storage_error("resource_exhausted")
            first.attempts += 1
            # Persist possible execution before the request can leave this process.
            commit(now, entries)
            delivery.started = True

    def _settle(
        self,
        delivery: _Delivery,
        failure: ClientError | None,
        verify: _Verify | None = None,
        output: object = None,
        *,
        refreshing: bool = False,
    ) -> bool:
        started = delivery.started
        known_rejection = isinstance(failure, _WriteRejection) and failure.outcome in {
            "not_started",
            "rolled_back",
        }
        with self._transaction(settling_rejection=known_rejection and started) as (
            observed,
            entries,
            commit,
        ):
            if not started and not isinstance(failure, _WriteWindowClosed):
                return False
            entry = next(
                (entry for entry in entries if entry.key == delivery.key), None
            )
            if (
                entry is None
                or (started and entry.attempts == 0)
                or entry.kind not in {"pending", "unknown"}
            ):
                return False
            if failure is None:
                if entry.status is not None:
                    assert started
                    entry.attempts -= 1
                    entry.unconfirmed = True
                    commit(observed, entries)
                    delivery.started = False
                    return False
                assert verify is not None
                try:
                    verify(entry.operation, entry.revision, output)
                except ClientError as error:
                    failure = error
            if failure is None:
                entry.kind = "applied"
                entry.body = None
                entry.code = entry.status = None
                entry.attempts = 0
                entry.unconfirmed = False
            elif isinstance(failure, _WriteWindowClosed):
                if started:
                    entry.attempts -= 1
                if failure.observed_at - entry.accepted_at >= _PERIOD:
                    entry.kind = "unknown"
                    observed = max(observed, failure.observed_at)
            else:
                assert started
                entry.attempts -= 1
                network_failure = not isinstance(
                    failure, OperationError
                ) and failure.code in {
                    "unavailable",
                    "deadline_exceeded",
                }
                never_sent = (
                    network_failure
                    and failure._connection_lost
                    and not failure._outcome_unknown
                )
                if not (known_rejection or never_sent):
                    entry.unconfirmed = True
                auth_rejection = (
                    isinstance(failure, _WriteRejection)
                    and failure.status == 401
                    and failure.outcome == "not_started"
                )
                if not (network_failure or refreshing or auth_rejection):
                    entry.kind = "unknown"
                    if (
                        entry.status is None
                        and failure.status is not None
                        and 400 <= failure.status <= 599
                    ):
                        entry.status = failure.status
                        entry.code = (
                            failure.code
                            if re.fullmatch(r"[a-z_]{1,96}", failure.code)
                            else "operation_failed"
                        )
            if entry.kind == "unknown" and not entry.possibly_applied:
                entry.kind = "rejected" if entry.status is not None else "expired"
            commit(observed, entries)
            delivery.started = False
            return failure is None


def _write_device(transport: object) -> "_DeviceStore":
    from ._device import _DeviceStore
    from ._sync_http import _Authenticated as _SyncAuthenticated
    from .http import _Authenticated as _AsyncAuthenticated

    if not isinstance(
        transport, (_SyncAuthenticated, _AsyncAuthenticated)
    ) or not isinstance(transport._store, _DeviceStore):
        raise ClientError("unimplemented")
    return transport._store


def _queue_for_device(device: "_DeviceStore") -> _WriteQueue:
    ticket = device._write_ticket()
    if not _USER_ID.fullmatch(ticket[1]):
        raise ClientError("unauthenticated")
    return _WriteQueue(device, ticket)


def write_queue(transport: object) -> _WriteQueue:
    return _queue_for_device(_write_device(transport))


async def write_queue_async(transport: object) -> _WriteQueue:
    device = _write_device(transport)
    return await device._async_call(_queue_for_device, device)


def replay_writes(transport: "Transport", verify: _Verify) -> None:
    from ._sync_http import _Authenticated

    if not isinstance(transport, _Authenticated):
        raise ClientError("unimplemented")
    queue = write_queue(transport)
    while (delivery := queue._next()) is not None:
        failure: ClientError | None = None
        output: object = None
        try:
            output = transport._owner._invoke(
                delivery.operation,
                delivery.payload,
                None,
                transport._store,
                write=delivery,
            )
        except ClientError as error:
            if not isinstance(error, OperationError) and error.code in {
                "unauthenticated",
                "offline_storage_error",
            }:
                raise
            failure = error
        if not queue._settle(delivery, failure, verify, output):
            return


async def replay_writes_async(transport: "AsyncTransport", verify: _Verify) -> None:
    from .http import _Authenticated

    if not isinstance(transport, _Authenticated):
        raise ClientError("unimplemented")
    queue = await write_queue_async(transport)
    while (delivery := await queue._device._async_call(queue._next)) is not None:
        failure: ClientError | None = None
        output: object = None
        try:
            output = await transport._owner._invoke(
                delivery.operation,
                delivery.payload,
                None,
                transport._store,
                write=delivery,
            )
        except ClientError as error:
            if not isinstance(error, OperationError) and error.code in {
                "unauthenticated",
                "offline_storage_error",
            }:
                raise
            failure = error
        if not await queue._device._async_call(
            queue._settle,
            delivery,
            failure,
            verify,
            output,
        ):
            return
