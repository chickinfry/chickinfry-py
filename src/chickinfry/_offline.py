"""Private generated SDK bridge for the native read cache."""

import errno
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from socket import gaierror
from typing import TYPE_CHECKING, Literal, TypeAlias, TypeVar, cast

from .errors import ClientError

if TYPE_CHECKING:
    from ._sync_http import Transport
    from .http import AsyncTransport

_Output = TypeVar("_Output")
_ReadFields: TypeAlias = Mapping[str, "Literal[True] | _ReadFields"]
_CacheTicket: TypeAlias = tuple[int, str, str]
_ConnectionErrnos = {
    errno.ECONNREFUSED,
    errno.ECONNRESET,
    errno.ENETDOWN,
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    errno.ETIMEDOUT,
}


@dataclass(frozen=True, slots=True)
class ReadMetadata:
    """Where a verified read result came from and when it was stored."""

    from_cache: bool = False
    pending: Literal[False] = False
    stored_at: str | None = None


@dataclass(frozen=True, slots=True)
class _ReadCall:
    decode: Callable[[object, ReadMetadata], object]
    fields: _ReadFields | None
    revision: str

    def allows_fallback(self, error: ClientError) -> bool:
        if not error._connection_lost:
            return False
        if self.fields is None:
            offline = ClientError("offline_unavailable", error.status)
            offline._outcome_unknown = error._outcome_unknown
            raise offline from None
        return True


def _connection_lost(error: BaseException) -> bool:
    if isinstance(error, gaierror) or (
        isinstance(error, OSError) and error.errno in _ConnectionErrnos
    ):
        return True
    if isinstance(error, BaseExceptionGroup):
        return bool(error.exceptions) and all(
            _connection_lost(cause) for cause in error.exceptions
        )
    cause = error.__cause__
    if cause is None and not error.__suppress_context__:
        cause = error.__context__
    return cause is not None and _connection_lost(cause)


class _OfflineStorageError(ClientError):
    def __init__(self, reason: str) -> None:
        super().__init__("offline_storage_error")
        self.reason = reason


def _offline_storage_error(error: ClientError) -> _OfflineStorageError:
    reason = {
        "resource_exhausted": "capacity",
        "data_loss": "corrupt",
        "failed_precondition": "permission",
    }.get(error.code, "unavailable")
    return _OfflineStorageError(reason)


def _cache_fields(value: object, fields: _ReadFields) -> object:
    if value is None:
        return None
    if isinstance(value, list):
        return [_cache_fields(item, fields) for item in value]
    if not isinstance(value, dict):
        raise ClientError("internal")
    return {
        name: value[name] if shape is True else _cache_fields(value[name], shape)
        for name, shape in fields.items()
        if name in value
    }


def invoke_offline(
    transport: "Transport",
    operation: str,
    payload: Mapping[str, object],
    decode: Callable[[object, ReadMetadata], _Output],
    *,
    fields: _ReadFields | None,
    revision: str = "",
    public: bool = False,
) -> _Output:
    from ._sync_http import HttpTransport, _Authenticated

    read = _ReadCall(decode, fields, revision)
    if isinstance(transport, _Authenticated):
        return cast(
            _Output,
            transport._owner._invoke(
                operation,
                payload,
                transport._token,
                transport._store,
                public=public,
                offline=read,
            ),
        )
    if isinstance(transport, HttpTransport):
        return cast(
            _Output,
            transport._invoke(
                operation, payload, None, None, public=public, offline=read
            ),
        )
    invoke = (
        getattr(transport, "invoke_public", transport.invoke)
        if public
        else transport.invoke
    )
    return decode(invoke(operation, payload), ReadMetadata())


async def invoke_offline_async(
    transport: "AsyncTransport",
    operation: str,
    payload: Mapping[str, object],
    decode: Callable[[object, ReadMetadata], _Output],
    *,
    fields: _ReadFields | None,
    revision: str = "",
    public: bool = False,
) -> _Output:
    from .http import AsyncHttpTransport, _Authenticated

    read = _ReadCall(decode, fields, revision)
    if isinstance(transport, _Authenticated):
        return cast(
            _Output,
            await transport._owner._invoke(
                operation,
                payload,
                transport._token,
                transport._store,
                public=public,
                offline=read,
            ),
        )
    if isinstance(transport, AsyncHttpTransport):
        return cast(
            _Output,
            await transport._invoke(
                operation, payload, None, None, public=public, offline=read
            ),
        )
    invoke = (
        getattr(transport, "invoke_public", transport.invoke)
        if public
        else transport.invoke
    )
    return decode(await invoke(operation, payload), ReadMetadata())
