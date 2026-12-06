import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from chickinfry._host import (
    Storage,
    _bind_log,
    _HostPort,
    _HostRequest,
    _realtime_request,
    _request,
    _trusted_session,
)
from chickinfry.server import OperationError, Session, User


@pytest.mark.asyncio
async def test_generated_host_ports_require_request_context() -> None:
    _bind_log()("info", "Outside a request", None)

    with pytest.raises(OperationError) as session:
        _trusted_session()
    assert session.value.code == "operation_failed"

    with pytest.raises(OperationError) as storage:
        await Storage("files").get("missing")
    assert storage.value.code == "service_unavailable"

    with pytest.raises(RuntimeError, match="active database request"):
        _HostPort()


@pytest.mark.parametrize("authenticated_at", ["2026-11-29T10:00:00.000Z", None])
def test_verified_host_frame_exposes_authentication_time(
    authenticated_at: str | None,
) -> None:
    state = _HostRequest(None, 1, lambda _: None)
    state.auth_frame = json.dumps(
        {
            "auth": {
                "version": 1,
                "session": {
                    "id": "session",
                    "user": {"id": "person", "email": "person@example.test"},
                    "authenticatedAt": authenticated_at,
                },
            },
        }
    ).encode("utf-8")
    token = _request.set(state)
    try:
        assert _trusted_session() == Session(
            "session", User("person", "person@example.test"), authenticated_at
        )
    finally:
        _request.reset(token)


@pytest.mark.asyncio
async def test_realtime_decision_receives_authentication_time() -> None:
    timestamp = "2026-11-29T10:00:00.000Z"
    user = User("person", "person@example.test")
    metadata = json.dumps(
        {
            "session": {
                "id": "session",
                "user": {"id": user.id, "email": user.email},
                "authenticatedAt": timestamp,
            },
            "origin": None,
            "appOrigin": "https://app.example.test",
            "channel": "orders",
        }
    )

    async def authorize(
        _rid: int,
        _request: object,
        _context: object,
        callback: SimpleNamespace,
        _config: str | None,
    ) -> str:
        return str(await callback.call(metadata))

    host = SimpleNamespace(prepareRealtime=lambda _: None, realtimeAuthorize=authorize)
    modules = {
        "workers": SimpleNamespace(import_from_javascript=lambda _: host),
        "pyodide.ffi": SimpleNamespace(
            to_js=lambda value: value,
            create_proxy=lambda call: SimpleNamespace(call=call, destroy=lambda: None),
        ),
    }
    decide = AsyncMock(return_value=True)
    token = _request.set(_HostRequest(None, 1, lambda _: None))
    try:
        with patch("importlib.import_module", side_effect=modules.__getitem__):
            assert (
                await _realtime_request(
                    SimpleNamespace(
                        url="https://app.example.test/realtime.authorize",
                        js_object=object(),
                    ),
                    SimpleNamespace(props=SimpleNamespace(realtime=object())),
                    None,
                    "options",
                    "{}",
                    frozenset(),
                    decide,
                )
                == "true"
            )
    finally:
        _request.reset(token)
    decide.assert_awaited_once_with(
        "options",
        None,
        Session("session", user, timestamp),
        None,
        "https://app.example.test",
        "orders",
    )
