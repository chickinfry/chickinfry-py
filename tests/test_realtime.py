import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from types import TracebackType
from typing import cast

import httpx
import pytest
from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from chickinfry import (
    AsyncHttpTransport,
    AsyncTransport,
    ClientError,
    MemoryStore,
    OperationError,
    SessionCredentials,
)
from chickinfry import realtime as realtime_module
from chickinfry.realtime import (
    RealtimeClient,
    RealtimeEvent,
    RealtimeGap,
    RealtimeSubscription,
    SubscribeOptions,
    _endpoint,
    _Probe,
    _probe,
)


def test_realtime_only_accepts_canonical_project_address() -> None:
    address = "wss://10000000-0000-4000-8000-000000000001.chickinfry.app/realtime"
    assert _endpoint(address) == address
    for bad in (
        address + "?ticket=other",
        address.replace("wss:", "ws:"),
        "ws://127.0.0.1/realtime",
    ):
        with pytest.raises(ClientError, match="server response"):
            _endpoint(bad)


async def test_realtime_rejects_invalid_channel_before_transport() -> None:
    class Transport:
        async def invoke(self, operation: str, payload: object) -> object:
            raise AssertionError("invalid input must not acquire a ticket")

    for name in ("", "bad\nchannel", "\ud800", "é" * 65):
        with pytest.raises(ClientError) as failure:
            await RealtimeClient(Transport()).subscribe(name)
        assert failure.value.code == "invalid_argument"


async def test_realtime_does_not_refresh_a_blocked_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:1"
    credentials = SessionCredentials(
        access_token="a" * 43,
        refresh_token="b" * 43,
        expires_at="2020-01-01T00:00:00Z",
        refresh_expires_at="2020-01-02T00:00:00Z",
        user_id="user",
        session_id="session",
    )
    store = MemoryStore(origin, credentials)
    store._blocked_generation = store._generation
    rotations = 0

    async def rotate(*args: object, **kwargs: object) -> None:
        nonlocal rotations
        rotations += 1

    async def attempt(*args: object, **kwargs: object) -> object:
        await asyncio.Future[None]()
        raise AssertionError("the pending ticket request should have been canceled")

    owner = AsyncHttpTransport(origin)
    monkeypatch.setattr(owner, "_rotate", rotate)
    monkeypatch.setattr(owner, "_attempt", attempt)
    async with owner:
        with pytest.raises(ClientError) as failure:
            await asyncio.wait_for(
                RealtimeClient(owner.with_session(store)).subscribe("orders"), 2
            )
        assert failure.value.code == "unauthenticated"
        assert rotations == 0


async def test_realtime_backoff_resets_only_after_a_matching_ready() -> None:
    import json
    import time
    from collections.abc import Awaitable, Callable

    from websockets.asyncio.server import ServerConnection, serve

    from chickinfry.realtime import _Probe, _probe

    arrivals: list[float] = []

    async def peer(socket: ServerConnection) -> None:
        arrivals.append(time.monotonic())
        index = len(arrivals) - 1
        json.loads(await socket.recv())
        if index == 3:
            await socket.wait_closed()
            return
        ready = {"type": "ready", "channel": "orders", "cursor": ""}
        await socket.send(json.dumps(ready))
        confirmation = json.loads(await socket.recv())["confirmation"]
        if index != 1:
            await socket.send(json.dumps({**ready, "confirmation": confirmation}))
            await asyncio.sleep(0.05)

    async with serve(peer, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        class Transport:
            async def invoke(self, operation: str, payload: object) -> object:
                return {"ticket": "10000000-0000-4000-8000-000000000001"}

        async def dispatch(
            message: str, receive: Callable[[], Awaitable[None]]
        ) -> None:
            await receive()

        marker = _probe.set(
            _Probe(
                lambda _: f"ws://127.0.0.1:{port}",
                lambda _: None,
                lambda _: None,
                dispatch,
            )
        )
        try:
            subscription = await RealtimeClient(Transport()).subscribe("orders")
        finally:
            _probe.reset(marker)
        try:
            while len(arrivals) < 4:
                await asyncio.sleep(0.02)
        finally:
            await subscription.unsubscribe()
    gaps = [later - earlier for earlier, later in zip(arrivals, arrivals[1:])]
    # A provisional ready (no matching confirmation) must keep growing the delay;
    # only the confirmed ready on the third socket brings it back to 0.5s (else 2s).
    assert gaps[1] >= 0.95 and gaps[2] < 1.5, gaps


_TICKET = "10000000-0000-4000-8000-000000000001"
_CHANNEL = "orders"
_CURSOR_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
_CURSOR_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
_CURSOR_C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
_LIMIT = 5.0
_SETTLE = 0.2
_LONG = 0.7

_Handler = Callable[[RealtimeEvent], Awaitable[None]]


def _no_metrics() -> dict[str, int]:
    return {}


async def _answer(peer: "_Peer", frame: dict[str, object]) -> None:
    if frame.get("type") == "subscribe":
        await peer.send({"type": "ready", "cursor": frame.get("cursor", "")})
    elif frame.get("type") == "confirm" and peer.index not in peer.hub.holds:
        await peer.confirm()


def _gap_on_subscribe(index: int) -> "_Script":
    async def script(peer: _Peer, frame: dict[str, object]) -> None:
        if peer.index == index and frame.get("type") == "subscribe":
            await peer.gap(_CURSOR_A)
            return
        await _answer(peer, frame)

    return script


def _error_on_subscribe(code: str) -> "_Script":
    async def script(peer: _Peer, frame: dict[str, object]) -> None:
        if frame.get("type") == "subscribe":
            await peer.send({"type": "error", "error": code})

    return script


async def _close_only(peer: "_Peer", frame: dict[str, object]) -> None:
    if frame.get("type") == "subscribe":
        await peer.close()


class _Peer:
    def __init__(self, hub: "_Hub", socket: ServerConnection) -> None:
        self.index = len(hub.peers)
        self.hub = hub
        self.socket = socket
        self.frames: list[dict[str, object]] = []
        self.closed = False

    async def send(self, frame: dict[str, object], channel: str = _CHANNEL) -> None:
        await self.socket.send(json.dumps({"channel": channel, **frame}))

    async def event(self, cursor: str, previous: str = "") -> None:
        await self.send(
            {"type": "event", "cursor": cursor, "previous": previous, "payload": cursor}
        )

    async def gap(self, cursor: str) -> None:
        await self.send({"type": "gap", "cursor": cursor})

    def frame(self, kind: str) -> dict[str, object] | None:
        for frame in reversed(self.frames):
            if frame.get("type") == kind:
                return frame
        return None

    async def confirm(self) -> None:
        subscribe, confirm = self.frame("subscribe"), self.frame("confirm")
        assert subscribe is not None and confirm is not None
        await self.send(
            {"type": "ready", "cursor": "", "confirmation": confirm["confirmation"]}
        )

    async def close(self) -> None:
        await self.socket.close()


_Script = Callable[[_Peer, dict[str, object]], Awaitable[None]]


class _Hub:
    """The ticket issuer and the scripted socket server behind a subscription."""

    def __init__(self, script: _Script | None = None) -> None:
        self.peers: list[_Peer] = []
        self.points: list[str] = []
        self.metrics: Callable[[], dict[str, int]] = _no_metrics
        self.tickets = 0
        self.failures: dict[int, OperationError] = {}
        self.gate: asyncio.Event | None = None
        self.holds: set[int] = set()
        self.script: _Script = script or _answer
        self.address = ""
        self._server: Server | None = None

    def inspect(self, metrics: Callable[[], dict[str, int]]) -> None:
        self.metrics = metrics

    async def __aenter__(self) -> "_Hub":
        self._server = await serve(self._accept, "127.0.0.1", 0)
        port = self._server.sockets[0].getsockname()[1]
        self.address = f"ws://127.0.0.1:{port}"
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    async def invoke(self, operation: str, payload: object) -> object:
        assert operation == "realtime.ticket"
        self.tickets += 1
        if self.gate is not None:
            await self.gate.wait()
        failure = self.failures.get(self.tickets)
        if failure is not None:
            raise failure
        return {"ticket": _TICKET}

    async def _accept(self, socket: ServerConnection) -> None:
        peer = _Peer(self, socket)
        self.peers.append(peer)
        try:
            async for raw in socket:
                frame = cast(dict[str, object], json.loads(raw))
                peer.frames.append(frame)
                await self.script(peer, frame)
        except ConnectionClosed:
            pass
        finally:
            peer.closed = True


_Dispatch = Callable[[str, Callable[[], Awaitable[None]]], Awaitable[None]]


async def _dispatch(message: str, receive: Callable[[], Awaitable[None]]) -> None:
    await receive()


async def _open(
    hub: _Hub,
    on_gap: Callable[[RealtimeGap], Awaitable[None]] | None = None,
    dispatch: _Dispatch = _dispatch,
    *,
    transport: AsyncTransport | None = None,
) -> RealtimeSubscription:
    marker = _probe.set(
        _Probe(lambda _: hub.address, hub.points.append, hub.inspect, dispatch)
    )
    try:
        return await RealtimeClient(hub if transport is None else transport).subscribe(
            _CHANNEL, SubscribeOptions(on_gap=on_gap)
        )
    finally:
        _probe.reset(marker)


async def _until(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(_LIMIT):
        while not condition():
            await asyncio.sleep(0.01)


async def _subscribed(hub: _Hub, index: int) -> dict[str, object]:
    await _until(
        lambda: (
            index < len(hub.peers) and hub.peers[index].frame("subscribe") is not None
        )
    )
    return cast(dict[str, object], hub.peers[index].frame("subscribe"))


def _appending(sink: list[object], hold: asyncio.Event | None = None) -> _Handler:
    async def handler(event: RealtimeEvent) -> None:
        sink.append(event.payload)
        if hold is not None:
            await hold.wait()

    return handler


def _drain(subscription: RealtimeSubscription, handler: _Handler) -> asyncio.Task[None]:
    async def consume(events: AsyncIterator[RealtimeEvent]) -> None:
        async for event in events:
            await handler(event)

    return asyncio.create_task(consume(aiter(subscription.events)))


async def _failure(task: asyncio.Task[None]) -> ClientError:
    with pytest.raises(ClientError) as failure:
        await asyncio.wait_for(task, _LIMIT)
    return failure.value


async def _close(
    subscription: RealtimeSubscription, *tasks: asyncio.Task[None]
) -> None:
    await subscription.unsubscribe()
    await asyncio.gather(*tasks, return_exceptions=True)


async def test_realtime_delivers_in_order_and_resumes_after_a_failed_ticket() -> None:
    delivered: list[tuple[str, object]] = []

    async def handler(event: RealtimeEvent) -> None:
        delivered.append((event.channel, event.payload))

    async with _Hub() as hub:
        subscription = await _open(hub)
        consumer = _drain(subscription, handler)
        try:
            await hub.peers[0].event(_CURSOR_A)
            await _until(lambda: len(delivered) == 1)
            hub.failures[2] = OperationError("realtime_unavailable", 503)
            await hub.peers[0].close()
            resumed = await _subscribed(hub, 1)
            assert (resumed["cursor"], hub.tickets) == (_CURSOR_A, 3)
            await hub.peers[1].event(_CURSOR_B, _CURSOR_A)
            await _until(lambda: len(delivered) == 2)
            assert delivered == [(_CHANNEL, _CURSOR_A), (_CHANNEL, _CURSOR_B)]
        finally:
            await _close(subscription, consumer)


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("unauthorized_channel", "permission_denied"),
        ("too_many_channels", "resource_exhausted"),
    ],
)
async def test_realtime_socket_error_before_ready_maps_the_public_code(
    code: str, expected: str
) -> None:
    async with _Hub(_error_on_subscribe(code)) as hub:
        with pytest.raises(ClientError) as failure:
            await _open(hub)
        assert (failure.value.code, failure.value.status) == (expected, None)
        await _until(lambda: hub.peers[0].closed)


@pytest.mark.parametrize(
    ("code", "expected"),
    [("unauthorized_channel", "permission_denied"), ("already_subscribed", "internal")],
)
async def test_realtime_socket_error_after_ready_ends_once_without_http_status(
    code: str, expected: str
) -> None:
    async with _Hub() as hub:
        subscription = await _open(hub)
        consumer = _drain(subscription, _appending([]))
        try:
            await hub.peers[0].send({"type": "error", "error": code})
            error = await _failure(consumer)
            assert (error.code, error.status) == (expected, None)
            # Longer than the reconnect backoff: a socket error is final.
            await asyncio.sleep(_LONG)
            assert hub.tickets == 1
        finally:
            await _close(subscription, consumer)


@pytest.mark.parametrize(
    "frame",
    [
        {"type": "event", "cursor": _CURSOR_A, "previous": "", "payload": 1},
        {"type": "error", "error": "unauthorized_channel"},
    ],
)
async def test_realtime_rejects_frames_that_belong_to_another_channel(
    frame: dict[str, object],
) -> None:
    async with _Hub() as hub:
        subscription = await _open(hub)
        consumer = _drain(subscription, _appending([]))
        try:
            await hub.peers[0].send(frame, channel="other")
            error = await _failure(consumer)
            assert (error.code, error.status) == ("internal", None)
        finally:
            await _close(subscription, consumer)


async def test_realtime_failed_gap_callback_ends_as_unknown_and_keeps_the_cause() -> (
    None
):
    cause = RuntimeError("customer-value-must-stay-private")

    async def on_gap(gap: RealtimeGap) -> None:
        raise cause

    async with _Hub() as hub:
        subscription = await _open(hub, on_gap)
        consumer = _drain(subscription, _appending([]))
        try:
            await hub.peers[0].gap(_CURSOR_A)
            error = await _failure(consumer)
            assert (error.code, error.status) == ("unknown", None)
            assert error.__cause__ is cause
            assert "customer-value-must-stay-private" not in str(error)
        finally:
            await _close(subscription, consumer)


async def test_realtime_events_are_consumed_by_one_reader() -> None:
    async with _Hub() as hub:
        subscription = await _open(hub)
        delivered: list[object] = []
        consumer = _drain(subscription, _appending(delivered))
        try:
            with pytest.raises(ClientError) as failure:
                aiter(subscription.events)
            assert failure.value.code == "failed_precondition"
            await hub.peers[0].event(_CURSOR_A)
            await _until(lambda: delivered == [_CURSOR_A])
            assert len(hub.peers) == 1
        finally:
            await _close(subscription, consumer)


@pytest.mark.parametrize("phase", ["first-connection", "reconnect"])
async def test_realtime_gap_without_a_callback_ends_with_data_loss(phase: str) -> None:
    async with _Hub() as hub:
        if phase == "first-connection":
            hub.script = _gap_on_subscribe(0)
            with pytest.raises(ClientError) as failure:
                await _open(hub)
            assert (failure.value.code, failure.value.status) == ("data_loss", None)
            await _until(lambda: hub.peers[0].closed)
            return
        subscription = await _open(hub)
        consumer = _drain(subscription, _appending([]))
        try:
            hub.script = _gap_on_subscribe(1)
            await hub.peers[0].close()
            error = await _failure(consumer)
            assert (error.code, error.status) == ("data_loss", None)
        finally:
            await _close(subscription, consumer)


async def test_realtime_route_expiry_ends_once_and_discards_held_frames() -> None:
    origin = "http://127.0.0.1:1"
    store = MemoryStore(
        origin,
        SessionCredentials(
            access_token="a" * 43,
            refresh_token="b" * 43,
            expires_at="2099-01-01T00:00:00Z",
            refresh_expires_at="2099-01-02T00:00:00Z",
            user_id="user",
            session_id="session",
        ),
    )
    requests = 0
    held: dict[str, Callable[[], Awaitable[None]]] = {}
    holding = False

    def ticket(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        assert (request.method, request.url.path) == ("POST", "/realtime.ticket")
        requests += 1
        if requests == 1:
            body = json.dumps({"ticket": _TICKET}).encode()
            return httpx.Response(200, stream=httpx.ByteStream(body))
        return httpx.Response(
            409, stream=httpx.ByteStream(b'{"error":"realtime_route_expired"}')
        )

    async def dispatch(message: str, receive: Callable[[], Awaitable[None]]) -> None:
        kind = json.loads(message)["type"]
        if holding and kind in ("ready", "event") and kind not in held:
            held[kind] = receive
            return
        await receive()

    owner = AsyncHttpTransport(origin)
    owner._client = httpx.AsyncClient(transport=httpx.MockTransport(ticket))
    async with owner, _Hub() as hub:
        subscription = await _open(
            hub, dispatch=dispatch, transport=owner.with_session(store)
        )
        try:
            events = aiter(subscription.events)
            renewal = subscription._renewal
            assert renewal is not None and not renewal.done()
            assert hub.metrics()["activeRenewalWatchers"] == 1

            first = hub.peers[0]
            holding = True
            await first.send({"type": "ready", "cursor": ""})
            await first.event(_CURSOR_A)
            await _until(lambda: len(held) == 2)
            assert hub.points.count("discarded") == 0
            await first.close()

            with pytest.raises(OperationError) as failure:
                await asyncio.wait_for(anext(events), _LIMIT)
            assert (failure.value.code, failure.value.status) == (
                "realtime_route_expired",
                409,
            )
            assert renewal.cancelled()
            assert hub.metrics()["activeRenewalWatchers"] == 0

            for receive in held.values():
                await receive()
            assert hub.points.count("discarded") == 2
            with pytest.raises(StopAsyncIteration):
                await asyncio.wait_for(anext(events), _LIMIT)
            await asyncio.sleep(_LONG)
            assert (requests, len(hub.peers)) == (2, 1)
        finally:
            await subscription.unsubscribe()


async def test_realtime_forbidden_first_ticket_ends_with_the_operation_error() -> None:
    async with _Hub() as hub:
        denied = OperationError("origin_denied", 403)
        hub.failures[1] = denied
        with pytest.raises(ClientError) as failure:
            await _open(hub)
        assert failure.value is denied
        assert hub.peers == []


async def test_realtime_gap_waits_for_the_awaited_event_and_a_fresh_confirmation() -> (
    None
):
    delivered: list[object] = []
    applied: list[str] = []
    event_done, gap_done = asyncio.Event(), asyncio.Event()

    async def on_gap(gap: RealtimeGap) -> None:
        applied.append("gap")
        await gap_done.wait()

    async with _Hub() as hub:
        hub.holds.add(1)
        subscription = await _open(hub, on_gap)
        consumer = _drain(subscription, _appending(delivered, event_done))
        try:
            await hub.peers[0].event(_CURSOR_A)
            await _until(lambda: delivered == [_CURSOR_A])
            await hub.peers[0].gap(_CURSOR_B)
            await _until(lambda: hub.points == ["gap"])
            assert applied == []
            event_done.set()
            await _until(lambda: applied == ["gap"])
            gap_done.set()
            replay = await _subscribed(hub, 1)
            assert replay["cursor"] == _CURSOR_B
            # The replayed socket stays unprepared until its confirmation is answered.
            await hub.peers[1].event(_CURSOR_C, _CURSOR_B)
            await asyncio.sleep(_SETTLE)
            assert delivered == [_CURSOR_A]
            await hub.peers[1].confirm()
            await _until(lambda: delivered == [_CURSOR_A, _CURSOR_C])
            assert hub.points == ["gap", "recovered"]
        finally:
            event_done.set()
            gap_done.set()
            await _close(subscription, consumer)


async def test_realtime_reconnects_while_the_gap_callback_runs_without_repeating_it() -> (
    None
):
    delivered: list[object] = []
    hold = asyncio.Event()
    calls = 0

    async def on_gap(gap: RealtimeGap) -> None:
        nonlocal calls
        calls += 1
        await hold.wait()

    async with _Hub() as hub:
        subscription = await _open(hub, on_gap)
        consumer = _drain(subscription, _appending(delivered))
        try:
            await hub.peers[0].gap(_CURSOR_A)
            await _until(lambda: calls == 1)
            await hub.peers[0].close()
            replay = await _subscribed(hub, 1)
            assert replay["cursor"] == _CURSOR_A
            assert delivered == []
            hold.set()
            await _until(lambda: hub.peers[1].closed)
            await _until(lambda: "recovered" in hub.points)
            await hub.peers[2].event(_CURSOR_B, _CURSOR_A)
            await _until(lambda: delivered == [_CURSOR_B])
            assert calls == 1
        finally:
            hold.set()
            await _close(subscription, consumer)


async def test_realtime_gap_callbacks_run_serially_and_only_the_latest_recovery_resumes() -> (
    None
):
    delivered: list[object] = []
    holds = [asyncio.Event(), asyncio.Event()]
    state = {"calls": 0, "active": 0, "overlap": 0}

    async def on_gap(gap: RealtimeGap) -> None:
        state["calls"] += 1
        state["active"] += 1
        state["overlap"] = max(state["overlap"], state["active"])
        await holds[state["calls"] - 1].wait()
        state["active"] -= 1

    async with _Hub() as hub:
        subscription = await _open(hub, on_gap)
        consumer = _drain(subscription, _appending(delivered))
        try:
            await hub.peers[0].gap(_CURSOR_A)
            await _until(lambda: state["calls"] == 1)
            await hub.peers[0].gap(_CURSOR_B)
            await _until(lambda: hub.points.count("gap") == 2)
            assert state["calls"] == 1
            holds[0].set()
            await _until(lambda: state["calls"] == 2)
            # The superseded completion closed nothing, so no socket was reopened.
            assert len(hub.peers) == 1
            holds[1].set()
            replay = await _subscribed(hub, 1)
            assert replay["cursor"] == _CURSOR_B
            await hub.peers[1].event(_CURSOR_C, _CURSOR_B)
            await _until(lambda: delivered == [_CURSOR_C])
            assert (state["calls"], state["overlap"]) == (2, 1)
        finally:
            for hold in holds:
                hold.set()
            await _close(subscription, consumer)


@pytest.mark.parametrize("ending", ["unsubscribe", "authorization", "cancel"])
async def test_realtime_gap_callback_finishing_after_the_subscription_ends_is_discarded(
    ending: str,
) -> None:
    hold = asyncio.Event()
    state = {"calls": 0, "finished": 0}

    async def on_gap(gap: RealtimeGap) -> None:
        state["calls"] += 1
        await hold.wait()
        state["finished"] += 1

    async with _Hub() as hub:
        subscription = await _open(hub, on_gap)
        consumer = _drain(subscription, _appending([]))
        try:
            await hub.peers[0].gap(_CURSOR_A)
            await _until(lambda: state["calls"] == 1)
            if ending == "unsubscribe":
                await subscription.unsubscribe()
                await asyncio.wait_for(consumer, _LIMIT)
            elif ending == "cancel":
                consumer.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await consumer
            else:
                await hub.peers[0].send(
                    {"type": "error", "error": "unauthorized_channel"}
                )
                assert (await _failure(consumer)).code == "permission_denied"
            sockets = len(hub.peers)
            hold.set()
            await _until(lambda: state["finished"] == 1)
            await asyncio.sleep(_LONG)
            assert (len(hub.peers), state["calls"]) == (sockets, 1)
        finally:
            hold.set()
            await _close(subscription, consumer)


async def test_realtime_frames_from_a_replaced_connection_are_discarded() -> None:
    delivered: list[object] = []
    held: dict[str, Callable[[], Awaitable[None]]] = {}
    holding = False

    async def dispatch(message: str, receive: Callable[[], Awaitable[None]]) -> None:
        kind = json.loads(message)["type"]
        if holding and kind in ("ready", "event") and kind not in held:
            held[kind] = receive
            return
        await receive()

    async with _Hub() as hub:
        subscription = await _open(hub, dispatch=dispatch)
        consumer = _drain(subscription, _appending(delivered))
        try:
            first = hub.peers[0]
            await first.event(_CURSOR_A)
            await _until(lambda: delivered == [_CURSOR_A])
            # Undispatched frames keep the socket identity they arrived on.
            holding = True
            await first.send({"type": "ready", "cursor": _CURSOR_A})
            await first.send(
                {
                    "type": "event",
                    "cursor": _CURSOR_B,
                    "previous": _CURSOR_A,
                    "payload": "stale",
                }
            )
            await _until(lambda: len(held) == 2)
            assert delivered == [_CURSOR_A]
            await first.close()
            replay = await _subscribed(hub, 1)
            assert replay["cursor"] == _CURSOR_A
            for receive in held.values():
                await receive()
            assert hub.points.count("discarded") == 2
            await hub.peers[1].event(_CURSOR_B, _CURSOR_A)
            await _until(lambda: delivered == [_CURSOR_A, _CURSOR_B])
        finally:
            await _close(subscription, consumer)


async def test_realtime_repeated_closes_end_with_deadline_exceeded_within_the_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(realtime_module, "_BUDGET", 2)
    async with _Hub() as hub:
        subscription = await _open(hub)
        consumer = _drain(subscription, _appending([]))
        try:
            hub.script = _close_only
            await hub.peers[0].close()
            error = await _failure(consumer)
            assert (error.code, error.status) == ("deadline_exceeded", None)
            metrics = hub.metrics()
            assert metrics["budgetResets"] == 0
            assert metrics["reprepareBudgetMs"] == 2000
            assert metrics["connectionsStarted"] >= 2
            assert (metrics["activeRenewalWatchers"], metrics["pendingReads"]) == (
                0,
                0,
            )
        finally:
            await _close(subscription, consumer)


async def test_realtime_cancellation_while_waiting_for_a_ticket_opens_no_socket() -> (
    None
):
    async with _Hub() as hub:
        hub.gate = asyncio.Event()
        subscribing = asyncio.create_task(_open(hub))
        try:
            await _until(lambda: hub.tickets == 1)
            assert not subscribing.done()
            subscribing.cancel()
            with pytest.raises(asyncio.CancelledError):
                await subscribing
            hub.gate.set()
            await asyncio.sleep(_SETTLE)
            assert (hub.peers, hub.tickets) == ([], 1)
        finally:
            hub.gate.set()
            if not subscribing.done():
                subscribing.cancel()
            await asyncio.gather(subscribing, return_exceptions=True)


async def test_realtime_canceling_a_pending_read_closes_the_subscription(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = "http://127.0.0.1:1"
    store = MemoryStore(
        origin,
        SessionCredentials(
            access_token="a" * 43,
            refresh_token="b" * 43,
            expires_at="2099-01-01T00:00:00Z",
            refresh_expires_at="2099-01-02T00:00:00Z",
            user_id="user",
            session_id="session",
        ),
    )
    delivered: list[object] = []
    async with AsyncHttpTransport(origin) as owner, _Hub() as hub:
        transport = owner.with_session(store)
        monkeypatch.setattr(transport, "invoke", hub.invoke)
        subscription = await _open(hub, transport=transport)
        consumer = _drain(subscription, _appending(delivered))
        try:
            await _until(lambda: hub.metrics()["pendingReads"] == 1)
            renewal = subscription._renewal
            assert renewal is not None and not renewal.done()
            assert hub.metrics()["activeRenewalWatchers"] == 1

            consumer.cancel()
            with pytest.raises(asyncio.CancelledError):
                await consumer
            metrics = hub.metrics()
            assert (metrics["pendingReads"], metrics["activeRenewalWatchers"]) == (0, 0)
            assert renewal.cancelled()

            peer = hub.peers[0]
            await _until(lambda: peer.closed)
            with pytest.raises(ConnectionClosed):
                await peer.event(_CURSOR_C)
            assert delivered == []
        finally:
            await _close(subscription, consumer)


async def test_realtime_unsubscribe_finishes_during_a_pending_ticket() -> None:
    async with _Hub() as hub:
        subscription = await _open(hub)
        consumer = _drain(subscription, _appending([]))
        hub.gate = asyncio.Event()
        try:
            await hub.peers[0].close()
            await _until(lambda: hub.tickets == 2)
            await asyncio.wait_for(subscription.unsubscribe(), _SETTLE)
            hub.gate.set()
            await asyncio.sleep(_SETTLE)
            assert len(hub.peers) == 1
            await asyncio.wait_for(consumer, _LIMIT)
        finally:
            hub.gate.set()
            await _close(subscription, consumer)


async def test_realtime_queue_overflow_becomes_a_new_gap_recovery() -> None:
    delivered: list[object] = []
    hold = asyncio.Event()
    calls = 0

    async def on_gap(gap: RealtimeGap) -> None:
        nonlocal calls
        calls += 1

    async with _Hub() as hub:
        subscription = await _open(hub, on_gap)
        consumer = _drain(subscription, _appending(delivered, hold))
        try:
            first = hub.peers[0]
            await first.event(_CURSOR_A)
            await _until(lambda: delivered == [_CURSOR_A])
            chain = [
                f"{index:08x}-aaaa-4aaa-8aaa-aaaaaaaaaaaa" for index in range(1, 514)
            ]
            previous = _CURSOR_A
            for cursor in chain:
                await first.send(
                    {
                        "type": "event",
                        "cursor": cursor,
                        "previous": previous,
                        "payload": cursor,
                    }
                )
                previous = cursor
            await _until(lambda: "overflow" in hub.points)
            assert calls == 0
            hold.set()
            replay = await _subscribed(hub, 1)
            assert replay["cursor"] == chain[-1]
            await hub.peers[1].event(_CURSOR_C, chain[-1])
            await _until(lambda: delivered == [_CURSOR_A, _CURSOR_C])
            assert calls == 1
        finally:
            hold.set()
            await _close(subscription, consumer)


async def test_realtime_first_gap_callback_finishes_before_subscribe_resolves() -> None:
    hold = asyncio.Event()
    state = {"calls": 0}

    async def on_gap(gap: RealtimeGap) -> None:
        state["calls"] += 1
        await hold.wait()

    async with _Hub(_gap_on_subscribe(0)) as hub:
        hub.holds.add(1)
        delivered: list[object] = []
        subscription: RealtimeSubscription | None = None
        consumer: asyncio.Task[None] | None = None
        subscribing = asyncio.create_task(_open(hub, on_gap))
        try:
            await _until(lambda: state["calls"] == 1)
            assert not subscribing.done()
            hold.set()
            replay = await _subscribed(hub, 1)
            assert replay["cursor"] == _CURSOR_A
            await _until(lambda: hub.peers[1].frame("confirm") is not None)
            assert not subscribing.done()
            assert hub.points == ["gap"]
            await hub.peers[1].confirm()
            subscription = await subscribing
            assert hub.points == ["gap", "recovered"]
            consumer = _drain(subscription, _appending(delivered))
            await hub.peers[1].event(_CURSOR_B, _CURSOR_A)
            await _until(lambda: delivered == [_CURSOR_B])
        finally:
            hold.set()
            if not subscribing.done():
                subscribing.cancel()
            await asyncio.gather(subscribing, return_exceptions=True)
            if subscription is not None and consumer is not None:
                await _close(subscription, consumer)
