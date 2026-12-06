import asyncio
import errno
import json
import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from threading import Event, Thread
from typing import Self
from uuid import UUID, uuid4

import pytest

from chickinfry import (
    AsyncHttpTransport,
    ClientError,
    HttpTransport,
    OperationError,
    SessionCredentials,
    _write_queue,
)
from chickinfry import _device as device
from chickinfry._device import _DeviceStore
from chickinfry._offline import (
    ReadMetadata,
    _OfflineStorageError,
    _ReadFields,
    invoke_offline,
    invoke_offline_async,
)
from chickinfry.wire import read_list, read_record, read_string

from .peer import Peer, Received, json_bytes, respond
from .test_device_store import bundle, store_at
from .test_session import credentials


@dataclass(frozen=True)
class Result:
    labels: list[str]
    metadata: ReadMetadata


def decode(value: object, metadata: ReadMetadata) -> Result:
    labels = read_list(read_record(value).get("labels"))
    return Result([read_string(label) for label in labels], metadata)


def active_credentials() -> SessionCredentials:
    now = datetime.now(timezone.utc)
    return replace(
        credentials(),
        user_id=str(uuid4()),
        session_id=str(uuid4()),
        expires_at=(now + timedelta(minutes=5)).isoformat(),
        refresh_expires_at=(now + timedelta(hours=1)).isoformat(),
    )


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize(
    ("legacy_version", "denied"), [(None, False), (1, False), (2, False), (None, True)]
)
async def test_write_queue_replays_at_admission_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    legacy_version: int | None,
    denied: bool,
) -> None:
    limit = 4096
    monkeypatch.setattr(_write_queue, "_LIMIT", limit)
    monkeypatch.setattr(_write_queue, "_now", lambda: 1_800_000_000_000)
    account = active_credentials()
    revision = "a" * 64
    media = "application/vnd.chickinfry.offline-write.v1+json"
    payloads: dict[str, dict[str, str]] = {}
    delivered: list[str] = []

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        assert request.path == "/notes.save"
        message = json.loads(request.body)
        key = message["key"]
        assert message == {
            "key": key,
            "userId": account.user_id,
            "revision": revision,
            "input": payloads[key],
        }
        delivered.append(key)
        if denied:
            await respond(
                writer,
                json_bytes({"key": key, "outcome": "not_started", "error": "a" * 96}),
                status=403,
                headers={"Content-Type": media},
            )
            return
        await respond(
            writer,
            json_bytes({"key": key, "outcome": "committed", "output": {"id": key}}),
            headers={"Content-Type": media},
        )

    def verify(operation: str, output_revision: str, output: object) -> None:
        assert (operation, output_revision, output) == (
            "notes.save",
            revision,
            {"id": delivered[-1]},
        )

    async with Peer(handler) as peer:
        root = tmp_path / "state"
        store = store_at(root, origin=peer.origin)
        store.replace(account)
        path = store._write_path(account.user_id)
        with HttpTransport(peer.origin) as owner:
            queue = _write_queue.write_queue(owner.with_session(store))
            empty = {"title": ""}
            first = queue.accept("notes.save", revision, empty)
            payloads[first] = empty
            saved = json.loads(path.read_bytes())
            (entry,) = saved["entries"]
            length = limit - len(json_bytes(saved)) - len(json_bytes(entry)) - 1
            full = {"title": "x" * (length - 8)}
            second = queue.accept("notes.save", revision, full)
            payloads[second] = full
            if legacy_version is not None:
                saved = json.loads(path.read_bytes())
                saved["version"] = legacy_version
                for entry in saved["entries"]:
                    entry.pop("attempt_ids", None)
                    entry.pop("attempts", None)
                    if legacy_version == 1:
                        entry.pop("unconfirmed")
                        entry["attempts"] = 0
                    else:
                        entry["attempt_ids"] = []
                full["title"] = "x" * (
                    len(full["title"]) + limit - 8 - len(json_bytes(saved))
                )
                saved["entries"][-1]["body"] = json_bytes(full).decode()
                path.write_bytes(json_bytes(saved))
            assert path.stat().st_size == limit - 8
            reopened = store_at(root, origin=peer.origin)
            if mode == "sync":
                await asyncio.to_thread(
                    _write_queue.replay_writes, owner.with_session(reopened), verify
                )
            else:
                async with AsyncHttpTransport(peer.origin) as async_owner:
                    await _write_queue.replay_writes_async(
                        async_owner.with_session(reopened), verify
                    )
            receipts = _write_queue.write_queue(
                owner.with_session(store_at(root, origin=peer.origin))
            ).results()

    assert not peer.errors
    if denied:
        assert path.stat().st_size > limit
        assert delivered == [first]
        assert [(r.key, r.kind, r.status, r.code) for r in receipts] == [
            (first, "rejected", 403, "a" * 96),
            (second, "pending", None, None),
        ]
    else:
        assert delivered == [first, second]
        assert [(r.key, r.kind) for r in receipts] == [
            (first, "applied"),
            (second, "applied"),
        ]


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize(
    ("order", "prior_commit"),
    [
        pytest.param((0, 1), False, id="in-order"),
        pytest.param((1, 0), False, id="reverse"),
        pytest.param((1, 0), True, id="denied-before-prior-success"),
    ],
)
async def test_overlapping_write_rejections(
    tmp_path: Path, mode: str, order: tuple[int, int], prior_commit: bool
) -> None:
    account = active_credentials()
    renewed = replace(account, session_id=str(uuid4()))
    arrived = [asyncio.Event(), asyncio.Event()]
    release = [asyncio.Event(), asyncio.Event()]
    deliveries: list[bytes] = []
    paths: list[str] = []
    verified: list[object] = []
    root = tmp_path / "state"

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        paths.append(request.path)
        if request.path == "/auth.refresh":
            await respond(writer, b'{"error":"invalid_token"}', status=401)
            return
        if request.path == "/auth.signin":
            await respond(writer, json_bytes(asdict(renewed)))
            return
        assert request.path == "/notes.save"
        index = len(deliveries)
        deliveries.append(request.body)
        if index < 2:
            arrived[index].set()
            await release[index].wait()
        envelope: dict[str, object] = {"key": json.loads(request.body)["key"]}
        if prior_commit and index == 0:
            envelope.update(outcome="committed", output={"id": "saved"})
            status = 200
        else:
            status = 403 if prior_commit or index >= 2 else 401
            envelope.update(
                outcome="not_started",
                error="invalid_token" if status == 401 else "permission_denied",
            )
        await respond(
            writer,
            json_bytes(envelope),
            status=status,
            headers={
                "Content-Type": "application/vnd.chickinfry.offline-write.v1+json"
            },
        )

    async def scenario(owner: HttpTransport | AsyncHttpTransport) -> None:
        store = store_at(root, origin=peer.origin)
        store.replace(account)
        queue = _write_queue.write_queue(owner.with_session(store))
        key = queue.accept("notes.save", "a" * 64, {})

        def verify(_operation: str, _revision: str, output: object) -> None:
            verified.append(output)

        async def replay(store: _DeviceStore, *, signin: bool = False) -> None:
            if isinstance(owner, AsyncHttpTransport):
                transport = owner.with_session(store)
                if signin:
                    await getattr(transport, "invoke_public", transport.invoke)(
                        "auth.signin", {}
                    )
                await _write_queue.replay_writes_async(transport, verify)
            else:
                sync = owner.with_session(store)
                if signin:
                    await asyncio.to_thread(
                        getattr(sync, "invoke_public", sync.invoke), "auth.signin", {}
                    )
                await asyncio.to_thread(_write_queue.replay_writes, sync, verify)

        async def rejected() -> None:
            with pytest.raises(
                ClientError,
                check=lambda error: error.code in {"unauthenticated", "invalid_token"},
            ):
                await replay(store)

        pending: list[asyncio.Task[None]] = []
        try:
            for event in arrived:
                pending.append(
                    asyncio.create_task(replay(store) if prior_commit else rejected())
                )
                await asyncio.wait_for(event.wait(), timeout=5)
            for index in order:
                release[index].set()
                await asyncio.wait_for(pending[index], timeout=5)
        finally:
            for event in release:
                event.set()
            await asyncio.gather(*pending, return_exceptions=True)
        if prior_commit:
            reopened = store_at(root, origin=peer.origin)
            await replay(reopened)
            (receipt,) = _write_queue.write_queue(
                owner.with_session(reopened)
            ).results()
            assert (receipt.key, receipt.kind, receipt.code, receipt.status) == (
                key,
                "unknown",
                "permission_denied",
                403,
            )
            assert not verified
            assert paths == ["/notes.save", "/notes.save"]
            assert len(deliveries) == 2 and len(set(deliveries)) == 1
            return
        assert store.credentials() is None
        reopened = store_at(root, origin=peer.origin)
        await replay(reopened, signin=True)
        (receipt,) = _write_queue.write_queue(owner.with_session(reopened)).results()
        assert receipt.key == key
        assert paths == [
            "/notes.save",
            "/notes.save",
            "/auth.refresh",
            "/auth.signin",
            "/notes.save",
        ]
        assert len(deliveries) == 3 and len(set(deliveries)) == 1
        assert (receipt.kind, receipt.code, receipt.status) == (
            "rejected",
            "permission_denied",
            403,
        )

    async with Peer(handler) as peer:
        if mode == "async":
            async with AsyncHttpTransport(peer.origin) as owner:
                await scenario(owner)
        else:
            with HttpTransport(peer.origin) as owner_sync:
                await scenario(owner_sync)


@pytest.mark.parametrize("mode", ["sync", "async"])
async def test_read_cache_transport(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = 200
    body: Mapping[str, object] = {"labels": [], "undeclared": "do not persist"}
    account = active_credentials()
    root = tmp_path / "state"
    cached_input: dict[str, object] = {"a": 1, "b": 2}

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        assert request.method == "POST"
        assert request.path == "/notes.list"
        assert request.headers.get("authorization") == "Bearer " + account.access_token
        await respond(writer, json_bytes(body), status=status)

    async def fetch(
        origin: str,
        operation: str = "notes.list",
        payload: dict[str, object] | None = None,
        *,
        revision: str = "v1",
        disabled: bool = False,
        project: str = "project",
        environment: str = "test",
    ) -> Result:
        store = _DeviceStore(
            origin, path=root, app="app", project=project, environment=environment
        )
        if project != "project" or environment != "test":
            store.replace(account)
        fields: _ReadFields | None = None if disabled else {"labels": True}
        if mode == "async":
            async with AsyncHttpTransport(origin) as actor:
                return await invoke_offline_async(
                    actor.with_session(store),
                    operation,
                    payload or {},
                    decode,
                    fields=fields,
                    revision=revision,
                )

        def sync() -> Result:
            with HttpTransport(origin) as actor:
                return invoke_offline(
                    actor.with_session(store),
                    operation,
                    payload or {},
                    decode,
                    fields=fields,
                    revision=revision,
                )

        return await asyncio.to_thread(sync)

    async with Peer(handler) as peer:
        store = store_at(root, origin=peer.origin)
        store.replace(account)
        result = await fetch(peer.origin, payload={"b": 2, "a": 1})
        assert result.labels == []
        assert not result.metadata.from_cache and not result.metadata.pending
        assert result.metadata.stored_at is not None
        cache = bundle(store).with_suffix(".reads")
        assert b"undeclared" not in cache.read_bytes()

        for status, body in [
            (401, {"error": "forbidden"}),
            (403, {"error": "forbidden"}),
            (409, {"error": "conflict"}),
        ]:
            with pytest.raises(OperationError) as failure:
                await fetch(peer.origin, payload=cached_input)
            assert failure.value.status == status
        status, body = 200, {"labels": 42}
        with pytest.raises(ClientError, check=lambda error: error.code == "internal"):
            await fetch(peer.origin, payload=cached_input)

        status, body = 200, {"labels": []}
        write = device._atomic_write

        def full(path: Path, data: bytes, *, directory: int | None = None) -> None:
            if path == cache:
                raise OSError(errno.ENOSPC, "fixture")
            write(path, data, directory=directory)

        with monkeypatch.context() as storage:
            storage.setattr(device, "_atomic_write", full)
            with pytest.raises(
                ClientError,
                check=lambda error: (
                    isinstance(error, _OfflineStorageError)
                    and error.reason == "capacity"
                ),
            ):
                await fetch(peer.origin)

    restored = await fetch(peer.origin, payload={"a": 1, "b": 2})
    assert restored.labels == []
    assert restored.metadata == replace(result.metadata, from_cache=True)
    for operation, revision in [
        ("notes.list", "v2"),
        ("notes.other", "v1"),
        ("notes.list", "v1"),
    ]:
        with pytest.raises(
            ClientError, check=lambda error: error.code == "offline_cache_miss"
        ):
            await fetch(peer.origin, operation, revision=revision)
    with pytest.raises(
        ClientError, check=lambda error: error.code == "offline_unavailable"
    ):
        await fetch(peer.origin, disabled=True)
    for project, environment in (("other", "test"), ("project", "other")):
        with pytest.raises(
            ClientError, check=lambda error: error.code == "offline_cache_miss"
        ):
            await fetch(
                peer.origin,
                payload=cached_input,
                project=project,
                environment=environment,
            )
    if os.name == "posix":
        cache.chmod(0o644)
        try:
            with pytest.raises(
                ClientError,
                check=lambda error: (
                    isinstance(error, _OfflineStorageError)
                    and error.reason == "permission"
                ),
            ):
                await fetch(peer.origin, payload=cached_input)
        finally:
            cache.chmod(0o600)

    expired = datetime.fromisoformat(account.expires_at)

    class Clock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> Self:
            return cls.fromtimestamp(expired.timestamp(), tz)

    with monkeypatch.context() as clock:
        clock.setattr(device, "datetime", Clock)
        with pytest.raises(
            ClientError, check=lambda error: error.code == "unauthenticated"
        ):
            await fetch(peer.origin, payload={"a": 1, "b": 2})
    with pytest.raises(
        ClientError, check=lambda error: error.code == "unauthenticated"
    ):
        await fetch(peer.origin, payload={"a": 1, "b": 2})

    cache.write_bytes(b"invalid")
    with pytest.raises(
        ClientError,
        check=lambda error: (
            isinstance(error, _OfflineStorageError) and error.reason == "corrupt"
        ),
    ):
        await fetch(peer.origin)

    store_at(root, origin=peer.origin).replace(
        replace(account, user_id="another-account", session_id="another-session")
    )
    assert not cache.exists()


async def test_async_read_deadline_does_not_block_on_cache_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loop = asyncio.get_running_loop()
    writing = asyncio.Event()
    resume_write = Event()
    finished = Event()

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        assert (request.method, request.path) == ("POST", "/notes.list")
        await respond(writer, b'{"labels":["saved"]}')

    async with Peer(handler) as peer:
        store = store_at(tmp_path / "state", origin=peer.origin)
        store.replace(active_credentials())
        cache = bundle(store).with_suffix(".reads")
        write = device._atomic_write

        def slow_write(
            path: Path, data: bytes, *, directory: int | None = None
        ) -> None:
            if path != cache:
                write(path, data, directory=directory)
                return
            loop.call_soon_threadsafe(writing.set)
            try:
                resume_write.wait(3)
                write(path, data, directory=directory)
            finally:
                finished.set()

        monkeypatch.setattr(device, "_atomic_write", slow_write)
        async with AsyncHttpTransport(peer.origin, timeout=0.15) as owner:
            client = owner.with_session(store)

            async def fetch() -> Result:
                return await invoke_offline_async(
                    client, "notes.list", {}, decode, fields={"labels": True}
                )

            calls = [asyncio.create_task(fetch())]
            try:
                await asyncio.wait_for(writing.wait(), timeout=2)
                calls.append(asyncio.create_task(fetch()))
                await asyncio.sleep(0.65)
                assert not finished.is_set(), "the cache write blocked the event loop"
                for call in calls:
                    assert call.done(), "the call deadline waited for the cache write"
                    with pytest.raises(
                        ClientError,
                        check=lambda error: error.code == "deadline_exceeded",
                    ):
                        await call
            finally:
                resume_write.set()
                await asyncio.gather(*calls, return_exceptions=True)


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("same_session", [True, False])
async def test_device_logout_refreshes_only_its_cleared_session(
    mode: str, same_session: bool, tmp_path: Path
) -> None:
    root = tmp_path / "state"
    account = replace(
        active_credentials(),
        expires_at=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
    )
    rotated = replace(
        account,
        access_token="r" * 43,
        expires_at=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
    )
    if not same_session:
        rotated = replace(rotated, session_id="another-session")

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        assert store_at(root, origin=origin).credentials() is None
        if request.path == "/auth.refresh":
            assert "authorization" not in request.headers
            assert request.body == json_bytes({"refresh_token": account.refresh_token})
            await respond(writer, json_bytes(asdict(rotated)))
        else:
            assert request.path == "/auth.logout"
            assert request.body == b"{}"
            authorization = request.headers.get("authorization")
            if authorization == "Bearer " + account.access_token:
                await respond(writer, b'{"error":"invalid_token"}', status=401)
            else:
                assert (
                    same_session and authorization == "Bearer " + rotated.access_token
                )
                await respond(writer, b'{"status":"signed_out"}')

    async with Peer(handler) as peer:
        origin = peer.origin
        store = store_at(root, origin=origin)
        store.replace(account)

        def sign_out_sync() -> object:
            with HttpTransport(origin) as owner:
                return owner.with_session(store).invoke("auth.logout", {})

        async def sign_out() -> object:
            if mode == "sync":
                return await asyncio.to_thread(sign_out_sync)
            async with AsyncHttpTransport(origin) as owner:
                return await owner.with_session(store).invoke("auth.logout", {})

        expected = ["/auth.logout", "/auth.refresh"]
        if same_session:
            assert await sign_out() == {"status": "signed_out"}
            expected.append("/auth.logout")
        else:
            with pytest.raises(
                ClientError, check=lambda error: error.code == "internal"
            ):
                await sign_out()
        assert [request.path for request in peer.received] == expected
        assert store_at(root, origin=origin).credentials() is None


@pytest.mark.parametrize("deny_delete", [False, True])
async def test_logout_fences_late_read_and_clears_disk(
    deny_delete: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "state"
    sent = asyncio.Event()
    release = asyncio.Event()
    account = active_credentials()

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        if request.path == "/auth.logout":
            assert (
                request.headers.get("authorization") == "Bearer " + account.access_token
            )
            await respond(writer, b'{"status":"signed_out"}')
            return
        if request.body == b'{"late":true}':
            sent.set()
            await release.wait()
        await respond(writer, b'{"labels":["seed"]}')

    async with Peer(handler) as peer:
        store = store_at(root, origin=peer.origin)
        store.replace(account)
        cache = bundle(store).with_suffix(".reads")
        async with AsyncHttpTransport(peer.origin) as owner:
            client = owner.with_session(store)

            async def fetch(late: bool) -> Result:
                return await invoke_offline_async(
                    client,
                    "notes.list",
                    {"late": late},
                    decode,
                    fields={"labels": True},
                )

            assert (await fetch(False)).labels == ["seed"]
            data = cache.read_bytes()
            late = asyncio.create_task(fetch(True))
            await asyncio.wait_for(sent.wait(), timeout=5)
            with monkeypatch.context() as storage:
                if deny_delete:
                    unlink = os.unlink

                    def deny(path: str | Path, *, dir_fd: int | None = None) -> None:
                        if Path(path).name == cache.name:
                            raise PermissionError(errno.EACCES, "fixture")
                        unlink(path, dir_fd=dir_fd)

                    storage.setattr(os, "unlink", deny)
                    with pytest.raises(
                        ClientError,
                        check=lambda error: (
                            isinstance(error, _OfflineStorageError)
                            and error.reason == "permission"
                        ),
                    ):
                        await client.invoke("auth.logout", {})
                else:
                    assert await client.invoke("auth.logout", {}) == {
                        "status": "signed_out"
                    }
            release.set()
            expected = "offline_storage_error" if deny_delete else "unauthenticated"
            with pytest.raises(ClientError, check=lambda error: error.code == expected):
                await late
        assert [request.path for request in peer.received].count("/auth.logout") == 1

    restored = store_at(root, origin=peer.origin)
    assert restored.credentials() is None
    if deny_delete:
        assert cache.read_bytes() == data
        restored.replace(replace(account, user_id="other", session_id="new"))
        assert not cache.exists()
        async with AsyncHttpTransport(peer.origin) as owner:
            with pytest.raises(
                ClientError, check=lambda error: error.code == "offline_cache_miss"
            ):
                await invoke_offline_async(
                    owner.with_session(restored),
                    "notes.list",
                    {"late": False},
                    decode,
                    fields={"labels": True},
                )
    else:
        assert not cache.exists()


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("denied", [False, True])
async def test_write_queue_replays_same_request_after_lost_response(
    mode: str, denied: bool, tmp_path: Path
) -> None:
    seen: list[bytes] = []
    media_type = "application/vnd.chickinfry.offline-write.v1+json"
    account = active_credentials()

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        assert request.path == "/notes.save" and request.method == "POST"
        assert request.headers["content-type"] == media_type
        assert request.headers["authorization"] == "Bearer " + account.access_token
        seen.append(request.body)
        payload = json.loads(request.body)
        assert payload["userId"] == account.user_id
        assert payload["revision"] == "a" * 64
        assert payload["input"] == {"label": "\ud55c\uae00🙂"}
        assert UUID(payload["key"]).version == 7
        if len(seen) == 1:
            return
        if denied:
            await respond(
                writer,
                json_bytes(
                    {
                        "key": payload["key"],
                        "outcome": "not_started",
                        "error": "permission_denied",
                    }
                ),
                status=403,
                headers={"Content-Type": media_type},
            )
            return
        await respond(
            writer,
            json_bytes(
                {
                    "key": payload["key"],
                    "outcome": "committed",
                    "output": {"labels": []},
                }
            ),
            headers={"Content-Type": media_type},
        )

    def verify(operation: str, revision: str, value: object) -> None:
        assert operation == "notes.save"
        assert revision == "a" * 64
        assert decode(value, ReadMetadata()).labels == []

    expected = "unknown" if denied else "applied"

    def check_receipt(transport: object, first: bool) -> None:
        receipt = _write_queue.write_queue(transport).results()[0]
        assert receipt.kind == ("pending" if first else expected)
        if denied and not first:
            assert (receipt.code, receipt.status) == ("permission_denied", 403)

    async def step(origin: str, first: bool) -> None:
        store = store_at(tmp_path / "state", origin=origin)
        if first:
            store.replace(account)

        def check(transport: object) -> None:
            queue = _write_queue.write_queue(transport)
            if first:
                queue.accept("notes.save", "a" * 64, {"label": "\ud55c\uae00🙂"})
                assert not seen

        if mode == "async":
            async with AsyncHttpTransport(origin) as actor:
                auth = actor.with_session(store)
                check(auth)
                await _write_queue.replay_writes_async(auth, verify)
                check_receipt(auth, first)
            return

        def sync() -> None:
            with HttpTransport(origin) as actor:
                auth = actor.with_session(store)
                check(auth)
                _write_queue.replay_writes(auth, verify)
                check_receipt(auth, first)

        await asyncio.to_thread(sync)

    async with Peer(handler) as peer:
        await step(peer.origin, True)
        await step(peer.origin, False)
        await step(peer.origin, False)
    assert len(seen) == 2 and seen[0] == seen[1]


@pytest.mark.parametrize("action", ["replay", "accept", "results"])
async def test_async_write_queue_releases_the_loop_during_device_lock_contention(
    action: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with AsyncHttpTransport("http://127.0.0.1:1") as owner:
        store = store_at(tmp_path / "state", origin="http://127.0.0.1:1")
        store.replace(active_credentials())
        transport = owner.with_session(store)
        queue = await _write_queue.write_queue_async(transport)
        acquired, release, responsive = Event(), Event(), Event()
        loop = asyncio.get_running_loop()
        original_lock = device._process_lock

        def hold_lock() -> None:
            with store._transaction():
                acquired.set()
                if release.wait(2):
                    responsive.set()

        @contextmanager
        def signal_waiter(descriptor: int) -> Iterator[None]:
            loop.call_soon_threadsafe(release.set)
            with original_lock(descriptor):
                yield

        holder = Thread(target=hold_lock)
        holder.start()
        try:
            assert await asyncio.to_thread(acquired.wait, 2)
            monkeypatch.setattr(device, "_process_lock", signal_waiter)
            if action == "replay":
                await _write_queue.replay_writes_async(transport, lambda *_: None)
            elif action == "accept":
                await queue.accept_async("notes.save", "a" * 64, {})
            else:
                await queue.results_async()
            assert responsive.is_set()
        finally:
            release.set()
            await asyncio.to_thread(holder.join)


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("has_previous_decoder", [False, True])
async def test_write_queue_settles_output_with_its_original_revision(
    mode: str, has_previous_decoder: bool, tmp_path: Path
) -> None:
    previous, current = "a" * 64, "b" * 64
    media_type = "application/vnd.chickinfry.offline-write.v1+json"

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        payload = json.loads(request.body)
        output = (
            {"label": "saved"} if payload["revision"] == previous else {"id": "saved"}
        )
        await respond(
            writer,
            json_bytes(
                {"key": payload["key"], "outcome": "committed", "output": output}
            ),
            headers={"Content-Type": media_type},
        )

    fields = {current: "id"}
    if has_previous_decoder:
        fields[previous] = "label"

    def verify(operation: str, revision: str, output: object) -> None:
        assert operation == "notes.save"
        field = fields.get(revision)
        if field is None:
            raise ClientError("data_loss")
        assert read_string(read_record(output).get(field)) == "saved"

    async with Peer(handler) as peer:
        path = tmp_path / "state"
        store = store_at(path, origin=peer.origin)
        store.replace(active_credentials())
        with HttpTransport(peer.origin) as owner:
            queue = _write_queue.write_queue(owner.with_session(store))
            keys = [
                queue.accept("notes.save", revision, {})
                for revision in (previous, current)
            ]

        restored = store_at(path, origin=peer.origin)
        if mode == "async":
            async with AsyncHttpTransport(peer.origin) as async_owner:
                transport = async_owner.with_session(restored)
                await _write_queue.replay_writes_async(transport, verify)
                async_queue = await _write_queue.write_queue_async(transport)
                receipts = await async_queue.results_async()
        else:

            def replay() -> tuple[_write_queue._Receipt, ...]:
                with HttpTransport(peer.origin) as owner:
                    transport = owner.with_session(restored)
                    _write_queue.replay_writes(transport, verify)
                    return _write_queue.write_queue(transport).results()

            receipts = await asyncio.to_thread(replay)

    assert [receipt.key for receipt in receipts] == keys
    expected = (
        ["applied", "applied"] if has_previous_decoder else ["unknown", "pending"]
    )
    assert [receipt.kind for receipt in receipts] == expected
    assert [json.loads(request.body)["revision"] for request in peer.received] == (
        [previous, current] if has_previous_decoder else [previous]
    )


@pytest.mark.parametrize("crosses_before_send", [False, True])
async def test_write_queue_before_first_send_storage_and_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, crosses_before_send: bool
) -> None:
    async def unexpected(request: Received, writer: asyncio.StreamWriter) -> None:
        pytest.fail(f"unexpected delivery to {request.path}")

    async with Peer(unexpected) as peer, AsyncHttpTransport(peer.origin) as owner:
        store = store_at(tmp_path / "state", origin=peer.origin)
        account = active_credentials()
        store.replace(account)
        transport = owner.with_session(store)
        queue = _write_queue.write_queue(transport)
        original_write = device._atomic_write
        attempted = []

        def no_capacity(
            path: Path, data: bytes, *, directory: int | None = None
        ) -> None:
            if ".writes." in path.name:
                attempted.append(path)
                raise OSError(errno.ENOSPC, "fixture")
            original_write(path, data, directory=directory)

        with monkeypatch.context() as storage:
            storage.setattr(device, "_atomic_write", no_capacity)
            with pytest.raises(
                ClientError,
                check=lambda error: (
                    isinstance(error, _OfflineStorageError)
                    and error.reason == "capacity"
                ),
            ):
                queue.accept("notes.save", "a" * 64, {"label": "expired"})
        assert len(attempted) == 1 and not peer.received and not queue.results()

        key = queue.accept("notes.save", "a" * 64, {"label": "expired"})
        first_accepted = UUID(key).int >> 80
        expiry = first_accepted + 7 * 86_400_000
        times = iter((expiry - 1,)) if crosses_before_send else iter(())
        monkeypatch.setattr(_write_queue, "_now", lambda: next(times, expiry))
        reopened = owner.with_session(store_at(tmp_path / "state", origin=peer.origin))
        await _write_queue.replay_writes_async(reopened, lambda *_: None)
        (receipt,) = _write_queue.write_queue(reopened).results()
        assert receipt.kind == "expired" and receipt.key == key and not peer.received
        assert b"expired" in attempted[0].read_bytes()
        assert account.access_token.encode() not in attempted[0].read_bytes()
        monkeypatch.setattr(_write_queue, "_now", lambda: first_accepted)
        with pytest.raises(
            ClientError, check=lambda error: error.code == "failed_precondition"
        ):
            await _write_queue.replay_writes_async(reopened, lambda *_: None)
        assert not peer.received


@pytest.mark.parametrize(
    ("deny_delete", "outcome"),
    [(False, "committed"), (True, "committed"), (True, "not_started")],
)
async def test_write_queue_logout_fences_in_flight_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, deny_delete: bool, outcome: str
) -> None:
    received, release = asyncio.Event(), asyncio.Event()
    account = active_credentials()
    media = "application/vnd.chickinfry.offline-write.v1+json"
    root = tmp_path / "state"

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        if request.path == "/auth.logout":
            await respond(writer, b'{"status":"signed_out"}')
            return
        assert request.path == "/notes.save"
        received.set()
        await release.wait()
        await respond(
            writer,
            json_bytes(
                {
                    "key": json.loads(request.body)["key"],
                    "outcome": outcome,
                    **(
                        {"output": {}}
                        if outcome == "committed"
                        else {"error": "invalid_token"}
                    ),
                }
            ),
            status=200 if outcome == "committed" else 401,
            headers={"Content-Type": media},
        )

    async with Peer(handler) as peer, AsyncHttpTransport(peer.origin) as owner:
        store = store_at(root, origin=peer.origin)
        store.replace(account)
        transport = owner.with_session(store)
        queue = _write_queue.write_queue(transport)
        queue.accept("notes.save", "a" * 64, {"label": "private"})
        (path,) = root.glob("*.writes.*")
        verified: list[object] = []
        late = asyncio.create_task(
            _write_queue.replay_writes_async(
                transport, lambda _, _revision, output: verified.append(output)
            )
        )
        await asyncio.wait_for(received.wait(), 3)

        unlink = os.unlink
        deletions = []

        def deny(pathname: str | Path, *, dir_fd: int | None = None) -> None:
            if Path(pathname).name == path.name:
                deletions.append(pathname)
                raise PermissionError(errno.EACCES, "fixture")
            unlink(pathname, dir_fd=dir_fd)

        with monkeypatch.context() as storage:
            if deny_delete:
                storage.setattr(os, "unlink", deny)
                with pytest.raises(
                    ClientError,
                    check=lambda error: (
                        isinstance(error, _OfflineStorageError)
                        and error.reason == "permission"
                    ),
                ):
                    await transport.invoke("auth.logout", {})
                assert len(deletions) == 1
                restarted = store_at(root, origin=peer.origin)
                assert restarted.credentials() is None
                with pytest.raises(ClientError):
                    restarted.replace(account)
                retained = path.read_bytes()
            else:
                await transport.invoke("auth.logout", {})
            release.set()
            with pytest.raises(ClientError):
                await late
            if deny_delete:
                assert path.read_bytes() == retained
        restarted = store_at(root, origin=peer.origin)
        restarted.replace(replace(account, user_id=str(uuid4())))
        assert not _write_queue.write_queue(owner.with_session(restarted)).results()
        assert not path.exists()
        assert not verified
        assert [request.path for request in peer.received] == [
            "/notes.save",
            "/auth.logout",
        ]


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize("original_unknown", [False, True])
async def test_write_queue_refresh_reuses_the_original_envelope(
    tmp_path: Path, mode: str, original_unknown: bool
) -> None:
    account = active_credentials()
    renewed = replace(account, access_token="x" * 43, refresh_token="y" * 43)
    media = "application/vnd.chickinfry.offline-write.v1+json"
    sent: list[bytes] = []

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        if request.path == "/auth.refresh":
            assert json.loads(request.body) == {"refresh_token": account.refresh_token}
            await respond(
                writer,
                json_bytes(
                    {
                        "access_token": renewed.access_token,
                        "refresh_token": renewed.refresh_token,
                        "user_id": renewed.user_id,
                        "session_id": renewed.session_id,
                        "expires_at": renewed.expires_at,
                        "refresh_expires_at": renewed.refresh_expires_at,
                    }
                ),
            )
            return
        assert request.path == "/notes.save"
        key = json.loads(request.body)["key"]
        sent.append(request.body)
        if len(sent) == 1:
            assert request.headers["authorization"] == "Bearer " + account.access_token
            await respond(
                writer,
                json_bytes(
                    {
                        "key": key,
                        "outcome": "unknown" if original_unknown else "not_started",
                        "error": "invalid_token",
                    }
                ),
                status=401,
                headers={"Content-Type": media},
            )
        else:
            assert request.headers["authorization"] == "Bearer " + renewed.access_token
            if original_unknown:
                await respond(
                    writer,
                    json_bytes(
                        {
                            "key": key,
                            "outcome": "not_started",
                            "error": "permission_denied",
                        }
                    ),
                    status=403,
                    headers={"Content-Type": media},
                )
                return
            await respond(
                writer,
                json_bytes(
                    {
                        "key": key,
                        "outcome": "committed",
                        "output": {},
                    }
                ),
                headers={"Content-Type": media},
            )

    async with Peer(handler) as peer:
        store = store_at(tmp_path / "state", origin=peer.origin)
        store.replace(account)

        def accept(transport: object) -> None:
            _write_queue.write_queue(transport).accept("notes.save", "a" * 64, {})

        def check(transport: object) -> None:
            (receipt,) = _write_queue.write_queue(transport).results()
            if original_unknown:
                assert (receipt.kind, receipt.code, receipt.status) == (
                    "unknown",
                    "permission_denied",
                    403,
                )
            else:
                assert receipt.kind == "applied"

        if mode == "async":
            async with AsyncHttpTransport(peer.origin) as owner:
                transport = owner.with_session(store)
                accept(transport)
                await _write_queue.replay_writes_async(transport, lambda *_: None)
                check(transport)
        else:

            def sync() -> None:
                with HttpTransport(peer.origin) as owner:
                    transport = owner.with_session(store)
                    accept(transport)
                    _write_queue.replay_writes(transport, lambda *_: None)
                    check(transport)

            await asyncio.to_thread(sync)
        assert [request.path for request in peer.received] == [
            "/notes.save",
            "/auth.refresh",
            "/notes.save",
        ]
        assert len(sent) == 2 and sent[0] == sent[1]


@pytest.mark.parametrize("legacy", [False, True])
async def test_write_queue_refused_connection_then_current_server_rejection(
    tmp_path: Path, legacy: bool
) -> None:
    media = "application/vnd.chickinfry.offline-write.v1+json"

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        assert request.headers["content-type"] == media
        if legacy:
            await respond(writer, b'{"error":"unsupported_media_type"}', status=415)
        else:
            await respond(
                writer,
                json_bytes(
                    {
                        "key": json.loads(request.body)["key"],
                        "outcome": "not_started",
                        "error": "permission_denied",
                    }
                ),
                status=403,
                headers={"Content-Type": media},
            )

    async with Peer(handler) as peer:
        assert peer._server is not None
        port = peer._server.sockets[0].getsockname()[1]
        peer._server.close()
        await peer._server.wait_closed()
        root = tmp_path / "state"
        store = store_at(root, origin=peer.origin)
        store.replace(active_credentials())
        async with AsyncHttpTransport(peer.origin) as owner:
            transport = owner.with_session(store)
            _write_queue.write_queue(transport).accept("notes.save", "a" * 64, {})
            await _write_queue.replay_writes_async(transport, lambda *_: None)
            assert _write_queue.write_queue(transport).results()[0].kind == "pending"
        assert not peer.received

        peer._server = await asyncio.start_server(peer._start, "127.0.0.1", port)
        async with AsyncHttpTransport(peer.origin) as owner:
            transport = owner.with_session(store_at(root, origin=peer.origin))
            await _write_queue.replay_writes_async(transport, lambda *_: None)
            (receipt,) = _write_queue.write_queue(transport).results()
            if legacy:
                assert (receipt.kind, receipt.code, receipt.status) == (
                    "unknown",
                    "unsupported_media_type",
                    415,
                )
            else:
                assert (receipt.kind, receipt.code, receipt.status) == (
                    "rejected",
                    "permission_denied",
                    403,
                )
            await _write_queue.replay_writes_async(transport, lambda *_: None)
        assert len(peer.received) == 1


@pytest.mark.parametrize("mode", ["sync", "async"])
@pytest.mark.parametrize(
    "first_delivery",
    [
        "unsent",
        "lost",
        "legacy_v1_lost",
        "legacy_v2_lost",
        "not_started",
        "unknown",
        "during_peer_refresh",
        "after_peer_refresh",
    ],
)
async def test_write_queue_settles_after_rejected_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, first_delivery: str
) -> None:
    account = active_credentials()
    expired = replace(
        account,
        expires_at=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
    )
    renewed = replace(account, session_id=str(uuid4()))
    media = "application/vnd.chickinfry.offline-write.v1+json"
    deliveries: list[bytes] = []
    paths: list[str] = []
    write_arrived = asyncio.Event()
    release_write = asyncio.Event()
    peer_refresh_pending = first_delivery == "during_peer_refresh"
    peer_rejects = peer_refresh_pending or first_delivery == "after_peer_refresh"
    lost = first_delivery in {"lost", "legacy_v1_lost", "legacy_v2_lost"}
    settled = asyncio.Event()
    if peer_refresh_pending:
        loop = asyncio.get_running_loop()
        before_auth_refresh = _write_queue._Delivery.before_auth_refresh

        def settle(
            delivery: _write_queue._Delivery, failure: _write_queue._WriteRejection
        ) -> None:
            try:
                before_auth_refresh(delivery, failure)
            finally:
                loop.call_soon_threadsafe(settled.set)

        monkeypatch.setattr(_write_queue._Delivery, "before_auth_refresh", settle)

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        paths.append(request.path)
        if request.path in {"/notes.read", "/auth.refresh"}:
            if request.path == "/auth.refresh" and peer_refresh_pending:
                release_write.set()
                await asyncio.wait_for(settled.wait(), timeout=5)
            await respond(writer, b'{"error":"invalid_token"}', status=401)
            return
        if request.path == "/auth.signin":
            await respond(writer, json_bytes(asdict(renewed)))
            return
        assert request.path == "/notes.save"
        deliveries.append(request.body)
        if len(deliveries) == 1:
            if lost:
                return
            if peer_rejects or first_delivery in {"not_started", "unknown"}:
                if peer_rejects:
                    write_arrived.set()
                    await release_write.wait()
                await respond(
                    writer,
                    json_bytes(
                        {
                            "key": json.loads(request.body)["key"],
                            "outcome": (
                                "unknown"
                                if first_delivery == "unknown"
                                else "not_started"
                            ),
                            "error": "invalid_token",
                        }
                    ),
                    status=401,
                    headers={"Content-Type": media},
                )
                return
        await respond(
            writer,
            json_bytes(
                {
                    "key": json.loads(request.body)["key"],
                    "outcome": "not_started",
                    "error": "permission_denied",
                }
            ),
            status=403,
            headers={"Content-Type": media},
        )

    async with Peer(handler) as peer:
        root = tmp_path / "state"
        store = store_at(root, origin=peer.origin)
        store.replace(expired if first_delivery == "unsent" else account)

        def accept(transport: object) -> str:
            return _write_queue.write_queue(transport).accept(
                "notes.save", "a" * 64, {}
            )

        def check(transport: object, key: str) -> None:
            (receipt,) = _write_queue.write_queue(transport).results()
            assert receipt.key == key
            assert (receipt.kind, receipt.code, receipt.status) == (
                "unknown" if lost or first_delivery == "unknown" else "rejected",
                "permission_denied",
                403,
            )

        def expire_after_loss() -> None:
            if first_delivery in {"legacy_v1_lost", "legacy_v2_lost"}:
                path = store._write_path(account.user_id)
                saved = json.loads(path.read_bytes())
                (entry,) = saved["entries"]
                if first_delivery == "legacy_v1_lost":
                    saved["version"] = 1
                    entry.pop("unconfirmed")
                    entry["attempts"] = 1
                else:
                    saved["version"] = 2
                    entry["unconfirmed"] = False
                    entry.pop("attempts")
                    entry["attempt_ids"] = [uuid4().hex]
                path.write_bytes(json_bytes(saved))
            store.replace(expired)

        async def reject_peer_refresh() -> None:
            await asyncio.wait_for(write_arrived.wait(), timeout=5)
            try:
                async with AsyncHttpTransport(peer.origin) as reader:
                    peer_store = store_at(root, origin=peer.origin)
                    with pytest.raises(
                        ClientError, check=lambda error: error.code == "invalid_token"
                    ):
                        await reader.with_session(peer_store).invoke("notes.read", {})
                    assert peer_store.credentials() is None
            finally:
                release_write.set()

        peer_refresh = (
            asyncio.create_task(reject_peer_refresh()) if peer_rejects else None
        )
        if mode == "async":
            async with AsyncHttpTransport(peer.origin) as owner:
                transport = owner.with_session(store)
                key = accept(transport)
                if lost:
                    await _write_queue.replay_writes_async(transport, lambda *_: None)
                    expire_after_loss()
                with pytest.raises(
                    ClientError, check=lambda error: error.code == "unauthenticated"
                ):
                    await _write_queue.replay_writes_async(transport, lambda *_: None)
                if peer_refresh is not None:
                    await peer_refresh
                transport = owner.with_session(store_at(root, origin=peer.origin))
                signin = getattr(transport, "invoke_public", transport.invoke)
                await signin("auth.signin", {})
                await _write_queue.replay_writes_async(transport, lambda *_: None)
                check(transport, key)
        else:

            def reject_sync() -> str:
                with HttpTransport(peer.origin) as owner:
                    transport = owner.with_session(store)
                    key = accept(transport)
                    if lost:
                        _write_queue.replay_writes(transport, lambda *_: None)
                        expire_after_loss()
                    with pytest.raises(
                        ClientError, check=lambda error: error.code == "unauthenticated"
                    ):
                        _write_queue.replay_writes(transport, lambda *_: None)
                    return key

            def replay_sync(key: str) -> None:
                with HttpTransport(peer.origin) as owner:
                    transport = owner.with_session(store_at(root, origin=peer.origin))
                    signin = getattr(transport, "invoke_public", transport.invoke)
                    signin("auth.signin", {})
                    _write_queue.replay_writes(transport, lambda *_: None)
                    check(transport, key)

            key = await asyncio.to_thread(reject_sync)
            if peer_refresh is not None:
                await peer_refresh
            await asyncio.to_thread(replay_sync, key)
    first_paths = [] if first_delivery == "unsent" else ["/notes.save"]
    if peer_rejects:
        first_paths.append("/notes.read")
    assert paths == first_paths + [
        "/auth.refresh",
        "/auth.signin",
        "/notes.save",
    ]
    assert all(body == deliveries[0] for body in deliveries)


async def test_offline_logout_discards_queue_after_rejected_refresh(
    tmp_path: Path,
) -> None:
    media = "application/vnd.chickinfry.offline-write.v1+json"

    async def handler(request: Received, writer: asyncio.StreamWriter) -> None:
        if request.path == "/notes.save":
            key = json.loads(request.body)["key"]
            await respond(
                writer,
                json_bytes(
                    {"key": key, "outcome": "not_started", "error": "invalid_token"}
                ),
                status=401,
                headers={"Content-Type": media},
            )
            return
        assert request.path == "/auth.refresh"
        await respond(writer, b'{"error":"invalid_token"}', status=401)

    async with Peer(handler) as peer, AsyncHttpTransport(peer.origin) as owner:
        account = active_credentials()
        root = tmp_path / "state"
        store = store_at(root, origin=peer.origin)
        store.replace(account)
        transport = owner.with_session(store)
        _write_queue.write_queue(transport).accept(
            "notes.save", "a" * 64, {"label": "private"}
        )
        (queue_path,) = root.glob("*.writes.*")
        with pytest.raises(ClientError):
            await _write_queue.replay_writes_async(transport, lambda *_: None)
        assert [request.path for request in peer.received] == [
            "/notes.save",
            "/auth.refresh",
        ]
        restarted = store_at(root, origin=peer.origin)
        assert restarted.credentials() is None and queue_path.exists()
        abandoned = root / f".{queue_path.name}.{uuid4().hex}.tmp"
        abandoned.write_bytes(queue_path.read_bytes())
        reopened = owner.with_session(restarted)
        with pytest.raises(
            ClientError, check=lambda error: error.code == "unauthenticated"
        ):
            await reopened.invoke("auth.logout", {})
        assert not queue_path.exists() and not abandoned.exists()
        restarted.replace(account)
        assert not _write_queue.write_queue(reopened).results()
        assert len(peer.received) == 2
