import json
import threading
import asyncio
import os
import sys
import time
from queue import Queue, Empty
from mqtt_producer import MQTTProducer
from config.unique_info import (AGENT_NAME, SERVER_IP, MQTT_PORT, MQTT_USER, MQTT_PASS,
                                MQTT_TLS, MQTT_CA_FILE, MQTT_TLS_INSECURE, LEGACY_MODE,
                                EVENTS_TOPIC, COMMAND_TOPIC, RESPONSE_TOPIC)
from utils.utils import handle_command
from utils import agent_perf
import diskcache

MAX_CACHE_EVENTS = 100000
BATCH_MAX = 200                 # events taken from the queue per wake-up
PUBLISH_WINDOW = 8              # QoS-1 publishes awaiting their PUBACK at once
                                # (aiomqtt warns above 10 pending calls)
CACHE_NOTE_EVERY = 30.0         # seconds between "cached for retry" log lines
RETRY_CHECK_EVERY = 5.0         # idle check for cached events to resend

try:                                   # v9.4: attribute process / network events to containers
    from collectors.containers.attribution import annotate as _containers_annotate
except Exception:                      # noqa: BLE001 - a broken optional module must not stop the dispatcher
    def _containers_annotate(event):
        return event


def _get_cache_dir():
    if getattr(sys, "frozen", False):
        return os.path.join(os.path.dirname(sys.executable), "retry_cache")
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "retry_cache")


class EventDispatcher:
    def __init__(self, stdout: bool = False):
        self._queue      = Queue(maxsize=50000)
        self._stdout     = stdout
        self._stop       = threading.Event()
        self._loop       = None
        self._cache_lock = threading.Lock()
        self._retry_cache = diskcache.Cache(_get_cache_dir())

        if LEGACY_MODE:
            print("[MQTT] WARNING: no per-agent credentials in .env — using legacy shared "
                  "account and topic. Re-enroll this agent from the Installation page.")
        self._dead = []                 # tasks of discarded loops (see _discard_loop)
        self._mqtt = self._make_producer()
        self._cache_note_at = 0.0
        self._cached_since_note = 0
        self._retry_checked_at = 0.0

        self._thread = threading.Thread(
            target=self._thread_entry,
            daemon=True,
            name="sentinel-dispatcher"
        )
        self._thread.start()

    @staticmethod
    def _make_producer():
        from config import transport as _transport
        prev = _transport.PRODUCER
        p = EventDispatcher._new_producer()
        if prev is not None:            # a connection switched at run time survives a fresh network loop
            p.server_ip, p.port, p.tls, p.ca_file, p.tls_insecure = prev.server_ip, prev.port, prev.tls, prev.ca_file, prev.tls_insecure
        _transport.PRODUCER = p
        return p

    @staticmethod
    def _new_producer():
        return MQTTProducer(
            server_ip=SERVER_IP,
            mqtt_user=MQTT_USER,
            mqtt_pass=MQTT_PASS,
            mqtt_topic=EVENTS_TOPIC,
            agent_name=AGENT_NAME,
            command_topic=COMMAND_TOPIC,
            response_topic=RESPONSE_TOPIC,
            on_command=handle_command,
            port=MQTT_PORT,
            tls=MQTT_TLS,
            ca_file=MQTT_CA_FILE,
            tls_insecure=MQTT_TLS_INSECURE,
        )

    @staticmethod
    def _new_loop():
        # aiomqtt needs add_reader(), i.e. a selector loop (Windows defaults to Proactor)
        loop = asyncio.SelectorEventLoop() if sys.platform == "win32" else asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        return loop

    def _thread_entry(self):
        """Runs the network loop; if it ever fails, starts over with a brand-new
        loop and connection. Never re-runs a failed loop: on Windows a dropped
        connection can leave a dead socket registered in it ("WinError 10038 An
        operation was attempted on something that is not a socket"), which would
        break every later run of that same loop."""
        while not self._stop.is_set():
            loop = self._loop = self._new_loop()
            try:
                loop.run_until_complete(self._worker())
            except Exception as e:
                print(f"[dispatcher] network loop failed ({e!r}) — reconnecting with a fresh loop in 5s")
            else:
                # normal shutdown: the loop is healthy, so close the connection
                # cleanly and let every task finish before closing the loop
                self._shutdown_loop(loop)
                break
            self._discard_loop(loop)
            if self._stop.is_set():
                break
            self._stop.wait(5)
            self._mqtt = self._make_producer()

    def _shutdown_loop(self, loop):
        try:
            loop.run_until_complete(asyncio.wait_for(self._mqtt.stop(), timeout=6))
        except Exception:
            pass
        try:
            pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
            for t in pending:
                t.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.run_until_complete(loop.shutdown_asyncgens())
        except Exception:
            pass
        try:
            loop.close()
        except Exception:
            pass

    def _discard_loop(self, loop):
        """Abandon a failed loop quietly: it is never run again."""
        old = self._mqtt
        aclient = getattr(old, "_client", None)
        old._abandoned = True           # its coroutines end silently below
        old._connected = False          # its loop is gone; nothing may publish through it
        old._client = None
        # its leftover tasks/futures would print "Task was destroyed but it is
        # pending" / "Future exception was never retrieved" — expected here
        loop.set_exception_handler(lambda _loop, _ctx: None)
        paho = getattr(aclient, "_client", None)
        if paho is not None:
            # detach the socket callbacks that point at the dead loop, then close the socket
            for cb in ("on_socket_open", "on_socket_close",
                       "on_socket_register_write", "on_socket_unregister_write"):
                try:
                    setattr(paho, cb, None)
                except Exception:
                    pass
            try:
                sock = paho.socket()
                if sock is not None:
                    sock.close()
            except Exception:
                pass
        tasks = list(asyncio.all_tasks(loop))
        for t in tasks:                 # end their coroutines now (no output at exit)
            try:
                t.get_coro().close()
            except BaseException:
                pass
        # keep references (bounded) so the dead tasks are not collected noisily
        self._dead.extend(tasks)
        del self._dead[:-500]
        try:
            loop.close()
        except Exception:
            pass

    def _take_batch(self, block_timeout: float = 0.5) -> list:
        """Up to BATCH_MAX queued events: waits for the first, then takes what
        is already there. One executor hop per batch instead of per event."""
        first = self._queue.get(True, block_timeout)
        batch = [first]
        while len(batch) < BATCH_MAX:
            try:
                batch.append(self._queue.get_nowait())
            except Empty:
                break
        return batch

    async def _worker(self):
        print("Sentinel Dispatcher Pipeline Engine Active.")
        await self._mqtt.start()
        await self._flush_retry_cache()

        while not self._stop.is_set():
            try:
                batch = await self._loop.run_in_executor(None, self._take_batch, 0.5)
            except Empty:
                now = time.monotonic()
                if now - self._retry_checked_at >= RETRY_CHECK_EVERY:
                    self._retry_checked_at = now
                    if len(self._retry_cache) > 0:
                        await self._flush_retry_cache()
                continue
            except Exception as e:
                print(f"Dispatcher error: {e}")
                await asyncio.sleep(2)
                continue
            try:
                await self._push_batch(batch)
            except Exception as e:
                print(f"Dispatcher error: {e}")
                self._save_many(batch)
                await asyncio.sleep(2)
            finally:
                for _ in batch:
                    self._queue.task_done()

    async def _push_batch(self, batch: list):
        """Publish a batch. Offline: one disk transaction for the whole batch.
        Online: up to PUBLISH_WINDOW publishes in flight, started in queue order
        (so they leave in order), instead of one broker round-trip per event."""
        if not self._mqtt.is_connected():
            self._save_many(batch)
            return
        for i in range(0, len(batch), PUBLISH_WINDOW):
            part = batch[i:i + PUBLISH_WINDOW]
            if len(part) == 1:
                await self._push_with_retry(part[0])
            else:
                await asyncio.gather(*(self._push_with_retry(ev) for ev in part))

    async def _push_with_retry(self, event: dict):
        if not self._mqtt.is_connected():
            self._save_to_cache(event)
            return
        try:
            await asyncio.wait_for(
                self._mqtt.push(event.get("event"), event.get("machine_info")),
                timeout=5.0,
            )
            if self._stdout:
                print(f"Event pushed: {event.get('event', {}).get('type')}")
        except Exception as e:
            self._note_cached(1, f"push failed ({e})")
            self._save_to_cache(event, quiet=True)

    def _note_cached(self, n: int, why: str = "broker not connected"):
        """Log caching at most every CACHE_NOTE_EVERY seconds, not per event
        (a line per event costs CPU and floods the service log while offline)."""
        self._cached_since_note += n
        now = time.monotonic()
        if now - self._cache_note_at >= CACHE_NOTE_EVERY:
            self._cache_note_at = now
            try:
                total = len(self._retry_cache)
            except Exception:
                total = "?"
            print(f"Cached {self._cached_since_note} event(s) for retry — {why} (total cached: {total})")
            self._cached_since_note = 0

    def _save_many(self, events: list):
        if not events:
            return
        with self._cache_lock:
            try:
                with self._retry_cache.transact():
                    over = len(self._retry_cache) + len(events) - MAX_CACHE_EVENTS
                    if over > 0:
                        dropped = 0
                        for key in list(self._retry_cache.iterkeys())[:over]:
                            self._retry_cache.delete(key)
                            dropped += 1
                        print(f"Cache full — dropped {dropped} oldest event(s).")
                    base = time.time_ns()
                    for i, event in enumerate(events):
                        self._retry_cache.set(f"retry_{base}_{i:04d}_{id(event)}", json.dumps(event))
            except Exception as e:
                print(f"Retry cache write failed: {e}")
                return
        self._note_cached(len(events))

    def _save_to_cache(self, event: dict, quiet: bool = False):
        with self._cache_lock:
            if len(self._retry_cache) >= MAX_CACHE_EVENTS:
                oldest = next(iter(self._retry_cache.iterkeys()), None)
                if oldest:
                    self._retry_cache.delete(oldest)
                    print("Cache full — dropped oldest event.")
            key = f"retry_{time.time_ns()}_{id(event)}"
            self._retry_cache.set(key, json.dumps(event))
        if not quiet:
            self._note_cached(1)

    async def _flush_retry_cache(self):
        if len(self._retry_cache) == 0:
            return

        if not self._mqtt.is_connected():
            return 
    
        print(f"Retrying {len(self._retry_cache)} cached events...")
        failed = 0

        for key in list(self._retry_cache.iterkeys()):
            try:
                raw = self._retry_cache.get(key)
                if raw is None:
                    self._retry_cache.delete(key)
                    continue

                event = json.loads(raw)
                await asyncio.wait_for(
                    self._mqtt.push(event.get("event"), event.get("machine_info")),
                    timeout=5.0,
                )
                self._retry_cache.delete(key)

            except Exception as e:
                failed += 1
                print(f"Retry failed: {e}")
                break   # stop immediately if connection is down

        if failed == 0:
            print("All cached events flushed successfully.")
        else:
            print(f"{failed} events still cached — will retry later.")

    def push(self, event_dict: dict, machine_info: dict | None):
        _containers_annotate(event_dict)    # v9.4: container_id / k8s_pod on process + network events
        try:
            final_event = {"event": event_dict, "machine_info": machine_info}
            self._queue.put_nowait(final_event)
            agent_perf.count_event()
            if self._stdout:
                print(f"Event queued: {event_dict.get('type')}")
        except Exception:
            self._save_to_cache({"event": event_dict, "machine_info": machine_info}, quiet=True)
            self._note_cached(1, "in-memory queue full")

    def flush_and_stop(self):
        print("Shutting down Dispatcher...")
        self._stop.set()
        self._thread.join(timeout=10)

        # drain in-memory queue to disk before exit
        left = []
        while True:
            try:
                left.append(self._queue.get_nowait())
            except Exception:
                break
        drained = len(left)
        self._save_many(left)

        if drained > 0:
            print(f"Drained {drained} in-memory events to retry cache.")

        if len(self._retry_cache) > 0:
            print(f"{len(self._retry_cache)} events cached — will push on next startup.")

        self._retry_cache.close()
        print("Sentinel Agent stopped.")