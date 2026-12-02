import asyncio
import json
import inspect
import ssl
from datetime import datetime

import aiomqtt


class MQTTProducer:
    """
    aiomqtt publisher + command listener.

    - Publishes events (push).
    - Subscribes to server/command/{agent} and runs on_command for each.
    - Publishes replies to agent/response/{agent} echoing the request_id.
    """

    MAX_PAYLOAD = 900_000          # bytes; broker message_size_limit is 1 MiB

    def __init__(self, server_ip, mqtt_user, mqtt_pass, mqtt_topic,
                 agent_name: str,
                 command_topic: str = None, response_topic: str = None,
                 on_command=None, reconnect_delay: float = 15.0,
                 port: int = 1883, tls: bool = False, ca_file: str | None = None,
                 tls_insecure: bool = False):
        self.server_ip = server_ip
        self.port = port
        self.tls = tls
        self.ca_file = ca_file
        self.tls_insecure = tls_insecure
        self.mqtt_user = mqtt_user
        self.mqtt_pass = mqtt_pass
        self.mqtt_topic = mqtt_topic
        self.agent_name = agent_name

        # default topics if not supplied
        self.command_topic  = command_topic  or f"server/command/{agent_name}"
        self.response_topic = response_topic or f"agent/response/{agent_name}"
        self.on_command = on_command
        self.reconnect_delay = reconnect_delay

        self._client = None
        self._connected = False
        self._abandoned = False        # set when its event loop was discarded (writer.py)
        self._stop = asyncio.Event()
        self._reconnect = asyncio.Event()
        self._conn_task = None
        self._loop = None

    # ---- connection state ------------------------------------------------

    def is_connected(self) -> bool:
        return self._connected

    async def start(self):
        if self._conn_task is None:
            self._loop = asyncio.get_running_loop()
            self._stop.clear()
            self._conn_task = asyncio.create_task(self._connection_manager())

    async def stop(self):
        self._stop.set()
        if self._conn_task:
            try:
                await asyncio.wait_for(self._conn_task, timeout=5)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self._conn_task.cancel()
        self._connected = False

    def _tls_params(self):
        if not self.tls:
            return None
        return aiomqtt.TLSParameters(
            ca_certs=self.ca_file,
            cert_reqs=ssl.CERT_NONE if self.tls_insecure else ssl.CERT_REQUIRED,
            tls_version=ssl.PROTOCOL_TLS_CLIENT,
        )

    async def _connection_manager(self):
        while not self._stop.is_set():
            try:
                async with aiomqtt.Client(
                    hostname=self.server_ip, port=self.port,
                    username=self.mqtt_user, password=self.mqtt_pass,
                    # stable client id + persistent session: the broker queues
                    # commands sent while the agent is briefly offline
                    identifier=f"agent-{self.agent_name}",
                    clean_session=False,
                    tls_params=self._tls_params(),
                    keepalive=60,
                ) as client:
                    self._client = client
                    self._connected = True
                    self._reconnect.clear()
                    print(f"[MQTT] connected ({'encrypted' if self.tls else 'not encrypted'}, port {self.port})")
                    self._note_connected()

                    # Subscribe to the command topic on every (re)connect and check
                    # the broker's answer (a refused subscription is not an
                    # exception). A refusal must NEVER cost us the connection:
                    # events keep flowing, and the subscription is retried in
                    # the background until the server grants it.
                    sub_t = asyncio.ensure_future(self._subscribe_commands(client))
                    # run the message listener alongside the stop/reconnect waiters
                    listen_t = asyncio.ensure_future(self._listen(client))
                    stop_t   = asyncio.ensure_future(self._stop.wait())
                    recon_t  = asyncio.ensure_future(self._reconnect.wait())
                    done, pending = await asyncio.wait(
                        {listen_t, stop_t, recon_t},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for t in pending:
                        t.cancel()
                    sub_t.cancel()
                    # read the listener's error ourselves (otherwise asyncio prints
                    # "Task exception was never retrieved") and say what happened
                    if listen_t in done and not listen_t.cancelled() and listen_t.exception():
                        print(f"[MQTT] connection lost ({listen_t.exception()}) — reconnecting. "
                              f"If this repeats every few seconds, another copy of this agent "
                              f"(same AGENT_NAME) is running somewhere.")

                self._connected = False
                self._client = None
                if self._stop.is_set():
                    break

            except aiomqtt.MqttError as e:
                self._connected = False
                self._client = None
                if self._abandoned:
                    return
                print(f"[MQTT] connect failed: {e} — retrying in {self.reconnect_delay:.0f}s")
                self._note_failure()
                await self._wait_or_stop(self.reconnect_delay)
            except Exception as e:
                self._connected = False
                self._client = None
                if self._abandoned:
                    return
                print(f"[MQTT] unexpected error: {e} — retrying in {self.reconnect_delay:.0f}s")
                self._note_failure()
                await self._wait_or_stop(self.reconnect_delay)

        self._connected = False
        print("[MQTT] connection manager stopped")

    # ---- v9.26.0: connection chosen by the console (config/transport.py) ----

    def _note_connected(self):
        try:
            from config import transport
            transport.note_connected(self.tls, self.port)
        except Exception as e:  # noqa: BLE001 - bookkeeping must never cost the connection
            print(f"[transport] {e}")

    def _note_failure(self):
        """A switch that never produced a connection is undone after a few attempts."""
        try:
            from config import transport
            prev = transport.note_failure()
        except Exception as e:  # noqa: BLE001
            print(f"[transport] {e}")
            return
        if prev:
            self.port, self.tls, self.ca_file = prev["port"], prev["tls"], prev.get("ca_file")

    def switch_transport(self, port: int, tls: bool, ca_file=None, host=None):
        """Thread-safe: the next connection uses these settings, and the current one is dropped now."""
        self.port, self.tls, self.ca_file = int(port), bool(tls), ca_file
        if tls:
            self.tls_insecure = False
        if host:
            self.server_ip = host
        print(f"[transport] reconnecting {'encrypted' if tls else 'not encrypted'} on port {port}")
        loop = self._loop
        if loop is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(self._reconnect.set)
            except RuntimeError:
                pass

    async def _subscribe_commands(self, client, retry_every: float = 60.0):
        """Subscribe to our command topic; if the broker refuses, keep the
        connection (events still go out) and try again every minute."""
        warned = False
        while not self._stop.is_set():
            try:
                granted = await client.subscribe(self.command_topic, qos=1)
            except aiomqtt.MqttError:
                return                       # connection is going down; the manager reconnects
            if self._granted(granted):
                print(f"[MQTT] listening for commands on {self.command_topic}")
                return
            if not warned:
                print(f"[MQTT] WARNING: broker refused the command subscription "
                      f"({self.command_topic}) for user '{self.mqtt_user}'. Events are still "
                      f"sent; dashboard commands and online status need the server on v8.6+ "
                      f"(or AGENT_NAME = MQTT_USER in .env). Retrying every {retry_every:.0f}s.")
                warned = True
            await self._wait_or_stop(retry_every)

    @staticmethod
    def _granted(granted) -> bool:
        """SUBACK: QoS 0-2 = accepted; 128 / a failure reason code = refused."""
        for g in granted or []:
            if getattr(g, "is_failure", False):
                return False
            if isinstance(g, int) and g >= 128:
                return False
        return True

    async def _wait_or_stop(self, delay):
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=delay)
        except asyncio.TimeoutError:
            pass

    # ---- command listening + responding ----------------------------------

    async def _listen(self, client):
        """Read command messages and run each one in the background, so a slow
        command (starting an inspector, scanning services) never delays the
        next one — status pings are answered immediately."""
        tasks = set()
        try:
            async for message in client.messages:
                try:
                    payload = json.loads(message.payload.decode())
                except (UnicodeDecodeError, json.JSONDecodeError):
                    print(f"[MQTT] bad command payload: {message.payload!r}")
                    continue
                if not isinstance(payload, dict):
                    continue
                t = asyncio.ensure_future(self._run_command(payload))
                tasks.add(t)
                t.add_done_callback(tasks.discard)
        finally:
            for t in tasks:
                t.cancel()

    async def _run_command(self, payload):
        request_id = payload.get("request_id")
        try:
            if inspect.iscoroutinefunction(self.on_command):
                result = await self.on_command(payload)
            else:
                # blocking work goes to a thread so the MQTT loop stays responsive
                result = await asyncio.to_thread(self.on_command, payload)
        except Exception as e:
            result = {"success": False, "error": str(e)}
        # publish the reply, echoing the request_id for correlation
        await self._respond(request_id, payload.get("command"), result)

    async def _respond(self, request_id, command, result):
        if not self._client:
            return
        reply = json.dumps(
            {"request_id": request_id, "command": command, "result": result},
            default=self._default_serializer,
        )
        if len(reply) > self.MAX_PAYLOAD:
            reply = json.dumps({"request_id": request_id, "command": command,
                                "result": {"success": False,
                                           "error": f"reply too large ({len(reply) // 1024} KB)"}})
        try:
            await self._client.publish(self.response_topic, payload=reply, qos=1)
        except aiomqtt.MqttError as e:
            print(f"[MQTT] failed to publish response: {e}")

    # ---- publishing ------------------------------------------------------

    async def push(self, event, machine_info={}):
        """Publish one event. Raises MqttError if offline so caller can cache."""
        if not self._connected or self._client is None:
            raise aiomqtt.MqttError("not connected")

        payload = {"machine_info": machine_info, "event": event}
        json_string = json.dumps(payload, default=self._default_serializer)
        if len(json_string) > self.MAX_PAYLOAD:
            # the broker drops the connection for oversized messages; one huge
            # event must not take the whole agent offline (and loop via the cache)
            print(f"[MQTT] skipped one {event.get('category') if isinstance(event, dict) else ''} "
                  f"event of {len(json_string) // 1024} KB (broker limit is 1 MB)")
            return
        try:
            await self._client.publish(self.mqtt_topic, payload=json_string, qos=1)
        except aiomqtt.MqttError:
            self._connected = False
            self._reconnect.set()
            raise

    def _default_serializer(self, obj):
        if isinstance(obj, datetime):
            return obj.isoformat()
        if isinstance(obj, bytes):
            return obj.decode("utf-8", errors="ignore")
        raise TypeError(f"Type not serializable: {type(obj)}")