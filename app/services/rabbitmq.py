"""RabbitMQ connector utilities (no broker deployment included).

This module provides simple helper functions to publish and receive
messages from RabbitMQ queues using pika. It is intentionally minimal
and self-contained so it can be used by services without adding a
RabbitMQ instance to docker-compose.

Environment variables (either use `RABBITMQ_URL` or individual fields):
- RABBITMQ_URL: amqp(s)://user:pass@host:port/vhost
- RABBITMQ_HOST (default: rabbitmq)
- RABBITMQ_PORT (default: 5672)
- RABBITMQ_USER (default: guest)
- RABBITMQ_PASSWORD (default: guest)
- RABBITMQ_VHOST (default: /)
- RABBITMQ_SSL (default: false)

Example:
    from app.services.rabbitmq import publish_message

    publish_message("alerts", {"id": 1, "status": "new"})
"""

from __future__ import annotations

import json
import logging
import os
import ssl
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple, Union

import pika

logger = logging.getLogger(__name__)


def _basic_properties_kwargs(properties: Optional[pika.BasicProperties]) -> dict:
    if not properties:
        return {}

    fields = (
        "content_type",
        "content_encoding",
        "headers",
        "delivery_mode",
        "priority",
        "correlation_id",
        "reply_to",
        "expiration",
        "message_id",
        "timestamp",
        "type",
        "user_id",
        "app_id",
        "cluster_id",
    )
    return {
        field: getattr(properties, field)
        for field in fields
        if getattr(properties, field, None) is not None
    }


def _clone_properties(properties: Optional[pika.BasicProperties]) -> pika.BasicProperties:
    return pika.BasicProperties(**_basic_properties_kwargs(properties))


def _get_connection_parameters() -> pika.ConnectionParameters:
    url = os.getenv("RABBITMQ_URL")
    if url:
        try:
            params = pika.URLParameters(url)
            return params
        except Exception as e:
            logger.warning(f"Invalid RABBITMQ_URL, falling back to discrete settings: {e}")

    host = os.getenv("RABBITMQ_HOST", "rabbitmq")
    port = int(os.getenv("RABBITMQ_PORT", "5672"))
    user = os.getenv("RABBITMQ_USER") or os.getenv("RABBITMQ_USERNAME") or "guest"
    password = os.getenv("RABBITMQ_PASSWORD", "guest")
    vhost = os.getenv("RABBITMQ_VHOST", "/")
    use_ssl = os.getenv("RABBITMQ_SSL", "false").lower() in ("true", "1", "yes")
    heartbeat = int(os.getenv("RABBITMQ_HEARTBEAT", "600"))
    socket_timeout = int(os.getenv("RABBITMQ_SOCKET_TIMEOUT", str(max(heartbeat, 60))))

    credentials = pika.PlainCredentials(user, password)

    ssl_options = None
    if use_ssl:
        context = ssl.create_default_context()
        ssl_options = pika.SSLOptions(context, host)

    params = pika.ConnectionParameters(
        host=host,
        port=port,
        virtual_host=vhost,
        credentials=credentials,
        ssl_options=ssl_options,
        # Important: consumers may do long-running processing (LLM calls, SIEM queries).
        # If the heartbeat is too low, RabbitMQ can close the connection while the
        # callback is still running, causing basic_ack() to fail and the consumer
        # to stop.
        heartbeat=heartbeat,
        connection_attempts=3,
        retry_delay=2.0,
        blocked_connection_timeout=30,
        socket_timeout=socket_timeout,
    )
    return params


def _published_ids(body: Any) -> str:
    """The x_run_id, bundle id and TLP of a dict message, for the "Published
    message" log line: ", x_run_id=..., bundle_id=bundle--...[, tlp=TLP:...]".
    A message that wraps a bundle (the GNN request) shows that bundle's id."""
    if not isinstance(body, dict):
        return ""
    bundle = body if body.get("type") == "bundle" else body.get("bundle")
    bundle = bundle if isinstance(bundle, dict) else {}
    run_id = body.get("x_run_id") or bundle.get("x_run_id")
    tlp = sorted({
        str(o.get("name") or f"TLP:{(o.get('definition') or {}).get('tlp', '')}").upper()
        for o in bundle.get("objects") or []
        if isinstance(o, dict) and o.get("type") == "marking-definition"
        and (str(o.get("name") or "").upper().startswith("TLP:") or (o.get("definition") or {}).get("tlp"))
    })
    return (f", x_run_id={run_id if run_id not in (None, '') else 'none'}, bundle_id={bundle.get('id') or 'none'}"
            + (f", tlp={','.join(tlp)}" if tlp else ""))


def publish_message(
    queue: str,
    body: Union[str, bytes, dict],
    durable: bool = True,
    persistent: bool = True,
    declare: bool = True,
    properties: Optional[dict] = None,
    compact: bool = False,
) -> None:
    """Publish a message to a queue.

    - queue: queue name
    - body: str|bytes|dict; dict is JSON-serialized
    - durable: declare queue durable
    - persistent: set delivery_mode=2 (persist to disk)
    - declare: declare queue before publish (safe default)
    - compact: serialize a dict body without the spaces json.dumps puts after
      "," and ":" (same JSON, about 4% fewer bytes). Used for doa_rm/doa_fa;
      every other caller keeps the default bytes.

    The log line names the message's x_run_id, bundle id and TLP marking
    (_published_ids); the message itself is not touched.
    """
    params = _get_connection_parameters()
    connection = pika.BlockingConnection(params)
    try:
        channel = connection.channel()
        if declare:
            channel.queue_declare(queue=queue, durable=durable)

        property_values = dict(properties or {})
        if persistent and "delivery_mode" not in property_values:
            property_values["delivery_mode"] = 2

        separators = (",", ":") if compact else None
        if isinstance(body, dict):
            payload = json.dumps(body, separators=separators).encode("utf-8")
            property_values.setdefault("content_type", "application/json")
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        elif isinstance(body, (bytes, bytearray)):
            payload = bytes(body)
        else:
            payload = json.dumps(body, separators=separators).encode("utf-8")
            property_values.setdefault("content_type", "application/json")

        message_properties = pika.BasicProperties(**property_values)

        channel.basic_publish(exchange="", routing_key=queue, body=payload, properties=message_properties)
        logger.info(f"Published message to queue '{queue}' ({len(payload)} bytes{_published_ids(body)})")
    finally:
        try:
            connection.close()
        except Exception:
            pass


def receive_matching(
    queue: str,
    matcher: Callable[[bytes, pika.spec.Basic.Deliver, pika.spec.BasicProperties], bool],
    timeout_seconds: int = 60,
    poll_interval_ms: int = 500,
    declare: bool = True,
    durable: bool = True,
    discard: Optional[Callable[[bytes, pika.spec.Basic.Deliver, pika.spec.BasicProperties], bool]] = None,
    requeue_each_pass: bool = False,
) -> Optional[Tuple[bytes, pika.spec.Basic.Deliver, pika.spec.BasicProperties]]:
    """Receive the first message matching the predicate and preserve unmatched messages.

    Unmatched messages are acknowledged temporarily and re-published before returning so
    callers can safely wait for a specific correlation id on a shared queue.
    *discard*: an unmatched message it accepts is acknowledged and not re-published.
    *requeue_each_pass*: unmatched messages go back whenever the queue is empty, not only when
    the wait ends, so a consumer waiting on the same queue at the same time sees them.

    Connection errors during the poll window trigger an automatic reconnect so that
    long-running polls (e.g. GNN 300 s timeout) survive transient broker disconnections.
    ``connection.sleep()`` is used instead of ``time.sleep()`` so pika can process
    heartbeat frames during the idle period between polls.
    """
    deadline = time.monotonic() + max(0, timeout_seconds)
    deferred_messages: list[tuple[bytes, pika.BasicProperties]] = []

    def _connect() -> tuple:
        params = _get_connection_parameters()
        conn = pika.BlockingConnection(params)
        ch = conn.channel()
        if declare:
            ch.queue_declare(queue=queue, durable=durable)
        return conn, ch

    def _requeue_deferred(ch) -> None:
        """Re-publish ack'd-but-not-matched messages back to the queue."""
        for deferred_body, deferred_props in deferred_messages:
            try:
                ch.basic_publish(
                    exchange="",
                    routing_key=queue,
                    body=deferred_body,
                    properties=deferred_props,
                )
            except Exception as _exc:
                logger.warning("receive_matching: failed to re-queue deferred message: %s", _exc)

    connection, channel = _connect()
    try:
        while time.monotonic() <= deadline:
            try:
                method_frame, properties, body = channel.basic_get(queue, auto_ack=False)
            except Exception as _conn_exc:
                logger.warning(
                    "receive_matching: broker connection error during poll — reconnecting: %s", _conn_exc
                )
                try:
                    connection.close()
                except Exception:
                    pass
                if time.monotonic() >= deadline:
                    return None
                try:
                    connection, channel = _connect()
                    _requeue_deferred(channel)
                    deferred_messages.clear()
                    logger.info("receive_matching: reconnected and re-queued deferred messages")
                except Exception as _reconn_exc:
                    logger.error("receive_matching: reconnect failed: %s", _reconn_exc)
                    return None
                continue

            if not method_frame:
                if requeue_each_pass and deferred_messages:
                    _requeue_deferred(channel)
                    deferred_messages.clear()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sleep_s = min(poll_interval_ms / 1000, remaining)
                try:
                    connection.sleep(sleep_s)
                except Exception:
                    time.sleep(sleep_s)
                continue

            if matcher(body, method_frame, properties):
                channel.basic_ack(method_frame.delivery_tag)
                _requeue_deferred(channel)
                return body, method_frame, properties

            if discard is not None and discard(body, method_frame, properties):
                channel.basic_ack(method_frame.delivery_tag)
                continue
            deferred_messages.append((body, _clone_properties(properties)))
            channel.basic_ack(method_frame.delivery_tag)

        _requeue_deferred(channel)
        return None
    finally:
        try:
            connection.close()
        except Exception:
            pass


def consume(
    queue: str,
    on_message: Callable[[bytes, pika.spec.Basic.Deliver, pika.spec.BasicProperties, pika.BlockingConnection, pika.adapters.blocking_connection.BlockingChannel], None],
    prefetch: int = 10,
    auto_ack: bool = False,
    declare: bool = True,
    block: bool = True,
) -> None:
    """Consume messages from a queue using a callback.

    on_message(body, method, properties, connection, channel)
    Set block=False to set up the consumer without starting the loop.
    """
    params = _get_connection_parameters()
    connection = pika.BlockingConnection(params)
    channel = connection.channel()
    if declare:
        channel.queue_declare(queue=queue, durable=True)
    channel.basic_qos(prefetch_count=prefetch)

    def _callback(ch, method, properties, body):
        # Long-running handlers (a full DOA workflow can take several minutes
        # while it waits on the GNN poll + SIEM enrichment) must NOT run inline
        # on the pika I/O thread: doing so blocks ``start_consuming`` so no
        # heartbeat frames are sent, the broker drops the connection, and the
        # consumer silently stops receiving further alerts (half-open socket).
        # Instead we execute ``on_message`` on a worker thread and ack/nack via
        # ``add_callback_threadsafe`` once it finishes, keeping the I/O loop free
        # to service heartbeats throughout.  ``prefetch`` bounds in-flight work
        # (the trigger consumer uses prefetch=1 for strictly serial processing).
        delivery_tag = method.delivery_tag

        def _ack():
            try:
                ch.basic_ack(delivery_tag)
            except Exception as ack_exc:  # noqa: BLE001
                logger.warning("basic_ack failed for delivery_tag=%s: %s", delivery_tag, ack_exc)

        def _nack():
            try:
                ch.basic_nack(delivery_tag, requeue=True)
            except Exception as nack_exc:  # noqa: BLE001
                logger.warning("basic_nack failed for delivery_tag=%s: %s", delivery_tag, nack_exc)

        def _work():
            try:
                on_message(body, method, properties, connection, ch)
                if not auto_ack:
                    connection.add_callback_threadsafe(_ack)
            except Exception as e:  # noqa: BLE001
                logger.exception(f"Error in on_message callback: {e}")
                if not auto_ack:
                    connection.add_callback_threadsafe(_nack)

        threading.Thread(
            target=_work, daemon=True, name=f"rmq-worker-{queue}"
        ).start()

    channel.basic_consume(queue=queue, on_message_callback=_callback, auto_ack=auto_ack)

    if block:
        try:
            channel.start_consuming()
        finally:
            try:
                connection.close()
            except Exception:
                pass


def drain_queue(queue: str, declare: bool = True, durable: bool = True) -> int:
    """Consume and discard all messages currently in *queue* (single pass).

    Returns the count of messages discarded.  Used by the GNN opencti transport
    to purge stale GNN results from previous runs before starting a new poll,
    so old messages are never mistaken for the current run’s response.

    Safe to call even when the queue is empty or the broker is unreachable
    (returns 0 in both cases).
    """
    try:
        params = _get_connection_parameters()
        connection = pika.BlockingConnection(params)
    except Exception as exc:
        logger.debug("drain_queue: cannot connect to broker: %s", exc)
        return 0
    discarded = 0
    try:
        channel = connection.channel()
        if declare:
            try:
                channel.queue_declare(queue=queue, durable=durable)
            except Exception:
                pass
        while True:
            method_frame, _props, _body = channel.basic_get(queue, auto_ack=True)
            if not method_frame:
                break
            discarded += 1
        if discarded:
            logger.info("drain_queue: discarded %d stale message(s) from '%s'", discarded, queue)
        return discarded
    finally:
        try:
            connection.close()
        except Exception:
            pass


def get_queue_status(queue: str) -> Optional[Dict[str, Any]]:
    """Return live ``message_count`` and ``consumer_count`` for ``queue``.

    Uses ``queue_declare(passive=True)`` so it does not create the queue.
    Returns ``None`` if the queue does not exist or the broker is unreachable.
    Useful for fast-fail probes (e.g., skip GNN poll when no consumer is
    listening on the response queue, or when worker is offline).
    """
    try:
        params = _get_connection_parameters()
        connection = pika.BlockingConnection(params)
    except Exception as exc:
        logger.debug("get_queue_status: cannot connect to broker: %s", exc)
        return None
    try:
        channel = connection.channel()
        try:
            method = channel.queue_declare(queue=queue, durable=True, passive=True)
        except Exception as exc:
            logger.debug("get_queue_status: queue '%s' inspect failed: %s", queue, exc)
            return None
        return {
            "queue": queue,
            "message_count": getattr(method.method, "message_count", 0),
            "consumer_count": getattr(method.method, "consumer_count", 0),
        }
    finally:
        try:
            connection.close()
        except Exception:
            pass
