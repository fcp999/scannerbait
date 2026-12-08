"""Receive TCP and UDP echo probes without reflecting any data."""

import os
import selectors
import socket
import time
from collections import OrderedDict


def _record(log_event, counts, protocol, peer, size):
    key = (protocol, peer)
    repeats = counts.pop(key, -1) + 1
    counts[key] = repeats
    if len(counts) > 4096:
        counts.popitem(last=False)
    log_event(
        "echo_probe",
        protocol=protocol,
        ip=peer[0],
        src_port=peer[1],
        bytes=size,
        repeats=repeats,
    )


def create_listeners(port, host="0.0.0.0"):
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for listener in (tcp, udp):
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.setblocking(False)
    tcp.listen(128)
    return tcp, udp


def serve(tcp, udp, log_event, stop_event=None, idle_timeout=1.0):
    selector = selectors.DefaultSelector()
    selector.register(tcp, selectors.EVENT_READ, "tcp_listener")
    selector.register(udp, selectors.EVENT_READ, "udp")
    clients = {}
    counts = OrderedDict()

    try:
        while stop_event is None or not stop_event.is_set():
            for key, _ in selector.select(0.1):
                sock = key.fileobj
                if key.data == "udp":
                    packet, peer = udp.recvfrom(65535)
                    _record(log_event, counts, "udp", peer, len(packet))
                    continue
                if key.data == "tcp_listener":
                    conn, peer = tcp.accept()
                    conn.setblocking(False)
                    clients[conn] = (peer, time.monotonic() + idle_timeout)
                    selector.register(conn, selectors.EVENT_READ, "tcp_client")
                    continue

                peer, _ = clients.pop(sock)
                try:
                    packet = sock.recv(65535)
                except BlockingIOError:
                    clients[sock] = (peer, time.monotonic() + idle_timeout)
                    continue
                selector.unregister(sock)
                sock.close()
                _record(log_event, counts, "tcp", peer, len(packet))

            now = time.monotonic()
            for conn, (peer, deadline) in list(clients.items()):
                if deadline > now:
                    continue
                clients.pop(conn)
                selector.unregister(conn)
                conn.close()
                _record(log_event, counts, "tcp", peer, 0)
    finally:
        for conn in list(clients):
            selector.unregister(conn)
            conn.close()
        selector.close()


if __name__ == "__main__":
    from scannerbait import log_event

    port = int(os.environ.get("SCANNERBAIT_ECHO_PORT", "7"))
    tcp_listener, udp_listener = create_listeners(port)
    try:
        serve(tcp_listener, udp_listener, log_event)
    finally:
        tcp_listener.close()
        udp_listener.close()
