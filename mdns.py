"""Receive public unicast DNS questions forwarded to UDP/5353."""

import socket
import struct
from collections import OrderedDict


def first_question(packet):
    if len(packet) < 12:
        raise ValueError("short header")
    _, flags, questions = struct.unpack_from("!HHH", packet)
    if flags & 0x8000:
        return None
    if not questions:
        raise ValueError("no questions")
    # The first QNAME starts immediately after the header, so there is no
    # preceding domain name to which a compression pointer could refer.
    offset = 12
    labels = []
    while offset < len(packet):
        size = packet[offset]
        offset += 1
        if size == 0:
            break
        if size > 63 or offset + size >= len(packet) or offset + size - 12 >= 255:
            raise ValueError("invalid name")
        label = packet[offset:offset + size]
        labels.append("".join(chr(b) if 33 <= b <= 126 and b not in (46, 92)
                              else f"\\{b:03d}" for b in label))
        offset += size
    if offset + 4 > len(packet):
        raise ValueError("short question")
    qtype = struct.unpack_from("!H", packet, offset)[0]
    return ".".join(labels) + ".", qtype, questions


def serve(sock, log_event):
    counts = OrderedDict()
    while True:
        packet, peer = sock.recvfrom(65535)
        fields = dict(ip=peer[0], src_port=peer[1], bytes=len(packet))
        try:
            question = first_question(packet)
        except ValueError as error:
            log_event("mdns_malformed", **fields, reason=str(error))
            continue
        if question is None:
            log_event("mdns_response", **fields)
            continue
        name, qtype, questions = question
        key = (peer, name.lower(), qtype)
        repeats = counts.pop(key, -1) + 1
        counts[key] = repeats
        if len(counts) > 4096:
            counts.popitem(last=False)
        log_event("mdns_query", **fields, qname=name, qtype=qtype,
                  questions=questions, repeats=repeats)


if __name__ == "__main__":
    from scannerbait import log_event

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("0.0.0.0", 5353))
        serve(listener, log_event)
