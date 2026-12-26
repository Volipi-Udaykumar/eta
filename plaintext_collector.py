"""Bounded VXLAN capture and direction-separated TCP reassembly."""

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.vxlan import VXLAN
from scapy.sendrecv import AsyncSniffer

from uctv_demo_client import DemoFlow


class CaptureSettings(Protocol):
    @property
    def interface(self) -> str: ...

    @property
    def wait_seconds(self) -> int: ...

MAX_BYTES = 1024 * 1024
MAX_PACKETS = 4096


@dataclass(frozen=True)
class PlaintextResult:
    status: str
    payload: bytes = b""


def reassemble(segments: list[tuple[int, bytes]]) -> bytes:
    if not segments:
        return b""
    anchor = segments[0][0]
    ordered = sorted((((seq - anchor + 2**31) % 2**32 - 2**31, data)
                      for seq, data in segments), key=lambda item: item[0])
    start = ordered[0][0]
    result = bytearray()
    for seq, data in ordered:
        offset = seq - start
        if offset > len(result):
            raise ValueError("Incomplete TCP capture: sequence gap.")
        overlap = min(len(data), len(result) - offset)
        if result[offset:offset + overlap] != data[:overlap]:
            raise ValueError("Conflicting TCP retransmission.")
        result.extend(data[overlap:])
    return bytes(result)


def collect_plaintext(flow: DemoFlow, config: CaptureSettings,
                      enable: Callable[[], None], *, vni: int | None = None) -> PlaintextResult:
    ready = threading.Event()
    forward: list[tuple[int, bytes]] = []
    reverse: list[tuple[int, bytes]] = []
    total = 0
    limit_exceeded = False
    observed_port: int | None = None
    ambiguous = False
    expected = (flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port)

    def receive(packet):
        nonlocal total, limit_exceeded, observed_port, ambiguous
        outer = packet.getlayer(UDP)
        if outer is None or outer.dport != 4789 or limit_exceeded:
            return
        raw = bytes(outer.payload)
        if len(raw) < 22:
            return
        tunnel = VXLAN(raw)
        if not tunnel.flags & 8:
            return
        if vni is not None and tunnel.vni != vni:
            return
        inner = Ether(bytes(tunnel.payload))
        network = inner.getlayer(IP) or inner.getlayer(IPv6)
        if network is None or not isinstance(network.payload, TCP):
            return
        if isinstance(network, IP) and (network.frag or network.flags & 1):
            return
        tcp = network.payload
        direction = None
        client_port = None
        if (network.src, network.dst, tcp.dport) == (expected[0], expected[1], expected[3]):
            direction, client_port = forward, tcp.sport
        elif (network.src, network.dst, tcp.sport) == (expected[1], expected[0], expected[3]):
            direction, client_port = reverse, tcp.dport
        if flow.src_port is not None and client_port != flow.src_port:
            return
        if direction is None:
            return
        data = bytes(tcp.payload)
        if not data:
            return
        if observed_port is not None and observed_port != client_port:
            ambiguous = True
            return
        observed_port = client_port
        total += len(data)
        if total > MAX_BYTES or len(forward) + len(reverse) >= MAX_PACKETS:
            limit_exceeded = True
            return
        direction.append(((int(tcp.seq) + bool(tcp.flags & 2)) % 2**32, data))

    sniffer = AsyncSniffer(iface=config.interface, filter="udp dst port 4789",
                           store=False, prn=receive, started_callback=ready.set,
                           timeout=config.wait_seconds)
    sniffer.start()
    try:
        if not ready.wait(5):
            raise RuntimeError("Plaintext collector failed to start; check interface and capture privileges.")
        enable()
        sniffer.join()
    finally:
        if sniffer.running:
            sniffer.stop()
        else:
            sniffer.join()
    if limit_exceeded:
        raise ValueError("Plaintext capture exceeded bounded storage limits.")
    if ambiguous:
        raise ValueError("Multiple TCP sessions matched an unknown source port; capture rejected.")
    payload = reassemble(forward)
    reply = reassemble(reverse)
    if reply:
        payload += (b"\n" if payload else b"") + reply
    return PlaintextResult("received" if payload else "no plaintext received", payload)
