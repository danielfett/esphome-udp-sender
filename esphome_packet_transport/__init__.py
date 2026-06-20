"""
esphome_packet_transport
========================

A pure-Python implementation of the *provider* side of ESPHome's
``packet_transport`` protocol over UDP.  It lets a plain Python script
push sensor / binary-sensor state to one or more ESPHome nodes that have
a ``udp`` packet-transport ``platform`` configured as a consumer.

The wire format, key bytes, padding rules and the (modified, 256-bit-key)
XXTEA cipher were reproduced from the ESPHome source tree:

  * esphome/components/packet_transport/packet_transport.cpp
  * esphome/components/packet_transport/__init__.py   (key = SHA-256(passphrase))
  * esphome/components/xxtea/xxtea.cpp                (MX uses k[(p ^ e) & 7])
  * esphome/components/udp/udp_component.h            (MAX_PACKET_SIZE = 508)

----------------------------------------------------------------------
Matching ESPHome configuration (the receiving node)
----------------------------------------------------------------------

    udp:
      id: udp_in
      # listens on 18511 by default

    packet_transport:
      - platform: udp
        udp_id: udp_in
        # this node is a CONSUMER of "python-sender":
        providers:
          - name: python-sender
            # encryption:                      # optional, must match below
            #   key: "my secret pass phrase"

    sensor:
      - platform: packet_transport
        provider: python-sender
        remote_id: living_room_temp            # == the id you send below
        id: living_room_temp
        name: "Living room temperature"
        internal: false

    binary_sensor:
      - platform: packet_transport
        provider: python-sender
        remote_id: window_open
        id: window_open

Then, from Python::

    from esphome_packet_transport import PacketTransport

    pt = PacketTransport("python-sender", addresses=["192.168.1.50"])
    pt.send(sensors={"living_room_temp": 21.7},
            binary_sensors={"window_open": True})

The ``name`` passed to :class:`PacketTransport` must equal the ``name``
listed under ``providers:`` on the consumer, and each sensor/binary-sensor
key you send must equal the consumer's ``remote_id`` (which itself defaults
to that entity's ``id``).

----------------------------------------------------------------------
Encryption, ping-pong and rolling code
----------------------------------------------------------------------

* ``encryption_key`` (a pass phrase string) enables XXTEA encryption of the
  data section.  It must match the ``encryption: key:`` configured for this
  provider on the consumer.
* If the consumer enables ``ping_pong_enable: true`` for an *encrypted*
  provider, it will reject packets that do not echo its current nonce.  Call
  :meth:`PacketTransport.start_ping_listener` to automatically capture and
  echo those nonces, or feed them manually with :meth:`add_pong_key`.
* ``rolling_code=True`` (requires encryption) adds a strictly-monotonic
  64-bit counter to every packet.  Persist :attr:`PacketTransport.rolling_code`
  across restarts so the counter never goes backwards.

This module has no third-party dependencies (standard library only).
"""

from __future__ import annotations

import hashlib
import socket
import struct
import threading
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

__all__ = [
    "PacketTransport",
    "encode_packets",
    "decode_packet",
    "xxtea_encrypt",
    "xxtea_decrypt",
    "derive_key",
    "DEFAULT_PORT",
    "MAX_PACKET_SIZE",
]

# --------------------------------------------------------------------------
# Protocol constants (from packet_transport.cpp / udp_component.h)
# --------------------------------------------------------------------------

MAGIC_NUMBER = 0x4553           # data packet
MAGIC_PING = 0x5048             # ping (challenge) packet

# enum DataKey
ZERO_FILL_KEY = 0
DATA_KEY = 1
SENSOR_KEY = 2
BINARY_SENSOR_KEY = 3
PING_KEY = 4
ROLLING_CODE_KEY = 5

DEFAULT_PORT = 18511            # udp component default listen/broadcast port
MAX_PACKET_SIZE = 508          # udp::MAX_PACKET_SIZE
MAX_PING_KEYS = 4              # packet_transport.cpp MAX_PING_KEYS

_U32 = 0xFFFFFFFF


def _round4(value: int) -> int:
    """Round *value* up to the next multiple of 4 (matches round4() in C++)."""
    return (value + 3) & ~3


# --------------------------------------------------------------------------
# XXTEA  (ESPHome variant: 256-bit / 8-word key, MX indexes k[(p ^ e) & 7])
# --------------------------------------------------------------------------

_DELTA = 0x9E3779B9


def derive_key(passphrase: Union[str, bytes]) -> Tuple[int, ...]:
    """Return the 8-word (256-bit) XXTEA key ESPHome derives from a pass phrase.

    ESPHome computes ``list(hashlib.sha256(passphrase.encode()).digest())`` and
    casts those 32 bytes to ``uint32_t[8]`` (little-endian on the MCU).
    """
    if isinstance(passphrase, str):
        passphrase = passphrase.encode()
    digest = hashlib.sha256(passphrase).digest()
    return struct.unpack("<8I", digest)


def _mx(sum_: int, y: int, z: int, p: int, e: int, k: Sequence[int]) -> int:
    a = (((z >> 5) ^ ((y << 2) & _U32)) + ((y >> 3) ^ ((z << 4) & _U32))) & _U32
    b = ((sum_ ^ y) + (k[(p ^ e) & 7] ^ z)) & _U32
    return (a ^ b) & _U32


def xxtea_encrypt(v: List[int], k: Sequence[int]) -> List[int]:
    """Encrypt the list of uint32 words *v* in place (and return it).

    *k* must be a sequence of at least 8 uint32 words (see :func:`derive_key`).
    Mirrors ``esphome::xxtea::encrypt`` exactly, including the n == 1 behaviour.
    """
    n = len(v)
    if n == 0:
        return v
    q = 6 + 52 // n
    sum_ = 0
    z = v[n - 1]
    for _ in range(q):
        sum_ = (sum_ + _DELTA) & _U32
        e = sum_ >> 2
        for p in range(0, n - 1):
            y = v[p + 1]
            v[p] = (v[p] + _mx(sum_, y, z, p, e, k)) & _U32
            z = v[p]
        p = n - 1
        y = v[0]
        v[n - 1] = (v[n - 1] + _mx(sum_, y, z, p, e, k)) & _U32
        z = v[n - 1]
    return v


def xxtea_decrypt(v: List[int], k: Sequence[int]) -> List[int]:
    """Inverse of :func:`xxtea_encrypt` (in place, returns *v*)."""
    n = len(v)
    if n == 0:
        return v
    q = 6 + 52 // n
    sum_ = (q * _DELTA) & _U32
    y = v[0]
    for _ in range(q):
        e = sum_ >> 2
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _mx(sum_, y, z, p, e, k)) & _U32
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _mx(sum_, y, z, 0, e, k)) & _U32
        y = v[0]
        sum_ = (sum_ - _DELTA) & _U32
    return v


def _encrypt_bytes(data: bytes, key: Sequence[int]) -> bytes:
    """XXTEA-encrypt *data* (length must be a multiple of 4) -> bytes."""
    assert len(data) % 4 == 0
    words = list(struct.unpack("<%dI" % (len(data) // 4), data))
    xxtea_encrypt(words, key)
    return struct.pack("<%dI" % len(words), *words)


def _decrypt_bytes(data: bytes, key: Sequence[int]) -> bytes:
    assert len(data) % 4 == 0
    words = list(struct.unpack("<%dI" % (len(data) // 4), data))
    xxtea_decrypt(words, key)
    return struct.pack("<%dI" % len(words), *words)


# --------------------------------------------------------------------------
# Encoding
# --------------------------------------------------------------------------

def _add_str(buf: bytearray, s: Union[str, bytes]) -> None:
    """Append a length-prefixed string (1 length byte + bytes), like add(vec, char*)."""
    if isinstance(s, str):
        s = s.encode()
    if len(s) > 255:
        raise ValueError("string/id exceeds 255 bytes: %r" % (s,))
    buf.append(len(s))
    buf.extend(s)


def _build_header(name: Union[str, bytes]) -> bytes:
    """MAGIC_NUMBER + length-prefixed name, zero-padded to a 4-byte boundary."""
    if isinstance(name, str):
        name = name.encode()
    if len(name) > 255:
        raise ValueError("device name exceeds 255 chars")
    h = bytearray()
    h += struct.pack("<H", MAGIC_NUMBER)
    _add_str(h, name)
    while len(h) & 0x3:
        h.append(0)
    return bytes(h)


def _sensor_entry_len(name: bytes) -> int:
    # SENSOR_KEY(1) + float(4) + namelen(1) + name
    return 1 + 4 + 1 + len(name)


def _binary_entry_len(name: bytes) -> int:
    # BINARY_SENSOR_KEY(1) + bool(1) + namelen(1) + name
    return 1 + 1 + 1 + len(name)


def encode_packets(
    name: Union[str, bytes],
    sensors: Optional[Mapping[str, float]] = None,
    binary_sensors: Optional[Mapping[str, bool]] = None,
    *,
    encryption_key: Optional[Sequence[int]] = None,
    rolling_code: Optional[Tuple[int, int]] = None,
    pong_keys: Optional[Iterable[int]] = None,
    max_packet_size: int = MAX_PACKET_SIZE,
) -> Tuple[List[bytes], Optional[Tuple[int, int]]]:
    """Build one or more ready-to-send UDP datagrams.

    Returns ``(packets, next_rolling_code)``.  ``next_rolling_code`` is the
    64-bit ``(low, high)`` value to use for the next call when *rolling_code*
    was supplied (it is incremented once per emitted packet, exactly like the
    C++ ``increment_code_()``); otherwise it is ``None``.

    *encryption_key* is an 8-word key from :func:`derive_key` (or ``None``).
    *rolling_code* is the starting ``(low, high)`` tuple or ``None``.
    *pong_keys* are nonces (uint32) to echo for ping-pong.
    """
    sensors = dict(sensors or {})
    binary_sensors = dict(binary_sensors or {})
    pong_keys = list(pong_keys or [])[:MAX_PING_KEYS]

    header = _build_header(name)
    header_len = _round4(len(header))
    encrypted = encryption_key is not None

    packets: List[bytes] = []
    code = rolling_code  # mutable (low, high)

    def new_data() -> bytearray:
        nonlocal code
        d = bytearray()
        if code is not None:
            d.append(ROLLING_CODE_KEY)
            d += struct.pack("<II", code[0] & _U32, code[1] & _U32)
            # increment_code_(): ++low, carry into high
            low = (code[0] + 1) & _U32
            high = code[1] if low != 0 else (code[1] + 1) & _U32
            code = (low, high)
        else:
            d.append(DATA_KEY)
        for key in pong_keys:
            d.append(PING_KEY)
            d += struct.pack("<I", key & _U32)
        return d

    data = new_data()

    def flush() -> None:
        nonlocal data
        # The C++ flush_() skips empty/sending checks we don't model here, but
        # it never emits a packet whose data section is just the preamble with
        # nothing to report unless something was added.  We mirror "emit what we
        # have"; an all-empty update still produces a single keep-alive packet.
        payload = bytes(data)
        payload += b"\x00" * (_round4(len(payload)) - len(payload))  # ZERO_FILL pad
        if encrypted:
            payload = _encrypt_bytes(payload, encryption_key)
        packets.append(header + payload)

    def would_overflow(entry_len: int) -> bool:
        return header_len + _round4(len(data) + entry_len) > max_packet_size

    for sid, value in sensors.items():
        sid_b = sid.encode() if isinstance(sid, str) else sid
        if would_overflow(_sensor_entry_len(sid_b)):
            flush()
            data = new_data()
        data.append(SENSOR_KEY)
        data += struct.pack("<f", float(value))
        _add_str(data, sid_b)

    for bid, value in binary_sensors.items():
        bid_b = bid.encode() if isinstance(bid, str) else bid
        if would_overflow(_binary_entry_len(bid_b)):
            flush()
            data = new_data()
        data.append(BINARY_SENSOR_KEY)
        data.append(1 if value else 0)
        _add_str(data, bid_b)

    flush()
    return packets, code


# --------------------------------------------------------------------------
# Decoding (useful for tests, and for parsing incoming PING requests)
# --------------------------------------------------------------------------

class DecodeError(ValueError):
    pass


def decode_packet(
    packet: bytes,
    *,
    encryption_key: Optional[Sequence[int]] = None,
) -> dict:
    """Decode a packet produced by ESPHome (or by :func:`encode_packets`).

    Returns a dict with keys: ``type`` ("data" | "ping"), ``name``, and for
    data packets ``sensors`` (name->float), ``binary_sensors`` (name->bool),
    ``ping_keys`` (list[int]) and ``rolling_code`` ((low, high) or None).
    Mainly intended for round-trip testing and for reading the consumer's
    ping challenges.
    """
    if len(packet) < 3:
        raise DecodeError("packet too short")
    (magic,) = struct.unpack_from("<H", packet, 0)
    pos = 2
    if magic not in (MAGIC_NUMBER, MAGIC_PING):
        raise DecodeError("bad magic 0x%04X" % magic)
    nlen = packet[pos]
    pos += 1
    if nlen == 0 or pos + nlen > len(packet):
        raise DecodeError("bad name length")
    name = packet[pos:pos + nlen].decode(errors="replace")
    pos += nlen

    if magic == MAGIC_PING:
        if pos + 4 > len(packet):
            raise DecodeError("bad ping request")
        (key,) = struct.unpack_from("<I", packet, pos)
        return {"type": "ping", "name": name, "ping_key": key}

    # data packet: align to a 4-byte boundary, then (optionally) decrypt
    if pos % 4:
        pos += 4 - (pos % 4)
    body = packet[pos:]
    if len(body) % 4:
        raise DecodeError("bad payload length %d" % len(body))
    if encryption_key is not None:
        body = _decrypt_bytes(body, encryption_key)

    result = {
        "type": "data",
        "name": name,
        "sensors": {},
        "binary_sensors": {},
        "ping_keys": [],
        "rolling_code": None,
    }

    i = 0
    n = len(body)
    if i >= n:
        raise DecodeError("empty body")
    first = body[i]
    i += 1
    if first == ROLLING_CODE_KEY:
        if i + 8 > n:
            raise DecodeError("rolling code needs 8 bytes")
        low, high = struct.unpack_from("<II", body, i)
        i += 8
        result["rolling_code"] = (low, high)
    elif first != DATA_KEY:
        raise DecodeError("expected DATA_KEY or ROLLING_CODE_KEY, got %d" % first)

    while i < n:
        key = body[i]
        if key == ZERO_FILL_KEY:
            i += 1
            continue
        i += 1
        if key == PING_KEY:
            if i + 4 > n:
                raise DecodeError("truncated ping key")
            (val,) = struct.unpack_from("<I", body, i)
            i += 4
            result["ping_keys"].append(val)
        elif key == SENSOR_KEY:
            if i + 4 > n:
                raise DecodeError("truncated sensor value")
            (val,) = struct.unpack_from("<f", body, i)
            i += 4
            sid, i = _read_str(body, i)
            result["sensors"][sid] = val
        elif key == BINARY_SENSOR_KEY:
            if i + 1 > n:
                raise DecodeError("truncated binary value")
            val = body[i]
            i += 1
            bid, i = _read_str(body, i)
            result["binary_sensors"][bid] = bool(val)
        else:
            raise DecodeError("unknown key %d at offset %d" % (key, i - 1))
    return result


def _read_str(body: bytes, i: int) -> Tuple[str, int]:
    if i >= len(body):
        raise DecodeError("truncated string length")
    ln = body[i]
    i += 1
    if i + ln > len(body):
        raise DecodeError("truncated string")
    return body[i:i + ln].decode(errors="replace"), i + ln


# --------------------------------------------------------------------------
# High-level sender
# --------------------------------------------------------------------------

class PacketTransport:
    """A UDP packet-transport *provider* that sends sensor state to ESPHome.

    Parameters
    ----------
    name:
        Provider name.  Must match a ``name`` under ``providers:`` on the
        consumer node.
    addresses:
        Iterable of destination IPv4 addresses.  Defaults to the local
        broadcast address ``255.255.255.255`` (matching ESPHome's default).
        Use the node's unicast IP for point-to-point, or a multicast group.
    port:
        Destination UDP port (the consumer's ``listen_port``).  Default 18511.
    encryption_key:
        Pass phrase string enabling XXTEA encryption, or ``None`` for plain
        text.  Must match the consumer's ``encryption: key:`` for this provider.
    rolling_code:
        If true, include a monotonic 64-bit rolling code (requires
        ``encryption_key``).  Seed/persist via ``rolling_code_start`` and the
        :attr:`rolling_code` property.
    rolling_code_start:
        Starting ``(low, high)`` tuple or an int.  Persist the value of
        :attr:`rolling_code` between runs so it never decreases.
    ping_pong:
        Reserved/clarity flag; ping-pong is driven by :meth:`start_ping_listener`
        or :meth:`add_pong_key`.  Not required for plain-text providers.
    max_packet_size:
        Override the chunking threshold (default 508 = ESPHome UDP limit).
    sock:
        Optional pre-created datagram socket (mainly for testing).
    """

    def __init__(
        self,
        name: str,
        *,
        addresses: Sequence[str] = ("255.255.255.255",),
        port: int = DEFAULT_PORT,
        encryption_key: Optional[str] = None,
        rolling_code: bool = False,
        rolling_code_start: Union[int, Tuple[int, int]] = 0,
        ping_pong: bool = False,
        max_packet_size: int = MAX_PACKET_SIZE,
        sock: Optional[socket.socket] = None,
    ) -> None:
        if len(name.encode()) > 255:
            raise ValueError("name too long")
        if rolling_code and encryption_key is None:
            raise ValueError("rolling_code requires encryption_key")

        self.name = name
        self.addresses = list(addresses)
        self.port = int(port)
        self.max_packet_size = int(max_packet_size)
        self._key = derive_key(encryption_key) if encryption_key is not None else None
        self._use_rolling = bool(rolling_code)
        self.ping_pong = bool(ping_pong)

        if isinstance(rolling_code_start, int):
            self._code: Optional[Tuple[int, int]] = (
                rolling_code_start & _U32,
                (rolling_code_start >> 32) & _U32,
            ) if rolling_code else None
        else:
            self._code = tuple(rolling_code_start) if rolling_code else None

        self._pong_keys: "dict[str, int]" = {}
        self._lock = threading.Lock()

        self._owns_sock = sock is None
        if sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            except OSError:
                pass
        self._sock = sock

        self._listener_thread: Optional[threading.Thread] = None
        self._listener_stop: Optional[threading.Event] = None
        self._listener_sock: Optional[socket.socket] = None

    # -- rolling code state ------------------------------------------------

    @property
    def rolling_code(self) -> Optional[int]:
        """Current 64-bit rolling code as an int (persist this between runs)."""
        if self._code is None:
            return None
        return (self._code[1] << 32) | self._code[0]

    @rolling_code.setter
    def rolling_code(self, value: int) -> None:
        self._code = (value & _U32, (value >> 32) & _U32)

    # -- ping-pong ---------------------------------------------------------

    def add_pong_key(self, provider_name: str, key: int) -> None:
        """Register a nonce (from a consumer's PING) to echo in future packets.

        At most :data:`MAX_PING_KEYS` distinct providers are echoed, matching
        the firmware limit.
        """
        with self._lock:
            if provider_name not in self._pong_keys and len(self._pong_keys) >= MAX_PING_KEYS:
                # Drop oldest to stay within the firmware's 4-key cap.
                oldest = next(iter(self._pong_keys))
                del self._pong_keys[oldest]
            self._pong_keys[provider_name] = key & _U32

    def _current_pong_keys(self) -> List[int]:
        with self._lock:
            return list(self._pong_keys.values())

    def start_ping_listener(self, bind_address: str = "0.0.0.0") -> None:
        """Listen for PING challenges and auto-echo them (background thread).

        Needed only if the consumer enables ``ping_pong_enable: true`` for an
        encrypted provider.  Binds a UDP socket to ``(bind_address, port)``.
        """
        if self._listener_thread is not None:
            return
        lsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind((bind_address, self.port))
        lsock.settimeout(0.5)
        self._listener_sock = lsock
        self._listener_stop = threading.Event()

        def run() -> None:
            assert self._listener_stop is not None
            while not self._listener_stop.is_set():
                try:
                    data, _addr = lsock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    info = decode_packet(data)
                except DecodeError:
                    continue
                if info.get("type") == "ping" and info["name"] != self.name:
                    self.add_pong_key(info["name"], info["ping_key"])

        self._listener_thread = threading.Thread(
            target=run, name="esphome-ping-listener", daemon=True
        )
        self._listener_thread.start()

    def stop_ping_listener(self) -> None:
        if self._listener_stop is not None:
            self._listener_stop.set()
        if self._listener_sock is not None:
            try:
                self._listener_sock.close()
            except OSError:
                pass
        if self._listener_thread is not None:
            self._listener_thread.join(timeout=2.0)
        self._listener_thread = None
        self._listener_stop = None
        self._listener_sock = None

    # -- building / sending ------------------------------------------------

    def build_packets(
        self,
        sensors: Optional[Mapping[str, float]] = None,
        binary_sensors: Optional[Mapping[str, bool]] = None,
    ) -> List[bytes]:
        """Return the raw datagrams that :meth:`send` would transmit.

        Advances the rolling code as a side effect (one step per packet), so
        each call consumes codes exactly as a real transmission would.
        """
        with self._lock:
            code = self._code
        packets, next_code = encode_packets(
            self.name,
            sensors,
            binary_sensors,
            encryption_key=self._key,
            rolling_code=code,
            pong_keys=self._current_pong_keys(),
            max_packet_size=self.max_packet_size,
        )
        if self._use_rolling:
            with self._lock:
                self._code = next_code
        return packets

    def send(
        self,
        sensors: Optional[Mapping[str, float]] = None,
        binary_sensors: Optional[Mapping[str, bool]] = None,
    ) -> int:
        """Encode and transmit one update.

        Returns the number of datagrams sent (>1 only if the payload had to be
        split across multiple packets).  All configured *addresses* receive
        every packet.
        """
        packets = self.build_packets(sensors, binary_sensors)
        for pkt in packets:
            for addr in self.addresses:
                self._sock.sendto(pkt, (addr, self.port))
        return len(packets)

    # convenience single-entity helpers
    def send_sensor(self, sensor_id: str, value: float) -> int:
        return self.send(sensors={sensor_id: value})

    def send_binary_sensor(self, sensor_id: str, value: bool) -> int:
        return self.send(binary_sensors={sensor_id: value})

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        self.stop_ping_listener()
        if self._owns_sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def __enter__(self) -> "PacketTransport":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


if __name__ == "__main__":
    import argparse
    import time

    p = argparse.ArgumentParser(description="Send ESPHome packet-transport sensor data over UDP")
    p.add_argument("name", help="provider name (matches providers: name on the node)")
    p.add_argument("--address", "-a", action="append", default=None,
                   help="destination IP (repeatable); default 255.255.255.255")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--key", default=None, help="encryption pass phrase")
    p.add_argument("--sensor", "-s", action="append", default=[],
                   metavar="ID=VALUE", help="numeric sensor, e.g. -s temp=21.5")
    p.add_argument("--binary", "-b", action="append", default=[],
                   metavar="ID=VALUE", help="binary sensor, e.g. -b door=on")
    p.add_argument("--interval", type=float, default=0.0,
                   help="repeat every N seconds (0 = send once)")
    args = p.parse_args()

    def parse_bool(s: str) -> bool:
        return s.strip().lower() in ("1", "true", "on", "yes", "y")

    sensors = {}
    for item in args.sensor:
        k, _, v = item.partition("=")
        sensors[k] = float(v)
    binaries = {}
    for item in args.binary:
        k, _, v = item.partition("=")
        binaries[k] = parse_bool(v)

    pt = PacketTransport(
        args.name,
        addresses=args.address or ["255.255.255.255"],
        port=args.port,
        encryption_key=args.key,
    )
    try:
        while True:
            count = pt.send(sensors=sensors, binary_sensors=binaries)
            print("sent %d packet(s) to %s:%d" % (count, args.address or ["255.255.255.255"], args.port))
            if args.interval <= 0:
                break
            time.sleep(args.interval)
    finally:
        pt.close()
