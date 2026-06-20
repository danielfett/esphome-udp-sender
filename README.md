# esphome-udp-sender

A pure-Python provider implementation for ESPHome's `packet_transport` protocol over UDP. Send sensor and binary-sensor state from a plain Python script to ESPHome nodes—no dependencies, standard library only.

Your Python process acts as a **provider**; ESPHome nodes are **consumers** that republish the values as normal entities (to Home Assistant, MQTT, or other integrations).

## Installation

Using `uv` (recommended):

```bash
uv pip install esphome-udp-sender
```

Using `pip`:

```bash
pip install esphome-udp-sender
```

From source:

```bash
git clone https://github.com/danielfett/esphome-udp-sender.git
cd esphome-udp-sender
pip install -e .
```

## Quick Start

### ESPHome Side (Consumer)

Flash your ESP32/ESP8266 with this YAML configuration:

```yaml
esphome:
  name: udp-receiver

esp32:
  board: esp32dev

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password

logger:
api:
ota:

# 1) Raw UDP socket (listens on port 18511 by default)
udp:
  id: udp_in

# 2) Packet transport consumer
packet_transport:
  - platform: udp
    udp_id: udp_in
    providers:
      - name: python-sender  # Must match the Python provider name

# 3) Expose received values as entities
sensor:
  - platform: packet_transport
    provider: python-sender
    remote_id: living_room_temp    # Must match Python sender key
    id: living_room_temp
    name: "Living room temperature"
    unit_of_measurement: "°C"

binary_sensor:
  - platform: packet_transport
    provider: python-sender
    remote_id: window_open
    id: window_open
    name: "Window"
```

See [examples/example_node.yaml](examples/example_node.yaml) for a complete configuration.

### Python Side (Provider)

```python
from esphome_packet_transport import PacketTransport

# Create provider (broadcasts on LAN by default, or pass node IP for unicast)
pt = PacketTransport("python-sender", addresses=["192.168.1.50"])

# Send sensor and binary-sensor state
pt.send(
    sensors={"living_room_temp": 21.7, "power_w": 1340.0},
    binary_sensors={"window_open": True},
)

pt.close()
```

See [examples/simple_sender.py](examples/simple_sender.py) for more.

### Command Line

```bash
# Send a one-off reading to node 192.168.1.50
esphome-udp-sender python-sender \
    -a 192.168.1.50 \
    -s living_room_temp=21.7 \
    -b window_open=on \
    --interval 10
```

## Two Critical Rules

1. The `name` you pass to `PacketTransport` **must equal** the `name:` listed under `providers:` on the ESPHome node.
2. Each dictionary key you send **must equal** the ESPHome consumer's `remote_id` (which defaults to that entity's `id:`).

## Security: Encryption, Ping-Pong & Rolling Code

### Encryption (XXTEA-256)

Enable encryption by passing a passphrase (must match ESPHome's `encryption: key:`):

```python
pt = PacketTransport(
    "python-sender",
    addresses=["192.168.1.50"],
    encryption_key="my secret pass phrase"
)
```

The provider name stays in clear text; everything else is encrypted.

### Ping-Pong (Replay Protection)

If the node sets `ping_pong_enable: true` for an encrypted provider, it periodically broadcasts nonces that must be echoed. Call `start_ping_listener()` to auto-echo:

```python
pt = PacketTransport(
    "python-sender",
    encryption_key="secret",
    ping_pong=True
)
pt.start_ping_listener()
pt.send(sensors={"t": 21.0})
pt.close()
```

### Rolling Code (Monotonic Counter)

Requires encryption. Maintains a strictly-monotonic 64-bit counter; the node rejects any code ≤ the last accepted. Persist `pt.rolling_code` across restarts:

```python
def load_last_code():
    try:
        with open("rolling_code.txt") as f:
            return int(f.read())
    except FileNotFoundError:
        return 0

def save_last_code(code):
    with open("rolling_code.txt", "w") as f:
        f.write(str(code))

pt = PacketTransport(
    "python-sender",
    encryption_key="secret",
    rolling_code=True,
    rolling_code_start=load_last_code()
)

pt.send(sensors={"t": 21.0})
save_last_code(pt.rolling_code)
pt.close()
```

## API Reference

### PacketTransport

```python
PacketTransport(
    name: str,
    *,
    addresses: list[str] | None = None,
    port: int = 18511,
    encryption_key: str | None = None,
    rolling_code: bool = False,
    rolling_code_start: int = 0,
    ping_pong: bool = False,
    max_packet_size: int = 508,
    sock: socket.socket | None = None
)
```

**Methods:**

- `.send(sensors=None, binary_sensors=None) -> int` — Encode and transmit; returns number of datagrams.
- `.send_sensor(id: str, value: float) -> int` — Send a single sensor.
- `.send_binary_sensor(id: str, value: bool) -> int` — Send a single binary sensor.
- `.build_packets(...) -> list[bytes]` — Build packets without transmitting.
- `.start_ping_listener()` — Start listening for and auto-echoing nonce broadcasts.
- `.stop_ping_listener()` — Stop the listener.
- `.add_pong_key(name: str, key: int)` — Manually add a pong nonce to the next packet.
- `.close()` — Close the socket.

**Properties:**

- `.rolling_code` (int) — Read/write the current 64-bit counter.

**Context Manager:**

```python
with PacketTransport("python-sender", addresses=["192.168.1.50"]) as pt:
    pt.send(sensors={"t": 21.0})
```

### Module-Level Helpers

- `encode_packets(name, sensors, binary_sensors, **options) -> list[bytes]`
- `decode_packet(data: bytes, **options) -> dict`
- `xxtea_encrypt(data: bytes, key: bytes) -> bytes`
- `xxtea_decrypt(data: bytes, key: bytes) -> bytes`
- `derive_key(passphrase: str) -> bytes` — SHA-256 passphrase→key derivation

## Examples

- [Simple sender (Python)](examples/simple_sender.py) — Basic sensor/binary-sensor send.
- [ESPHome receiver](examples/example_node.yaml) — Complete consumer configuration.

## Testing

```bash
python -m pytest tests.py
```

All tests are offline (no device required). Coverage includes:
- Header/data byte layout validation
- Plaintext and encrypted round-trips
- XXTEA cipher correctness
- Automatic packet chunking
- Rolling-code monotonicity (including 32-bit carry)
- Ping-pong echo

## Protocol Notes

Reproduced from ESPHome sources; one data packet, all little-endian:

**Clear-text header** (padded to 4-byte boundary):
```
MAGIC_NUMBER   uint16  = 0x4553
name_len       uint8
name           name_len bytes
zero padding   to next multiple of 4
```

**Data section** (XXTEA-encrypted if key is set; length is 4-byte multiple, zero-padded):
```
DATA_KEY (1)           uint8            # or ROLLING_CODE_KEY (5) + 8 bytes
[PING_KEY (4) + uint32]*               # echoed nonces
per sensor:            SENSOR_KEY (2) + float32 + id_len + id
per binary sensor:     BINARY_SENSOR_KEY (3) + uint8 + id_len + id
```

**Ping packet:** `MAGIC_PING (0x5048) + name_len + name + uint32 nonce`

- Encryption: XXTEA with **256-bit key** = `SHA-256(passphrase)` (8 little-endian words).
- Default UDP port: **18511**; max datagram: **508** bytes.

## Compatibility

Compatible with ESPHome's `packet_transport` component (2025.5+), including rolling-code and ping-pong refinements through 2025.7.

## License

MIT

## Contributing

Issues and pull requests welcome at [https://github.com/danielfett/esphome-udp-sender](https://github.com/danielfett/esphome-udp-sender).
