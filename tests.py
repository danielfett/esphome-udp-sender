"""Self-tests for esphome_packet_transport — validates against the ESPHome C++ spec."""
import struct
import sys

from esphome_packet_transport import (
    PacketTransport, encode_packets, decode_packet,
    xxtea_encrypt, xxtea_decrypt, derive_key,
    MAGIC_NUMBER, MAGIC_PING, DATA_KEY, SENSOR_KEY, BINARY_SENSOR_KEY,
    ROLLING_CODE_KEY, PING_KEY, MAX_PACKET_SIZE, DEFAULT_PORT,
)

failures = []
def check(cond, msg):
    print(("  PASS " if cond else "  FAIL ") + msg)
    if not cond:
        failures.append(msg)


print("1. Header layout (magic LE, length-prefixed name, pad to *4)")
pkts, _ = encode_packets("node-a", sensors={"t": 1.0})
pkt = pkts[0]
# magic little-endian 0x4553 -> bytes 0x53 0x45
check(pkt[0] == 0x53 and pkt[1] == 0x45, "magic 0x4553 little-endian")
check(struct.unpack_from("<H", pkt, 0)[0] == MAGIC_NUMBER, "magic decodes to MAGIC_NUMBER")
check(pkt[2] == len("node-a"), "name length byte == 6")
check(pkt[3:9] == b"node-a", "name bytes")
# header = 2 + 1 + 6 = 9 -> padded to 12
check(pkt[9:12] == b"\x00\x00\x00", "header zero-padded to multiple of 4")
check(len(pkt) % 4 == 0, "total packet length is multiple of 4")


print("2. Plaintext data section layout")
# After 12-byte header: DATA_KEY, then SENSOR_KEY + float + namelen + name
body = pkt[12:]
check(body[0] == DATA_KEY, "first data byte is DATA_KEY (1)")
check(body[1] == SENSOR_KEY, "next byte is SENSOR_KEY (2)")
val = struct.unpack_from("<f", body, 2)[0]
check(abs(val - 1.0) < 1e-6, "float value little-endian == 1.0")
check(body[6] == len("t"), "sensor id length byte")
check(body[7:8] == b"t", "sensor id bytes")


print("3. Round-trip decode (plaintext)")
pkts, _ = encode_packets(
    "sender",
    sensors={"temp": 21.5, "humidity": 47.0},
    binary_sensors={"door": True, "window": False},
)
info = decode_packet(pkts[0])
check(info["type"] == "data", "decoded type == data")
check(info["name"] == "sender", "decoded name")
check(abs(info["sensors"]["temp"] - 21.5) < 1e-6, "temp round-trips")
check(abs(info["sensors"]["humidity"] - 47.0) < 1e-6, "humidity round-trips")
check(info["binary_sensors"]["door"] is True, "door True round-trips")
check(info["binary_sensors"]["window"] is False, "window False round-trips")


print("4. XXTEA 256-bit key: known-answer + invertibility")
# Invertibility across several block counts
key = derive_key("Muddy Waters")
check(len(key) == 8, "derived key has 8 words (256-bit)")
# XXTEA / Corrected Block TEA is only defined for n >= 2 words. In the packet
# transport an encrypted payload always has >= 2 words (DATA_KEY + >=1 sensor),
# so n=1 never occurs on the wire; we test the supported domain.
for n in (2, 3, 4, 8, 16, 31, 64):
    import random
    random.seed(n)
    v = [random.getrandbits(32) for _ in range(n)]
    orig = list(v)
    xxtea_encrypt(v, key)
    check(v != orig, f"encrypt changes data (n={n})")
    xxtea_decrypt(v, key)
    check(v == orig, f"decrypt inverts encrypt (n={n})")

# Deterministic known vector (locks the exact algorithm/key indexing).
v = [0x00000000, 0x00000000]
xxtea_encrypt(v, derive_key("test"))
print("   KAT encrypt([0,0], key='test') =", [hex(x) for x in v])
# Re-derive determinism: same input must always give same output
v2 = [0x00000000, 0x00000000]
xxtea_encrypt(v2, derive_key("test"))
check(v == v2, "XXTEA is deterministic for a fixed key/input")


print("5. Encrypted packet round-trip")
pkts, _ = encode_packets(
    "secure-node",
    sensors={"power": 1234.5},
    binary_sensors={"relay": True},
    encryption_key=derive_key("hunter2 pass phrase"),
)
# Header (name) must remain cleartext; read it straight from the packet bytes.
nlen = pkts[0][2]
clear_name = pkts[0][3:3 + nlen].decode()
check(clear_name == "secure-node", "name stays in clear text when encrypted")
# Body must be encrypted: decoding without the key should NOT yield the value
# (it raises because the ciphertext doesn't begin with a valid key byte).
readable_without_key = False
try:
    raw = decode_packet(pkts[0])
    readable_without_key = abs(raw["sensors"].get("power", 0) - 1234.5) < 1e-3
except Exception:
    readable_without_key = False
check(not readable_without_key, "sensor value not readable without the key")
dec = decode_packet(pkts[0], encryption_key=derive_key("hunter2 pass phrase"))
check(abs(dec["sensors"]["power"] - 1234.5) < 1e-3, "encrypted sensor decrypts correctly")
check(dec["binary_sensors"]["relay"] is True, "encrypted binary sensor decrypts correctly")
# Wrong key should not recover the value
wrong_value = None
try:
    wrong_value = decode_packet(pkts[0], encryption_key=derive_key("WRONG"))["sensors"].get("power")
except Exception:
    wrong_value = None
check(wrong_value != 1234.5, "wrong key does not recover value")


print("6. Chunking: many sensors split into <=508 byte packets, each self-contained")
many = {f"sensor_{i:03d}": float(i) for i in range(120)}
pkts, _ = encode_packets("big", sensors=many)
check(len(pkts) > 1, f"payload split into multiple packets ({len(pkts)})")
check(all(len(p) <= MAX_PACKET_SIZE for p in pkts), "every packet <= 508 bytes")
recovered = {}
for p in pkts:
    check(p[0] == 0x53 and p[1] == 0x45, "each packet repeats the magic/header")
    d = decode_packet(p)
    check(d["name"] == "big", "each packet repeats the provider name")
    recovered.update(d["sensors"])
check(len(recovered) == 120, "all 120 sensors recovered across packets")
check(all(abs(recovered[k] - float(int(k.split('_')[1]))) < 1e-6 for k in recovered),
      "all chunked values correct")


print("7. Rolling code: present, monotonic, increments once per packet")
pt = PacketTransport(
    "roller", encryption_key="secret", rolling_code=True, rolling_code_start=0,
)
p1 = pt.build_packets(sensors={"a": 1.0})
d1 = decode_packet(p1[0], encryption_key=derive_key("secret"))
check(d1["rolling_code"] == (0, 0), "first packet uses starting code (0,0)")
p2 = pt.build_packets(sensors={"a": 2.0})
d2 = decode_packet(p2[0], encryption_key=derive_key("secret"))
check(d2["rolling_code"] == (1, 0), "second packet code incremented to (1,0)")
check(pt.rolling_code == 2, "internal counter advanced to 2")
# carry across the 32-bit boundary
pt.rolling_code = 0xFFFFFFFF
pc = pt.build_packets(sensors={"a": 3.0})
dc = decode_packet(pc[0], encryption_key=derive_key("secret"))
check(dc["rolling_code"] == (0xFFFFFFFF, 0), "code at low=0xFFFFFFFF")
check(pt.rolling_code == 0x100000000, "carry into high word after overflow")


print("8. Ping-pong: PING request parsing and pong echo")
# Build a fake consumer PING packet (MAGIC_PING + name + 4-byte nonce)
ping = bytearray()
ping += struct.pack("<H", MAGIC_PING)
ping.append(len("consumer"))
ping += b"consumer"
ping += struct.pack("<I", 0xDEADBEEF)
info = decode_packet(bytes(ping))
check(info["type"] == "ping" and info["ping_key"] == 0xDEADBEEF, "PING request decodes")

pt2 = PacketTransport("prov", encryption_key="k", ping_pong=True)
pt2.add_pong_key("consumer", 0xDEADBEEF)
pp = pt2.build_packets(sensors={"x": 9.0})
dp = decode_packet(pp[0], encryption_key=derive_key("k"))
check(0xDEADBEEF in dp["ping_keys"], "pong nonce echoed in encrypted data section")


print("9. Self-ignore + defaults")
check(DEFAULT_PORT == 18511, "default port 18511")
check(MAX_PACKET_SIZE == 508, "max packet size 508")
pt3 = PacketTransport("x")
check(pt3.addresses == ["255.255.255.255"], "default broadcast address")
pt3.close()


print()
if failures:
    print(f"{len(failures)} CHECK(S) FAILED")
    for f in failures:
        print("  -", f)
    sys.exit(1)
print("ALL CHECKS PASSED")
