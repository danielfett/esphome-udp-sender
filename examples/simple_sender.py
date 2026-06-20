#!/usr/bin/env python3
"""
Simple example: send sensor and binary-sensor readings to an ESPHome node.

This example demonstrates the basic usage of PacketTransport.
For production, you would likely run this in a loop or under a scheduler.
"""

from esphome_packet_transport import PacketTransport

def main():
    # Initialize the provider
    # Option 1: Broadcast on LAN (default port 18511)
    # pt = PacketTransport("python-sender")

    # Option 2: Unicast to a specific node (recommended for reliability)
    pt = PacketTransport("python-sender", addresses=["192.168.1.50"])

    try:
        # Send readings
        num_packets = pt.send(
            sensors={
                "living_room_temp": 21.7,
                "power_w": 1340.0,
            },
            binary_sensors={
                "window_open": True,
                "door_locked": False,
            }
        )
        print(f"Sent {num_packets} packet(s)")

    finally:
        pt.close()


def example_with_encryption():
    """Send encrypted readings with a shared passphrase."""
    pt = PacketTransport(
        "python-sender",
        addresses=["192.168.1.50"],
        encryption_key="my secret pass phrase"  # Must match ESPHome config
    )

    try:
        pt.send(sensors={"t": 21.0})
    finally:
        pt.close()


def example_with_rolling_code():
    """Use rolling code for replay protection (requires encryption)."""

    def load_code():
        try:
            with open("rolling_code.txt") as f:
                return int(f.read())
        except FileNotFoundError:
            return 0

    def save_code(code):
        with open("rolling_code.txt", "w") as f:
            f.write(str(code))

    pt = PacketTransport(
        "python-sender",
        addresses=["192.168.1.50"],
        encryption_key="secret",
        rolling_code=True,
        rolling_code_start=load_code()
    )

    try:
        pt.send(sensors={"t": 21.0})
        save_code(pt.rolling_code)  # Persist for next run
    finally:
        pt.close()


def example_with_context_manager():
    """Using PacketTransport as a context manager."""
    with PacketTransport("python-sender", addresses=["192.168.1.50"]) as pt:
        pt.send(sensors={"humidity": 65.5})


def example_individual_sends():
    """Send sensors one at a time instead of batching."""
    pt = PacketTransport("python-sender", addresses=["192.168.1.50"])

    try:
        pt.send_sensor("living_room_temp", 21.7)
        pt.send_sensor("power_w", 1340.0)
        pt.send_binary_sensor("window_open", True)
    finally:
        pt.close()


if __name__ == "__main__":
    main()
