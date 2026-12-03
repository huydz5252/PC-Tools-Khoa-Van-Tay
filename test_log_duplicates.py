"""Offline duplicate-delivery fixture based on the repository's STM32 log IDs."""
from collections import deque
import json
import struct

SEEN_SIZE = 32


class Receiver:
    def __init__(self):
        self.recent = deque(maxlen=SEEN_SIZE)
        self.stored = 0

    def receive(self, payload):
        device, event = struct.unpack_from("<IQ", payload)
        key = (device, event)
        repeated = key in self.recent
        if not repeated:
            self.recent.append(key)
            self.stored += 1
        return {"device": device, "event": event, "duplicate": repeated,
                "ack": "ACK_STORED", "stored_total": self.stored}


def sample(device, counter):
    boot_id = 1
    event = (boot_id << 32) | counter
    # Synthetic log data. Only the ID fields are used by this model.
    return struct.pack("<IQ12x", device, event)


def main():
    receiver = Receiver()
    first = sample(1, 1)
    scenarios = [
        ("first_delivery", first, False, 1),
        ("duplicate_delivery", first, True, 1),
        ("next_event", sample(1, 2), False, 2),
        ("different_device", sample(2, 1), False, 3),
    ]
    for name, payload, duplicate, count in scenarios:
        result = receiver.receive(payload)
        print(json.dumps({"case": name, **result}))
        if (result["duplicate"], result["stored_total"]) != (duplicate, count):
            raise SystemExit(f"FAIL: {name}")
    for counter in range(3, 35):
        receiver.receive(sample(1, counter))
    result = receiver.receive(first)
    print(json.dumps({"case": "after_cache_eviction", **result}))
    if result["duplicate"] or result["stored_total"] != 36:
        raise SystemExit("FAIL: after_cache_eviction")
    print("PASS: offline duplicate-delivery model")


if __name__ == "__main__":
    main()
