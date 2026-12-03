"""A visible, local message exchange between two simulated hosts.

This is a learning demo, not a network connection or a reusable secure messenger.
"""

import base64
import secrets


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """Combine equally sized byte strings; repeating this with the same key recovers the input."""
    return bytes(a ^ b for a, b in zip(left, right))


def send_message(message: str) -> None:
    # Alice and Bob both have this key in the simulation. Real hosts need a safe
    # way to share keys; we will study that separately.
    plaintext = message.encode("utf-8")
    shared_key = secrets.token_bytes(len(plaintext))

    ciphertext = xor_bytes(plaintext, shared_key)
    wire_message = base64.b64encode(ciphertext).decode("ascii")

    print(f"Alice's message: {message}")
    print(f"Alice encrypts (hex): {ciphertext.hex()}")
    print(f"On the wire (base64): {wire_message}")

    received_bytes = base64.b64decode(wire_message)
    recovered_bytes = xor_bytes(received_bytes, shared_key)
    recovered_message = recovered_bytes.decode("utf-8")
    print(f"Bob decrypts: {recovered_message}")

    assert recovered_message == message
    print("Round trip: successful")


if __name__ == "__main__":
    print("Local simulation: Alice -> Bob")
    print("The key is shared inside this program, not sent over a network.")
    print("Base64 is an encoding for display, not another encryption layer.\n")
    send_message(input("Message from Alice: "))
