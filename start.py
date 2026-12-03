"""A visible, local message exchange between two simulated hosts.

This is a learning demo, not a network connection or a reusable secure messenger.
"""

import base64
import secrets


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR matching bytes; using the same key again reverses the operation."""
    # For each bit: (message XOR key) XOR key == message. zip pairs bytes.
    # Both inputs must have equal length; zip would silently ignore any extra bytes.
    return bytes(a ^ b for a, b in zip(left, right))


def send_message(message: str) -> None:
    # Alice and Bob both have this key in the simulation. Real hosts need a safe
    # way to share keys; we will study that separately.
    # Python str is text. UTF-8 turns each character into one or more bytes so
    # we can XOR bytes. For example, an emoji usually takes several UTF-8 bytes.
    plaintext = message.encode("utf-8")
    # secrets uses the operating system's cryptographically secure random source.
    # token_bytes(n) returns n random bytes; it does not split or tokenize text.
    # The key needs one byte for every PLAINTEXT byte, not every character.
    # This fresh key is shared by Alice and Bob only inside this simulation.
    shared_key = secrets.token_bytes(len(plaintext))

    # XOR each plaintext byte with its matching key byte. The result is bytes
    # that may not be printable characters: ciphertext.
    ciphertext = xor_bytes(plaintext, shared_key)
    # Base64 represents arbitrary bytes using printable ASCII characters.
    # b64encode returns bytes containing only those ASCII characters; decode
    # turns them into a Python str for display. This adds no security.
    wire_message = base64.b64encode(ciphertext).decode("ascii")

    print(f"Alice's message: {message}")
    print(f"Alice encrypts (hex): {ciphertext.hex()}")
    print(f"On the wire (base64): {wire_message}")

    # Bob removes the display encoding to recover the exact ciphertext bytes.
    received_bytes = base64.b64decode(wire_message)
    # XOR with the same key cancels the first XOR, restoring UTF-8 bytes.
    recovered_bytes = xor_bytes(received_bytes, shared_key)
    # UTF-8 decoding turns those bytes back into a Python text string.
    # It is the inverse of message.encode("utf-8") above.
    recovered_message = recovered_bytes.decode("utf-8")
    print(f"Bob decrypts: {recovered_message}")

    assert recovered_message == message
    print("Round trip: successful")


if __name__ == "__main__":
    print("Local simulation: Alice -> Bob")
    print("The key is shared inside this program, not sent over a network.")
    print("Base64 is an encoding for display, not another encryption layer.\n")
    send_message(input("Message from Alice: "))
