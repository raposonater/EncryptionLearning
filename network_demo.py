"""One-message localhost transport for the Alice/Bob learning exercise.

Run Bob and Alice in separate terminals. Alice must compare Bob's fingerprint
through a trusted path before supplying it to her command. TCP itself provides
no encryption; start.py provides the encryption and verification.
"""

import argparse
import base64
import json
import socket
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from start import alice_encrypt, bob_decrypt, make_bob_keys, public_key_fingerprint

HOST = "127.0.0.1"  # Loopback only: other computers cannot connect to this demo.
MAX_FRAME = 1024 * 1024


def receive_exact(connection: socket.socket, count: int) -> bytes:
    """Read exactly count bytes or fail if the peer disconnects.

    TCP returns chunks of a byte stream, so repeated recv calls are needed
    even when the sender wrote the bytes in one call.
    """
    pieces = bytearray()
    while len(pieces) < count:
        part = connection.recv(count - len(pieces))
        if not part:
            raise ConnectionError("Connection closed before the frame was complete")
        pieces.extend(part)
    return bytes(pieces)


def send_frame(connection: socket.socket, value: dict) -> None:
    """Send one bounded JSON object as a length-prefixed TCP frame.

    The first four bytes give the UTF-8 payload length in network byte
    order; sendall handles writes that may otherwise be partial.
    """
    payload = json.dumps(value).encode("utf-8")
    if len(payload) > MAX_FRAME:
        raise ValueError("Message exceeds the learning demo's size limit")
    connection.sendall(struct.pack("!I", len(payload)) + payload)


def receive_frame(connection: socket.socket) -> dict:
    """Read one length-prefixed JSON object from the connection.

    Reject frames over the demo limit before allocating their payload,
    then parse the exact number of bytes advertised by the header.
    """
    length = struct.unpack("!I", receive_exact(connection, 4))[0]
    if length > MAX_FRAME:
        raise ValueError("Incoming message exceeds the size limit")
    value = json.loads(receive_exact(connection, length).decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def to_text(data: bytes) -> str:
    """Encode binary key or ciphertext bytes as Base64 text for JSON.

    This is a transport representation, not encryption.
    """
    # Base64 makes arbitrary bytes safe to put in JSON; it does not encrypt them.
    return base64.b64encode(data).decode("ascii")


def from_text(value: str) -> bytes:
    """Recover the original bytes from Base64 text in a received packet.

    Invalid Base64 raises an error rather than silently changing data.
    """
    return base64.b64decode(value, validate=True)


def handle_bob(connection: socket.socket, private_key) -> str:
    """Serve one connected Alice and return her verified message.

    Bob first sends his public key, then reads Alice's encrypted packet.
    His private key unwraps the AES key used to check and decrypt it.
    """
    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    # Bob sends his public key over TCP. Alice checks its fingerprint against
    # the value she learned separately before encrypting anything.
    send_frame(connection, {"public_key": to_text(public_bytes)})
    packet = receive_frame(connection)
    wrapped_key = from_text(packet["wrapped_key"])
    nonce = from_text(packet["nonce"])
    ciphertext = from_text(packet["ciphertext"])
    print(f"Received wrapped key: {packet['wrapped_key']}")
    print(f"Received nonce: {packet['nonce']}")
    print(f"Received ciphertext + tag: {packet['ciphertext']}")
    message = bob_decrypt(wrapped_key, nonce, ciphertext, private_key)
    print(f"Bob decrypted and verified: {message}")
    return message


def send_from_alice(port: int, trusted_fingerprint: bytes, message: str) -> None:
    """Connect to Bob and send one encrypted message after key checking.

    Alice loads the offered public key from TCP. The trusted fingerprint
    comes separately from the caller; a mismatch prevents any packet send.
    """
    with socket.create_connection((HOST, port), timeout=10) as connection:
        connection.settimeout(10)
        offered = receive_frame(connection)
        received_key = serialization.load_der_public_key(from_text(offered["public_key"]))
        if not isinstance(received_key, rsa.RSAPublicKey):
            raise ValueError("Bob did not offer an RSA public key")
        # alice_encrypt checks the fingerprint before it generates or wraps
        # the AES message key. A mismatch closes this connection without data.
        wrapped_key, nonce, ciphertext = alice_encrypt(
            message, received_key, trusted_fingerprint
        )
        print("Bob's public-key fingerprint matched the trusted value.")
        print(f"Sending wrapped key: {to_text(wrapped_key)}")
        print(f"Sending nonce: {to_text(nonce)}")
        print(f"Sending ciphertext + tag: {to_text(ciphertext)}")
        send_frame(connection, {
            "wrapped_key": to_text(wrapped_key),
            "nonce": to_text(nonce),
            "ciphertext": to_text(ciphertext),
        })


def run_bob(port: int) -> None:
    """Create Bob's temporary identity and listen for one localhost peer.

    Print the fingerprint for Alice to compare through a trusted path,
    accept one connection, and hand its packet to handle_bob.
    """
    private_key, public_key = make_bob_keys()
    print(f"Bob's public-key SHA-256 fingerprint: {public_key_fingerprint(public_key).hex()}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, port))
        listener.listen(1)
        print(f"Bob is waiting on {HOST}:{port} for one connection.", flush=True)
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(10)
            handle_bob(connection, private_key)


def main() -> None:
    """Parse the command line and run either Bob's or Alice's role.

    Bob listens on the selected port. Alice must supply a 64-character
    SHA-256 fingerprint and then enters the message to send.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="role", required=True)
    bob = subcommands.add_parser("bob", help="Listen for one message")
    bob.add_argument("--port", type=int, default=50007)
    alice = subcommands.add_parser("alice", help="Send one message to Bob")
    alice.add_argument("fingerprint", help="Bob's SHA-256 fingerprint from a trusted source")
    alice.add_argument("--port", type=int, default=50007)
    args = parser.parse_args()
    if args.role == "bob":
        run_bob(args.port)
    else:
        try:
            fingerprint = bytes.fromhex(args.fingerprint)
        except ValueError as error:
            parser.error(f"Invalid hexadecimal fingerprint: {error}")
        if len(fingerprint) != 32:
            parser.error("SHA-256 fingerprint must contain 64 hex characters")
        send_from_alice(args.port, fingerprint, input("Message from Alice: "))


if __name__ == "__main__":
    main()
