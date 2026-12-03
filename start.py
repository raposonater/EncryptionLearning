"""A local, visible hybrid-encryption exchange between Alice and Bob.

Learning simulation only: Bob's public key is handed to Alice inside this
process. Real hosts must authenticate public keys to prevent impersonation.
"""

import base64
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def as_base64(data: bytes) -> str:
    """Turn arbitrary bytes into printable text for the simulated wire."""
    return base64.b64encode(data).decode("ascii")


def make_bob_keys():
    # Bob keeps the private key. Anyone may receive the matching public key.
    # 65537 and 2048 bits are standard choices for this RSA demonstration.
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def alice_encrypt(message: str, bob_public_key):
    # UTF-8 converts Python text to bytes. One character can occupy several bytes.
    plaintext = message.encode("utf-8")

    # AES-256 uses a 32-byte key. Create a new key for this one message.
    message_key = AESGCM.generate_key(bit_length=256)
    # AES-GCM also needs a unique nonce for every use of a given key. A fresh
    # random 96-bit nonce is the recommended size. It need not be secret.
    nonce = secrets.token_bytes(12)
    # AES-GCM encrypts and appends an authentication tag. Bob's decrypt call
    # will reject changed ciphertext, nonce, or tag instead of returning text.
    ciphertext = AESGCM(message_key).encrypt(nonce, plaintext, None)

    # RSA encrypts only the small message key, using Bob's public key. OAEP with
    # SHA-256 is padding designed for RSA encryption. The private key unwraps it.
    wrapped_key = bob_public_key.encrypt(
        message_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    # These three byte strings are what the simulated wire carries. Base64 is
    # used only when printing them; it is not another encryption step.
    return wrapped_key, nonce, ciphertext


def bob_decrypt(wrapped_key, nonce, ciphertext, bob_private_key):
    # Only Bob's private key can unwrap the message key, assuming Alice really
    # obtained Bob's authentic public key. The private key never goes on the wire.
    message_key = bob_private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    # AES-GCM verifies its tag before releasing plaintext. A failed check raises
    # an exception; it must never be treated as a successfully received message.
    plaintext = AESGCM(message_key).decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")  # Undo Alice's UTF-8 encoding.


def send_message(message: str) -> None:
    bob_private_key, bob_public_key = make_bob_keys()
    wrapped_key, nonce, ciphertext = alice_encrypt(message, bob_public_key)

    print(f"Alice's message: {message}")
    print("Alice uses Bob's public key to wrap a fresh AES message key.")
    print(f"Wrapped key (base64): {as_base64(wrapped_key)}")
    print(f"Nonce (base64): {as_base64(nonce)}")
    print(f"Ciphertext + authentication tag (base64): {as_base64(ciphertext)}")

    recovered_message = bob_decrypt(wrapped_key, nonce, ciphertext, bob_private_key)
    print("Bob uses his private key to unwrap the AES key.")
    print(f"Bob decrypts and verifies: {recovered_message}")
    assert recovered_message == message
    print("Round trip: successful")


if __name__ == "__main__":
    print("Local simulation: Alice -> Bob")
    print("Bob's public key is trusted inside this program; no network is used.")
    print("RSA-OAEP wraps the key; AES-GCM protects the message.\n")
    send_message(input("Message from Alice: "))
