"""A local, visible hybrid-encryption exchange between Alice and Bob.

Learning simulation only: Alice pins Bob's public-key fingerprint through a
trusted setup step inside this process. No real trusted channel is implemented.
"""

import base64
import hashlib
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def as_base64(data: bytes) -> str:
    """Encode bytes as Base64 text for display.

    Base64 does not hide the data; it only makes binary output printable.
    """
    return base64.b64encode(data).decode("ascii")


def make_bob_keys():
    """Create Bob's RSA private key and its matching shareable public key.

    Both keys exist only in memory for this run. Bob must keep the private
    key; Alice may receive the public key after checking its identity.
    """
    # Bob keeps the private key. Anyone may receive the matching public key.
    # 65537 and 2048 bits are standard choices for this RSA demonstration.
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def public_key_fingerprint(public_key) -> bytes:
    """Return a SHA-256 identifier for a consistently encoded public key.

    Identical keys produce identical fingerprints. The hash does not prove
    who owns the key; Alice needs a trusted expected value to compare.
    """
    # Encode the public key in a standard, unambiguous binary format before
    # hashing it. A hash is a compact identifier, not proof of who owns a key.
    key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(key_bytes).digest()


def verify_bob_key(received_key, trusted_fingerprint: bytes) -> None:
    """Stop if the offered key differs from Alice's trusted Bob key.

    Hash the offered key in the same format as the trusted reference, then
    compare the digests. A mismatch raises ValueError before encryption.
    """
    # Alice must have obtained this expected fingerprint independently of the
    # channel carrying received_key (for example, by comparing it with Bob in
    # person). If both arrive from an attacker, this check proves nothing.
    actual_fingerprint = public_key_fingerprint(received_key)
    if not secrets.compare_digest(actual_fingerprint, trusted_fingerprint):
        raise ValueError("Bob's public key does not match Alice's trusted fingerprint")

def alice_encrypt(message: str, bob_public_key, trusted_fingerprint: bytes):
    """Verify Bob's key, then build the three parts of Alice's packet.

    Return (RSA-wrapped AES key, nonce, AES-GCM ciphertext with tag). Only
    the AES key is RSA-encrypted; AES-GCM protects the UTF-8 message.
    """
    # Verify identity before using the received key to wrap any message key.
    verify_bob_key(bob_public_key, trusted_fingerprint)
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
    """Recover and verify Alice's text using Bob's private key.

    RSA-OAEP unwraps the AES key. AES-GCM checks the tag while decrypting;
    an invalid packet raises an exception instead of returning text.
    """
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
    """Run the original single-process teaching demonstration.

    Show a rejected impostor key and a successful Bob exchange. This
    function prints the stages but never opens a network connection.
    """
    bob_private_key, bob_public_key = make_bob_keys()
    # Simulated trusted setup: Alice records Bob's fingerprint before receiving
    # a key over the channel Mallory could tamper with. Real users would need
    # an independent way to compare and store this fingerprint.
    trusted_fingerprint = public_key_fingerprint(bob_public_key)
    print(f"Alice's trusted Bob fingerprint (SHA-256): {trusted_fingerprint.hex()}")

    # Mallory offers a different public key while claiming it is Bob's.
    _, mallory_public_key = make_bob_keys()
    try:
        alice_encrypt(message, mallory_public_key, trusted_fingerprint)
    except ValueError as error:
        print(f"Substituted key rejected: {error}")
    else:
        raise AssertionError("A substituted public key was accepted")

    # Bob's real public key matches the fingerprint Alice already trusts.
    wrapped_key, nonce, ciphertext = alice_encrypt(
        message, bob_public_key, trusted_fingerprint
    )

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
    print("Alice pins Bob's fingerprint in a simulated trusted setup step.")
    print("RSA-OAEP wraps the key; AES-GCM protects the message.\n")
    send_message(input("Message from Alice: "))
