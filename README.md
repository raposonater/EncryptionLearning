# EncryptionLearning

A local, visible Alice-to-Bob message exchange for learning. This is not a network messenger or a protocol to deploy.

## Run it

Run these commands from the project folder in **Git Bash**. The `.venv` folder already exists on the original machine, so you can use it directly:

```bash
./.venv/Scripts/python.exe -m pip install -r requirements.txt
./.venv/Scripts/python.exe start.py
```

If `.venv` does not exist yet, first run `py -m venv .venv`. Do not rerun that creation command over an existing environment. In Bash, use forward slashes in paths: `./.venv/Scripts/python.exe`.

If your VS Code terminal is **PowerShell**, use:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe start.py
```

If the terminal is **WSL Bash** rather than Git Bash, it uses Linux Python. Create a separate `.venv-wsl` with `python3 -m venv .venv-wsl`, then run `.venv-wsl/bin/python -m pip install -r requirements.txt` and `.venv-wsl/bin/python start.py`. The Windows `.venv/Scripts/python.exe` is not a Linux virtual-environment interpreter.

Type a message when prompted. Each run generates Bob's RSA key pair in memory; no key files are saved.

## What happens

1. Bob creates an RSA private key and gives Alice its public counterpart inside the simulation. Bob alone retains the private key.
2. Alice encodes her text as UTF-8 bytes and generates a fresh 32-byte AES key and 12-byte nonce.
3. Alice encrypts the message with AES-GCM. Its output includes an authentication tag that Bob checks during decryption.
4. Alice encrypts the small AES key with Bob's RSA public key using OAEP and SHA-256. This is called *key wrapping* here. RSA does not encrypt the message itself.
5. The simulated wire carries the wrapped key, nonce, and ciphertext with tag. The program prints them in Base64 so arbitrary bytes are readable; Base64 provides no secrecy.
6. Bob unwraps the AES key with his private key, verifies and decrypts the message with AES-GCM, then decodes the recovered UTF-8 bytes into text.

The earlier XOR example has been replaced by AES-GCM. XOR made the byte operation easy to see, but the program did not provide message authentication. AES-GCM gives us a standard authenticated message-encryption method while we focus on how keys are delivered.

## Why this method?

**Advantages:** The public key can be shared openly, so Alice does not need a pre-shared secret with Bob. RSA only handles a short key; AES-GCM efficiently handles the message and detects accidental or malicious changes to its encrypted contents.

**Costs and limits:** RSA operations and the wrapped key add computation and bytes. Alice must know that the public key really belongs to Bob; otherwise an impostor can substitute a key and read the message. This simulation trusts the key because it passes it directly within one process. It has no real network transport, identity verification, key storage, or protection of past messages if Bob's private key is later compromised. Those are separate design problems.

A public key does not identify the sender: anyone with Bob's public key can encrypt a message to him. The method shown here provides confidentiality for Bob and integrity of the encrypted message, but it does not prove that Alice sent it.
