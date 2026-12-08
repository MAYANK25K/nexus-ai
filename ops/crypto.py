"""Encrypting backups so the server only needs the PUBLIC key.

How it works (hybrid encryption, the same idea as age or PGP):
- every backup gets its own random 256-bit key and is encrypted with AES-GCM (this also detects tampering);
- that small key is locked with the RSA PUBLIC key. Only the PRIVATE key, kept offline, can unlock it.
So a stolen backup file, or a stolen server, cannot be read without the offline private key.
The proposed tool in OPERATIONAL_SECURITY.md was `age`; this uses pycryptodome, which is already hash-locked,
so there is no extra binary to install.
"""
# (the four "nosec B413" marks below: bandit confuses pycryptodome, which is maintained, with the dead pyCrypto)
from Crypto.Cipher import AES, PKCS1_OAEP  # nosec B413
from Crypto.Hash import SHA256  # nosec B413
from Crypto.PublicKey import RSA  # nosec B413
from Crypto.Random import get_random_bytes  # nosec B413

MAGIC = b"NEXUSBK1"


def generate_keypair(passphrase: str, bits: int = 3072):
    """Return (private_pem, public_pem). The private key is itself protected by the passphrase."""
    if not passphrase:
        raise ValueError("a passphrase is required for the private key")
    key = RSA.generate(bits)
    private = key.export_key(passphrase=passphrase, pkcs=8, protection="scryptAndAES128-CBC")
    return private, key.publickey().export_key()


def encrypt(data: bytes, public_pem: bytes) -> bytes:
    data_key = get_random_bytes(32)
    wrapped = PKCS1_OAEP.new(RSA.import_key(public_pem), hashAlgo=SHA256).encrypt(data_key)
    header = MAGIC + len(wrapped).to_bytes(2, "big") + wrapped
    cipher = AES.new(data_key, AES.MODE_GCM)
    cipher.update(header)  # the header is authenticated too
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return header + cipher.nonce + tag + ciphertext


def decrypt(blob: bytes, private_pem: bytes, passphrase: str) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("not a NEXUS backup")
    n = int.from_bytes(blob[8:10], "big")
    header, rest = blob[: 10 + n], blob[10 + n:]
    wrapped = header[10:]
    nonce, tag, ciphertext = rest[:16], rest[16:32], rest[32:]
    data_key = PKCS1_OAEP.new(RSA.import_key(private_pem, passphrase=passphrase), hashAlgo=SHA256).decrypt(wrapped)
    cipher = AES.new(data_key, AES.MODE_GCM, nonce=nonce)
    cipher.update(header)
    return cipher.decrypt_and_verify(ciphertext, tag)  # raises ValueError if anything was changed
