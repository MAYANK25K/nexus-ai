"""Make the Ed25519 key that signs audit anchors (D-35).

    python tools/anchor_signing_key.py keygen <folder>

Writes <folder>/anchor_signing_private.pem (PKCS#8, encrypted with a passphrase you type, or
NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE) and <folder>/anchor_trust_list.json (public key and fingerprint only).
Point NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE at the private key on the anchor writer's host. Publish the fingerprint
OUTSIDE the application (for example in a signed email or a printed record), and give auditors the trust list through
that channel, never from the anchor folder or the database. Existing files are never overwritten.
"""
import getpass
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api")]

# bandit B413 below: it confuses the maintained pycryptodome with the dead pyCrypto (see ops/crypto.py)
from Crypto.PublicKey import ECC  # noqa: E402  # nosec B413

from nexus_api.audit.signing import AnchorSigner  # noqa: E402


def keygen(folder: Path, passphrase: str) -> AnchorSigner:
    if not passphrase:
        raise ValueError("a passphrase is required for the private key")
    folder.mkdir(parents=True, exist_ok=True)
    key = ECC.generate(curve="Ed25519")
    pem = key.export_key(format="PEM", passphrase=passphrase, protection="PBKDF2WithHMAC-SHA512AndAES256-CBC")
    signer = AnchorSigner.from_pem(pem.encode("ascii"), passphrase)
    with open(folder / "anchor_signing_private.pem", "x", encoding="ascii") as f:  # "x": never overwrite a key
        f.write(pem)
    with open(folder / "anchor_trust_list.json", "x", encoding="ascii") as f:
        json.dump({"version": 1, "keys": [signer.trust_entry()]}, f, indent=2)
    return signer


def main(argv) -> int:
    if len(argv) != 3 or argv[1] != "keygen":
        print(__doc__)
        return 1
    passphrase = os.environ.get("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE") or getpass.getpass("Passphrase: ")
    signer = keygen(Path(argv[2]), passphrase)
    print(f"key_id={signer.key_id} fingerprint={signer.trust_entry()['fingerprint']}")
    print("Publish the fingerprint outside the application; give auditors anchor_trust_list.json through that channel.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
