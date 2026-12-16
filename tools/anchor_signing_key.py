"""Make the key that signs the copies of the audit record.

    python tools/anchor_signing_key.py keygen <folder>

It asks for a passphrase (or reads NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE) and writes two files:
    anchor_signing_private.pem   secret; point NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE at it
    anchor_trust_list.json       public; auditors need it to check the signatures
Give the trust list to auditors yourself, for example in an email. If they took it from the folder with the copies, a
forger could have replaced both. Existing files are never overwritten.
"""
import getpass
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api")]

# The B413 mark: bandit confuses pycryptodome, which is maintained, with the dead pyCrypto.
from Crypto.PublicKey import ECC  # noqa: E402  # nosec B413

from nexus_api.audit.signing import AnchorSigner  # noqa: E402


def keygen(folder: Path, passphrase: str) -> AnchorSigner:
    if not passphrase:
        raise ValueError("a passphrase is required for the private key")
    folder.mkdir(parents=True, exist_ok=True)
    # Look for both first. A new private key next to an old trust list would sign copies that nobody trusts.
    for name in ("anchor_signing_private.pem", "anchor_trust_list.json"):
        if (folder / name).exists():
            raise FileExistsError(f"{folder / name} already exists")
    key = ECC.generate(curve="Ed25519")
    pem = key.export_key(format="PEM", passphrase=passphrase, protection="PBKDF2WithHMAC-SHA512AndAES256-CBC")
    signer = AnchorSigner.from_pem(pem.encode("ascii"), passphrase)
    with open(folder / "anchor_signing_private.pem", "x", encoding="ascii") as f:  # x: fail if the file exists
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
