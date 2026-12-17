# Operations runbook: backups and alerts

Status: in place since Phase 1. Backups go to a local folder, which is NOT independent storage (decision D-13 is open); real object-lock testing waits for D-13.

Encryption note: the plan proposed `age`; the implementation uses RSA-OAEP plus AES-GCM (pycryptodome, already hash-locked). Same property: the host holds only the public key.

1. Make keys once: `python -m ops.backup keygen keys`. Then move `keys/backup_private.pem` to a safe place OFFLINE and delete it from this computer. Write the passphrase down offline too.
2. Back up: `python -m ops.backup run`. Check that a recent backup exists: `python -m ops.backup check` (it raises an alert when no backup is younger than 26 hours).
3. Restore drill (needs the private key): `python -m ops.restore drill <private.pem>`. It asks for the passphrase (or reads NEXUS_BACKUP_KEY_PASSPHRASE) and adds a row to restore-log.md.
