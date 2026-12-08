# Operations runbook: backups and alerts

Status: IMPLEMENTED in Step 7. Dev backups go to a local folder, which is NOT independent storage (decision D-13 is open); real object-lock testing waits for D-13.

Encryption note: the plan proposed `age`; the implementation uses RSA-OAEP plus AES-GCM (pycryptodome, already hash-locked). Same property: the host holds only the public key.

1. Make keys once: `python -m ops.backup keygen keys` then move `keys/backup_private.pem` OFFLINE and delete it here. Write the passphrase down offline.
2. Back up: `python -m ops.backup run`. Check freshness: `python -m ops.backup check` (alerts if newer than 26 hours is missing).
3. Restore drill (needs the private key): `python -m ops.restore drill <private.pem>`. It appends a row to restore-log.md.
