"""Encrypted backups of the database.

    python -m ops.backup keygen <folder>   make a key pair; move the PRIVATE key to a safe place off this computer
    python -m ops.backup run               dump, encrypt and store one backup
    python -m ops.backup check             alert if the newest backup is missing or older than 26 hours
"""
import getpass
import os
import re
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from db.conn import load_env
from ops import crypto
from ops.alerts import Alert, AlertChannel
from ops.pg import ROOT, PgSettings

NAME = re.compile(r"^nexus-(\d{8}T\d{6}Z)\.dump\.enc$")
MAX_AGE = timedelta(hours=26)  # one backup a day, plus two hours of slack


def backup_dir() -> Path:
    load_env()
    return Path(os.environ.get("NEXUS_BACKUP_DIR", str(ROOT / "backups")))


def write_backup(directory: Path, data: bytes, now: datetime) -> Path:
    """Store one backup. An existing file is never overwritten, and nothing here deletes old backups."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"nexus-{now.strftime('%Y%m%dT%H%M%SZ')}.dump.enc"
    # Write under another name first. If the disk fills up halfway, the rest must not look like a fresh backup.
    part = path.with_name(path.name + ".part")
    try:
        with open(part, "xb") as f:  # x: fail if the file exists
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if path.exists():
            raise FileExistsError(f"{path.name} already exists")
        part.rename(path)
    except OSError:
        part.unlink(missing_ok=True)
        raise
    os.chmod(path, stat.S_IREAD)
    return path


def run_backup(pg: PgSettings, public_pem: bytes | Path, directory: Path, channel=None, now=None) -> Path:
    now = now or datetime.now(timezone.utc)
    try:
        if isinstance(public_pem, Path):  # read it in here, so that a missing key file raises the alert too
            public_pem = public_pem.read_bytes()
        return write_backup(directory, crypto.encrypt(pg.dump(), public_pem), now)
    except Exception as exc:
        if channel is not None:
            channel.send(Alert("SEV2", "Backup failed", f"backup job failed: {type(exc).__name__}"))
        raise


def newest_backup(directory: Path):
    """(time, path) of the newest backup, or None. The time is the one in the file name."""
    found = []
    for p in directory.glob("nexus-*.dump.enc") if directory.exists() else []:
        m = NAME.match(p.name)
        if m and p.stat().st_size > 0:
            try:
                taken = datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
            except ValueError:  # the digits are no real date, so it is not one of ours
                continue
            found.append((taken, p))
    return max(found, key=lambda x: x[0]) if found else None


def check_backup_freshness(directory: Path, channel, now=None) -> bool:
    """True if the newest backup is recent enough. Otherwise sends an alert and returns False."""
    now = now or datetime.now(timezone.utc)
    newest = newest_backup(directory)
    if newest is None:
        channel.send(Alert("SEV2", "No backup found", "no valid backup file exists"))
        return False
    age = now - newest[0]
    if age > MAX_AGE:
        channel.send(Alert("SEV2", "Backup is stale", f"newest backup {newest[1].name} is {int(age.total_seconds() // 3600)} hours old; limit is 26"))
        return False
    return True


def main(argv):
    load_env()
    if len(argv) >= 3 and argv[1] == "keygen":
        out = Path(argv[2])
        out.mkdir(parents=True, exist_ok=True)
        for name in ("backup_private.pem", "backup_public.pem"):
            if (out / name).exists():  # without the old private key the old backups are lost for ever
                sys.exit(f"{out / name} already exists. Choose another folder, and keep the old key for the old backups.")
        passphrase = getpass.getpass("Passphrase for the PRIVATE key (write it down offline): ")
        private, public = crypto.generate_keypair(passphrase)
        (out / "backup_private.pem").write_bytes(private)
        (out / "backup_public.pem").write_bytes(public)
        print(f"Wrote {out}/backup_public.pem (this stays on the host) and {out}/backup_private.pem (move OFFLINE, then delete).")
    elif len(argv) >= 2 and argv[1] == "run":
        public = Path(os.environ.get("NEXUS_BACKUP_PUBLIC_KEY", ""))
        print("backup written:", run_backup(PgSettings.from_env(), public, backup_dir(), AlertChannel.from_env()))
    elif len(argv) >= 2 and argv[1] == "check":
        print("fresh" if check_backup_freshness(backup_dir(), AlertChannel.from_env()) else "ALERT RAISED")
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv)
