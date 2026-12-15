"""Platform procedure: reset MFA for an organisation's ONLY Org Admin (MFA-08, decision D-03).

Needs two written confirmations recorded beforehand: one from the admin, one from the platform owner. Give their
reference codes (capital letters, digits, underscore), never free text. Every use is an audit event.
    python tools/platform_mfa_reset.py --tenant <uuid> --user <uuid> --admin-confirmation CONF_ADMIN_123 --owner-confirmation CONF_OWNER_456
"""
import argparse
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api")]

from db.conn import load_env  # noqa: E402
from nexus_api.identity.mfa import MfaService  # noqa: E402
from nexus_api.identity.service import IdentityError  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tenant", required=True, type=uuid.UUID)
    parser.add_argument("--user", required=True, type=uuid.UUID)
    parser.add_argument("--admin-confirmation", required=True)
    parser.add_argument("--owner-confirmation", required=True)
    args = parser.parse_args(argv)
    load_env()
    try:
        MfaService().platform_mfa_reset(args.tenant, args.user, args.admin_confirmation, args.owner_confirmation)
    except IdentityError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print("MFA reset done and audited. The admin must enrol a new authenticator before privileged work.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
