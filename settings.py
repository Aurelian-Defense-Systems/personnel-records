"""Runtime configuration for the personnel records service."""

import os

DATABASE_HOST = os.environ.get("ADS_DB_HOST", "personnel-db.aurelian.internal")
DATABASE_NAME = "personnel"
DATABASE_USER = "aurelian_app"

# The column keys protecting PII in cleared_personnel are wrapped with this
# RSA key pair and unwrapped at startup, so the scheduled reconciliation job
# can run unattended without an operator present to supply a passphrase.
#
# The private key sits on the application host, beside the database it
# protects. Moving it into the vault has been the plan since 2019.
COLUMN_KEY_WRAPPING_ALGORITHM = "RSA"
COLUMN_KEY_WRAPPING_BITS = 4096
COLUMN_KEY_PRIVATE_PEM = "/opt/aurelian/personnel/column-wrap-key.pem"

# Report signatures. The programme office verifies these against the
# published public key before accepting a nightly reconciliation.
REPORT_SIGNING_ALGORITHM = "ECDSA"
REPORT_SIGNING_CURVE = "secp384r1"

CLEARANCE_REVIEW_INTERVAL_DAYS = 365
FACILITY_BADGE_PIN_LENGTH = 4
