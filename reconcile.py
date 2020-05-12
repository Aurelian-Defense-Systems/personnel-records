"""Nightly reconciliation of cleared-personnel records."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding

import psycopg2

from settings import (
    COLUMN_KEY_PRIVATE_PEM,
    DATABASE_HOST,
    DATABASE_NAME,
    DATABASE_USER,
    REPORT_SIGNING_CURVE,
)


def connect():
    return psycopg2.connect(
        host=DATABASE_HOST,
        dbname=DATABASE_NAME,
        user=DATABASE_USER,
        sslmode="disable",
    )


def unwrap_column_key(wrapped):
    """Unwrap a PII column key with the RSA private key held on this host."""
    with open(COLUMN_KEY_PRIVATE_PEM, "rb") as handle:
        private_key = serialization.load_pem_private_key(handle.read(), password=None)
    return private_key.decrypt(
        wrapped,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def read_clearances(connection, column_key):
    """Decrypt the PII columns for the reconciliation report."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT employee_number, "
            "pgp_sym_decrypt(ssn_encrypted, %s), "
            "pgp_sym_decrypt(dob_encrypted, %s) "
            "FROM cleared_personnel",
            (column_key, column_key),
        )
        return cursor.fetchall()


def sign_report(report_bytes):
    """Sign the nightly reconciliation for the programme office."""
    curves = {"secp384r1": ec.SECP384R1, "secp256r1": ec.SECP256R1}
    signing_key = ec.generate_private_key(curves[REPORT_SIGNING_CURVE]())
    return signing_key.sign(report_bytes, ec.ECDSA(hashes.SHA384()))
