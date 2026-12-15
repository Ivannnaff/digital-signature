from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from crypto_core.keys import generate_private_key

CA_VALIDITY_DAYS = 3650
SIGNER_VALIDITY_DAYS = 365


@dataclass(frozen=True)
class Identity:
    common_name: str
    organization: str


def _name(identity: Identity) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, identity.common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, identity.organization),
        ]
    )


def _key_usage(*, key_cert_sign: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not key_cert_sign,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=key_cert_sign,
        crl_sign=key_cert_sign,
        encipher_only=False,
        decipher_only=False,
    )


def create_root_ca(
    identity: Identity, validity_days: int = CA_VALIDITY_DAYS
) -> tuple[Ed25519PrivateKey, x509.Certificate]:
    key = generate_private_key()
    subject = _name(identity)
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(key_cert_sign=True), critical=True)
        .sign(key, None)
    )
    return key, cert


def issue_signer_certificate(
    ca_key: Ed25519PrivateKey,
    ca_cert: x509.Certificate,
    identity: Identity,
    validity_days: int = SIGNER_VALIDITY_DAYS,
) -> tuple[Ed25519PrivateKey, x509.Certificate]:
    key = generate_private_key()
    now = datetime.now(timezone.utc)
    # A signer cert must never outlive the CA that vouches for it.
    not_after = min(
        now + timedelta(days=validity_days), ca_cert.not_valid_after_utc
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(identity))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(key_cert_sign=False), critical=True)
        .sign(ca_key, None)
    )
    return key, cert


def save_certificate(cert: x509.Certificate, path: Path) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def load_certificate(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())
