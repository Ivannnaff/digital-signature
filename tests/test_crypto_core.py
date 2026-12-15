from datetime import datetime, timezone

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import NameOID

from crypto_core import (
    Identity,
    create_root_ca,
    generate_private_key,
    issue_signer_certificate,
    load_certificate,
    load_private_key,
    save_certificate,
    save_private_key,
)

CA_IDENTITY = Identity("Cyber Sec Root CA", "Cyber Sec")
SIGNER_IDENTITY = Identity("Budi Signer", "Cyber Sec")
PASSPHRASE = "rahasia-123"


def verify_issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes)


def test_root_ca_is_self_signed_and_trusted_as_ca():
    _, cert = create_root_ca(CA_IDENTITY)

    assert cert.subject == cert.issuer
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == (
        "Cyber Sec Root CA"
    )
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert cert.not_valid_after_utc > datetime.now(timezone.utc)
    verify_issued_by(cert, cert)


def test_signer_certificate_is_issued_by_root_ca():
    ca_key, ca_cert = create_root_ca(CA_IDENTITY)
    signer_key, signer_cert = issue_signer_certificate(
        ca_key, ca_cert, SIGNER_IDENTITY
    )

    assert signer_cert.issuer == ca_cert.subject
    assert signer_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[
        0
    ].value == "Cyber Sec"
    assert not signer_cert.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value.ca
    assert signer_cert.public_key().public_bytes_raw() == (
        signer_key.public_key().public_bytes_raw()
    )
    verify_issued_by(signer_cert, ca_cert)


def test_signer_certificate_rejected_by_other_ca():
    ca_key, ca_cert = create_root_ca(CA_IDENTITY)
    _, signer_cert = issue_signer_certificate(ca_key, ca_cert, SIGNER_IDENTITY)
    _, rogue_ca = create_root_ca(Identity("Rogue CA", "Rogue"))

    with pytest.raises(InvalidSignature):
        verify_issued_by(signer_cert, rogue_ca)


def test_signer_validity_never_outlives_ca():
    ca_key, ca_cert = create_root_ca(CA_IDENTITY, validity_days=1)
    _, signer_cert = issue_signer_certificate(
        ca_key, ca_cert, SIGNER_IDENTITY, validity_days=365
    )

    assert signer_cert.not_valid_after_utc <= ca_cert.not_valid_after_utc


def test_encrypted_private_key_roundtrip(tmp_path):
    key = generate_private_key()
    path = tmp_path / "signer_key.pem"

    save_private_key(key, path, PASSPHRASE)

    pem = path.read_text()
    assert "ENCRYPTED PRIVATE KEY" in pem
    assert PASSPHRASE not in pem
    assert load_private_key(path, PASSPHRASE).public_key().public_bytes_raw() == (
        key.public_key().public_bytes_raw()
    )


def test_wrong_passphrase_is_rejected(tmp_path):
    key = generate_private_key()
    path = tmp_path / "signer_key.pem"
    save_private_key(key, path, PASSPHRASE)

    with pytest.raises(ValueError):
        load_private_key(path, "salah")


def test_encrypted_key_requires_passphrase(tmp_path):
    key = generate_private_key()
    path = tmp_path / "signer_key.pem"
    save_private_key(key, path, PASSPHRASE)

    with pytest.raises(TypeError):
        load_private_key(path)


def test_unencrypted_key_roundtrip(tmp_path):
    key = generate_private_key()
    path = tmp_path / "ca_key.pem"

    save_private_key(key, path)

    assert "ENCRYPTED PRIVATE KEY" not in path.read_text()
    assert load_private_key(path).public_key().public_bytes_raw() == (
        key.public_key().public_bytes_raw()
    )


def test_corrupt_key_file_is_rejected(tmp_path):
    path = tmp_path / "broken.pem"
    path.write_text("bukan kunci")

    with pytest.raises(ValueError):
        load_private_key(path)


def test_certificate_save_load_roundtrip(tmp_path):
    _, cert = create_root_ca(CA_IDENTITY)
    path = tmp_path / "ca_cert.pem"

    save_certificate(cert, path)

    assert load_certificate(path) == cert


def test_corrupt_certificate_is_rejected(tmp_path):
    path = tmp_path / "broken.pem"
    path.write_text("bukan sertifikat")

    with pytest.raises(ValueError):
        load_certificate(path)
