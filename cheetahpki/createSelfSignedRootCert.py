import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
import datetime
import uuid

from .exceptions import (
    PrivateKeyFileNotFoundError,
    PrivateKeyLoadError,
)
from ._keyfiles import certificate_path, save_certificate
from ._load import hide_received_text, load_private_key, read_file
from ._name import is_valid_email, build_subject_name


_HASH_ALIASES = {
    'sha256': hashes.SHA256,
    'sha-256': hashes.SHA256,
    'sha384': hashes.SHA384,
    'sha-384': hashes.SHA384,
    'sha512': hashes.SHA512,
    'sha-512': hashes.SHA512,
}


def _resolve_hash(name):
    if not name:
        return hashes.SHA256()
    key = name.strip().lower()
    if key not in _HASH_ALIASES:
        raise ValueError(
            "Algorithme de hash non supporté. "
            f"Acceptés : {', '.join(sorted(_HASH_ALIASES))}."
        )
    return _HASH_ALIASES[key]()


def _signing_hash(private_key, signature_hash: str = None):
    """
    Détermine l'algorithme de hash utilisé pour la signature.
    - Ed25519 / Ed448 → None (cryptography refuse tout hash explicite).
    - Sinon → SHA-256 par défaut, ou SHA-384/SHA-512 si signature_hash le précise.
    """
    if isinstance(private_key, (Ed25519PrivateKey, Ed448PrivateKey)):
        return None
    return _resolve_hash(signature_hash)


def _validate_root_inputs(pseudo, company, email, valid_days):
    if not pseudo or not company:
        raise ValueError("Les champs 'pseudo' et 'company' sont obligatoires.")
    # L'e-mail est optionnel (0.0.20) : on ne le valide que s'il est fourni.
    if email and not is_valid_email(email):
        raise ValueError("Adresse email invalide.")
    if valid_days <= 0:
        raise ValueError("La durée de validité doit être positive.")


@hide_received_text
def createSelfSignedRootCertFromBytes(
    pseudo: str,
    company: str,
    city: str,
    region: str,
    country_code: str,
    email: str,
    valid_days: int,
    private_key_pem: bytes,
    key_password: str = None,
    signature_hash: str = None,
) -> bytes:
    """
    Crée un certificat auto-signé pour une CA root et renvoie ses bytes PEM
    (aucun accès filesystem pour la clé privée ni pour le certificat).

    Args:
        pseudo, company, city, region, country_code, email, valid_days : identiques à createSelfSignedRootCert.
        private_key_pem (bytes): Contenu PEM de la clé privée.
        key_password (str, optional): Mot de passe pour déchiffrer la clé privée.

    Returns:
        bytes: Certificat au format PEM.
    """
    _validate_root_inputs(pseudo, company, email, valid_days)

    private_key = load_private_key(
        private_key_pem, key_password, "Clé privée", PrivateKeyLoadError)

    subject = issuer = build_subject_name(
        country_code=country_code, region=region, city=city,
        company=company, common_name=pseudo,
    )

    valid_from = datetime.datetime.now(datetime.UTC)
    valid_to = valid_from + datetime.timedelta(days=valid_days)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(valid_from)
        .not_valid_after(valid_to)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                key_encipherment=False, data_encipherment=False,
                content_commitment=False, key_agreement=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .sign(
            private_key=private_key,
            algorithm=_signing_hash(private_key, signature_hash),
        )
    )

    return certificate.public_bytes(serialization.Encoding.PEM)


def createSelfSignedRootCert(
    pseudo: str,
    company: str,
    city: str,
    region: str,
    country_code: str,
    email: str,
    valid_days: int,
    private_key_path: str,
    key_password: str = None,
    output_folder: str = None,
    output_filename: str = None,
    signature_hash: str = None,
    overwrite: bool = False,
):
    """
    Crée un certificat auto-signé pour une CA root sans champ département.
    Écrit le certificat sur le filesystem et retourne son chemin. Un fichier existant
    n'est remplacé qu'avec `overwrite=True` ; sinon `CertificateSaveError`.

    Pour une variante sans filesystem, voir `createSelfSignedRootCertFromBytes`.
    """
    cert_filename = certificate_path(
        output_folder or "certificate",
        output_filename or f"root_ca_certificate_{uuid.uuid4()}", overwrite)

    private_key_path = os.path.abspath(private_key_path)
    private_key_pem = read_file(private_key_path, "Clé privée", PrivateKeyFileNotFoundError)

    cert_pem = createSelfSignedRootCertFromBytes(
        pseudo=pseudo,
        company=company,
        city=city,
        region=region,
        country_code=country_code,
        email=email,
        valid_days=valid_days,
        private_key_pem=private_key_pem,
        key_password=key_password,
        signature_hash=signature_hash,
    )

    save_certificate(cert_filename, cert_pem, overwrite)
    return cert_filename
