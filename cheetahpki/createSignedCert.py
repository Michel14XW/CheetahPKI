import os
from cryptography import x509
from cryptography.x509.oid import AuthorityInformationAccessOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
import datetime

from .exceptions import (
    PublicKeyFileNotFoundError,
    PublicKeyLoadError,
    PrivateKeyFileNotFoundError,
    PrivateKeyLoadError,
    CertificateLoadError,
)
from ._keyfiles import certificate_path, default_certificate_name, save_certificate
from ._load import hide_received_text, load_certificate, load_private_key, load_public_key, read_file
from ._name import is_valid_email, build_subject_name, build_san_general_names
from .extensions import merge_extensions, build_override_extensions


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
    if isinstance(private_key, (Ed25519PrivateKey, Ed448PrivateKey)):
        return None
    return _resolve_hash(signature_hash)


def _end_entity_key_usage(public_key):
    if isinstance(public_key, RSAPublicKey):
        return x509.KeyUsage(
            digital_signature=True, key_cert_sign=False, crl_sign=False,
            key_encipherment=True, data_encipherment=True,
            content_commitment=False, key_agreement=False,
            encipher_only=False, decipher_only=False,
        )
    elif isinstance(public_key, EllipticCurvePublicKey):
        return x509.KeyUsage(
            digital_signature=True, key_cert_sign=False, crl_sign=False,
            key_encipherment=False, data_encipherment=False,
            content_commitment=False, key_agreement=True,
            encipher_only=False, decipher_only=False,
        )
    else:
        return x509.KeyUsage(
            digital_signature=True, key_cert_sign=False, crl_sign=False,
            key_encipherment=False, data_encipherment=False,
            content_commitment=False, key_agreement=False,
            encipher_only=False, decipher_only=False,
        )


@hide_received_text
def createSignedCertFromBytes(
    public_key_pem: bytes,
    pseudo: str,
    company: str,
    department: str,
    city: str,
    region: str,
    country_code: str,
    email: str,
    valid_days: int,
    ca_private_key_pem: bytes,
    ca_cert_pem: bytes,
    ca_key_password: str = None,
    alt_names: list = None,
    ip_addresses: list = None,
    ocsp_url: str = None,
    ca_issuers_url: str = None,
    crl_url: str = None,
    signature_hash: str = None,
    extra_extensions: list = None,
    key_usage: x509.KeyUsage = None,
    extended_key_usage: list = None,
    subject: x509.Name = None,
) -> bytes:
    """
    Crée un certificat utilisateur signé par une CA intermédiaire et renvoie
    ses bytes PEM (tout en mémoire, aucun accès filesystem).

    extra_extensions (list[(extension, critical)] | list[extension], optionnel,
        cheetahpki >= 0.0.16) : extensions X.509 supplémentaires à injecter
        avant la signature, fournies typiquement par un `CertificateTemplate`
        côté Django (Extended Key Usage applicatif, Certificate Policies, etc.).
        Chaque élément peut être soit un `x509.ExtensionType`, soit un tuple
        `(extension, critical: bool)`. Depuis 0.0.22, une extension dont l'OID
        est déjà posé par défaut (KeyUsage, EKU, SAN, AIA…) **remplace** celle
        par défaut au lieu de lever « This extension has already been set ».
        ``NO_EXTENDED_KEY_USAGE`` retire l'EKU.

    key_usage (x509.KeyUsage | None, cheetahpki >= 0.0.22) : KeyUsage posé
        **critique** à la place de celui déduit du type de clé. ``None`` =
        comportement 0.0.21.

    extended_key_usage (list[ObjectIdentifier] | None, cheetahpki >= 0.0.22) :
        EKU à poser à la place de ``serverAuth + clientAuth``. Une liste
        **vide** = pas d'EKU du tout. ``None`` = comportement 0.0.21.

    subject (x509.Name | None, cheetahpki >= 0.0.22) : DN utilisé **tel quel**
        (typiquement ``csr.subject`` pour reprendre le sujet d'un PKCS#10 avec
        ses attributs ``serialNumber``, un ``C`` non standard, etc.). Les
        champs pseudo/company/department/city/region/country_code sont alors
        ignorés pour le DN (pseudo/company deviennent facultatifs).
    """
    if subject is not None and not isinstance(subject, x509.Name):
        raise TypeError("subject doit être un cryptography.x509.Name.")
    if subject is None and (not pseudo or not company):
        raise ValueError("Les champs 'pseudo' et 'company' sont obligatoires.")
    # L'e-mail est optionnel (0.0.20) : on ne le valide que s'il est fourni.
    if email and not is_valid_email(email):
        raise ValueError("Adresse email invalide.")
    if valid_days <= 0:
        raise ValueError("La durée de validité doit être positive.")

    public_key = load_public_key(public_key_pem, "Clé publique", PublicKeyLoadError)
    ca_cert = load_certificate(ca_cert_pem, "Certificat de la CA", CertificateLoadError)
    ca_private_key = load_private_key(
        ca_private_key_pem, ca_key_password, "Clé privée de la CA", PrivateKeyLoadError)

    if subject is None:
        subject = build_subject_name(
            country_code=country_code, region=region, city=city,
            company=company, department=department, common_name=pseudo,
        )

    valid_from = datetime.datetime.now(datetime.UTC)
    valid_to = valid_from + datetime.timedelta(days=valid_days)

    extensions = [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (_end_entity_key_usage(public_key), True),
        (x509.ExtendedKeyUsage([
            x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
            x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
        ]), False),
        (x509.SubjectKeyIdentifier.from_public_key(public_key), False),
        (x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key()), False),
    ]

    # SAN — uniquement si au moins un GeneralName (cryptography refuse un SAN
    # vide). L'e-mail n'y figure que s'il a été fourni.
    san_names = build_san_general_names(email, alt_names, ip_addresses)
    if san_names:
        extensions.append((x509.SubjectAlternativeName(san_names), False))

    aia_descriptions = []
    if ocsp_url:
        aia_descriptions.append(x509.AccessDescription(
            AuthorityInformationAccessOID.OCSP,
            x509.UniformResourceIdentifier(ocsp_url),
        ))
    if ca_issuers_url:
        aia_descriptions.append(x509.AccessDescription(
            AuthorityInformationAccessOID.CA_ISSUERS,
            x509.UniformResourceIdentifier(ca_issuers_url),
        ))
    if aia_descriptions:
        extensions.append((x509.AuthorityInformationAccess(aia_descriptions), False))

    if crl_url:
        extensions.append((
            x509.CRLDistributionPoints([
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(crl_url)],
                    relative_name=None, reasons=None, crl_issuer=None,
                )
            ]),
            False,
        ))

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(valid_from)
        .not_valid_after(valid_to)
    )
    # Surcharges (0.0.22) : extra_extensions (CertificateTemplate Django,
    # >= 0.0.16) puis key_usage / extended_key_usage explicites. Fusion par OID :
    # une surcharge remplace l'extension par défaut de même OID.
    overrides = build_override_extensions(
        key_usage=key_usage,
        extended_key_usage=extended_key_usage,
        extra_extensions=extra_extensions,
    )
    for ext, critical in merge_extensions(extensions, overrides):
        builder = builder.add_extension(ext, critical=critical)

    certificate = builder.sign(
        private_key=ca_private_key,
        algorithm=_signing_hash(ca_private_key, signature_hash),
    )
    return certificate.public_bytes(serialization.Encoding.PEM)


def createSignedCert(
    public_key_path: str,
    pseudo: str,
    company: str,
    department: str,
    city: str,
    region: str,
    country_code: str,
    email: str,
    valid_days: int,
    ca_private_key_path: str,
    ca_cert_path: str,
    ca_key_password: str = None,
    alt_names: list = None,
    ip_addresses: list = None,
    output_folder: str = "certificate",
    output_filename: str = None,
    ocsp_url: str = None,
    ca_issuers_url: str = None,
    crl_url: str = None,
    signature_hash: str = None,
    extra_extensions: list = None,
    key_usage: x509.KeyUsage = None,
    extended_key_usage: list = None,
    subject: x509.Name = None,
    overwrite: bool = False,
):
    """
    Variante filesystem : lit les PEM depuis des fichiers, écrit le certificat
    signé sur disque et retourne son chemin.
    Sans `output_filename`, le fichier porte le nom `pseudo`, qui ne doit alors pas
    contenir de chemin (`ValueError`). Un fichier existant n'est remplacé qu'avec
    `overwrite=True` ; sinon `CertificateSaveError`, avant toute signature.
    Pour une exécution 100% en mémoire, voir `createSignedCertFromBytes`.
    """
    public_key_path = os.path.abspath(public_key_path)
    ca_private_key_path = os.path.abspath(ca_private_key_path)
    ca_cert_path = os.path.abspath(ca_cert_path)
    output_path = certificate_path(
        os.path.abspath(output_folder),
        output_filename or default_certificate_name(pseudo), overwrite)

    public_key_pem = read_file(public_key_path, "Clé publique", PublicKeyFileNotFoundError)
    ca_cert_pem = read_file(ca_cert_path, "Certificat de la CA", CertificateLoadError)
    ca_private_key_pem = read_file(
        ca_private_key_path, "Clé privée de la CA", PrivateKeyFileNotFoundError)

    cert_pem = createSignedCertFromBytes(
        public_key_pem=public_key_pem,
        pseudo=pseudo,
        company=company,
        department=department,
        city=city,
        region=region,
        country_code=country_code,
        email=email,
        valid_days=valid_days,
        ca_private_key_pem=ca_private_key_pem,
        ca_cert_pem=ca_cert_pem,
        ca_key_password=ca_key_password,
        alt_names=alt_names,
        ip_addresses=ip_addresses,
        ocsp_url=ocsp_url,
        ca_issuers_url=ca_issuers_url,
        crl_url=crl_url,
        signature_hash=signature_hash,
        extra_extensions=extra_extensions,
        key_usage=key_usage,
        extended_key_usage=extended_key_usage,
        subject=subject,
    )

    save_certificate(output_path, cert_pem, overwrite)
    return output_path
