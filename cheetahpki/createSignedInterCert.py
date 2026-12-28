import os
from cryptography import x509
from cryptography.x509.oid import AuthorityInformationAccessOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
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
from .extensions import merge_extensions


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


@hide_received_text
def createSignedInterCertFromBytes(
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
) -> bytes:
    """
    Crée un certificat de CA intermédiaire signé par la CA root et renvoie
    ses bytes PEM (sans accès filesystem).

    extra_extensions (list[(extension, critical)] | list[extension], optionnel,
        cheetahpki >= 0.0.16) : extensions X.509 supplémentaires à injecter
        avant la signature, fournies par un `CertificateTemplate` côté Django.
        Chaque élément est soit un objet `x509.ExtensionType`, soit un tuple
        `(extension, critical: bool)`. Les extensions sont ajoutées après les
        extensions par défaut, dans l'ordre fourni ; depuis 0.0.22, une
        extension dont l'OID est déjà posé par défaut le **remplace**.
    """
    if not pseudo or not company:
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

    subject = build_subject_name(
        country_code=country_code, region=region, city=city,
        company=company, department=department, common_name=pseudo,
    )

    valid_from = datetime.datetime.now(datetime.UTC)
    valid_to = valid_from + datetime.timedelta(days=valid_days)

    # 0.0.24 (RFC 5280) : BasicConstraints et KeyUsage CRITIQUES (§4.2.1.9 :
    # « MUST » pour une CA ; §4.2.1.3 : « SHOULD ») et PAS d'ExtendedKeyUsage.
    # Jusqu'à 0.0.23, la CA intermédiaire portait serverAuth + clientAuth : les
    # vérificateurs qui imposent l'imbrication des EKU (CryptoAPI, Go, NSS…)
    # rejetaient alors tout certificat émis en dessous pour un autre usage
    # (signature X-Road sans EKU, répondeur OCSPSigning, TSA timeStamping).
    # Pour restreindre la CA à certains usages, passer un
    # `x509.ExtendedKeyUsage([...])` dans `extra_extensions`.
    extensions = [
        (x509.BasicConstraints(ca=True, path_length=0), True),
        (x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            key_encipherment=False, data_encipherment=False,
            content_commitment=False, key_agreement=False,
            encipher_only=False, decipher_only=False,
        ), True),
        (x509.SubjectKeyIdentifier.from_public_key(public_key), False),
        (x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key()), False),
    ]

    # SAN — posé uniquement s'il contient au moins un GeneralName.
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
        extensions.append((x509.CRLDistributionPoints([
            x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier(crl_url)],
                relative_name=None, reasons=None, crl_issuer=None,
            )
        ]), False))

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(valid_from)
        .not_valid_after(valid_to)
    )
    # Extensions issues d'un CertificateTemplate (Django) — cheetahpki >= 0.0.16.
    # Depuis 0.0.22 : fusion par OID (une surcharge remplace l'extension par
    # défaut de même OID au lieu de lever « already set »).
    for ext, critical in merge_extensions(extensions, extra_extensions):
        builder = builder.add_extension(ext, critical=critical)

    certificate = builder.sign(
        private_key=ca_private_key,
        algorithm=_signing_hash(ca_private_key, signature_hash),
    )
    return certificate.public_bytes(serialization.Encoding.PEM)


def createSignedInterCert(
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
    overwrite: bool = False,
):
    """
    Variante filesystem : lit les PEM depuis des fichiers, écrit le certificat
    intermédiaire signé sur disque et retourne son chemin.
    Sans `output_filename`, le fichier porte le nom `pseudo`, qui ne doit alors pas
    contenir de chemin (`ValueError`). Un fichier existant n'est remplacé qu'avec
    `overwrite=True` ; sinon `CertificateSaveError`, avant toute signature.
    Pour une exécution 100% en mémoire, voir `createSignedInterCertFromBytes`.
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

    cert_pem = createSignedInterCertFromBytes(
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
    )

    save_certificate(output_path, cert_pem, overwrite)
    return output_path
