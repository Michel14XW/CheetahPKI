"""
Client OCSP léger conforme RFC 6960.

Expose `checkOCSPStatus(cert_pem, ca_cert_pem, ocsp_url)` qui interroge un
répondeur OCSP via HTTP POST et retourne le statut de révocation d'un
certificat émis par `ca_cert_pem`.

Utilisation typique depuis l'application Django (intégration vXtend-PKI) :

    from cheetahpki import checkOCSPStatus, OCSPCheckError
    try:
        status, reason, this_update = checkOCSPStatus(
            cert_pem=user_cert_pem,
            ca_cert_pem=inter_ca_pem,
            ocsp_url="http://pki.example.org/ocsp/",
            timeout=10,
        )
        if status == "REVOKED":
            ...
    except OCSPCheckError as exc:
        ...

Un statut n'est rendu que si la réponse est prouvée (RFC 6960 §3.2) : signature
de la CA émettrice ou d'un répondeur qu'elle a délégué, bon certificat, dates
valables, nonce identique s'il est renvoyé. Sinon : `OCSPCheckError`.

Limites :
    - la révocation du certificat du répondeur délégué n'est pas contrôlée ;
    - beaucoup de répondeurs ne renvoient pas le nonce. Une ancienne réponse
      peut alors être rejouée jusqu'à son `nextUpdate`.

Cette implémentation n'utilise que `cryptography` et `urllib` (stdlib) ; aucune
dépendance HTTP tierce, ce qui simplifie le packaging.

Ajouté en cheetahpki 0.0.16 — chantier 1 todo.md.
"""

from __future__ import annotations

import datetime
import hmac
import os
import urllib.error
import urllib.request
from typing import Optional, Tuple
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.ocsp import OCSPResponseStatus, OCSPCertStatus
from cryptography.x509.oid import ExtendedKeyUsageOID, SignatureAlgorithmOID

from ._load import load_certificate
from .exceptions import OCSPCheckError

__all__ = ("checkOCSPStatus",)


# Mapping x509.ReasonFlags -> chaîne utilisée par l'application Django.
# On reprend exactement les valeurs supportées par cheetahpki côté CRL pour
# rester homogène (cf. generateCRL._REASON_MAP).
_REVOCATION_REASON_NAMES = {
    x509.ReasonFlags.unspecified: "unspecified",
    x509.ReasonFlags.key_compromise: "key_compromise",
    x509.ReasonFlags.ca_compromise: "ca_compromise",
    x509.ReasonFlags.affiliation_changed: "affiliation_changed",
    x509.ReasonFlags.superseded: "superseded",
    x509.ReasonFlags.cessation_of_operation: "cessation_of_operation",
    x509.ReasonFlags.certificate_hold: "certificate_hold",
    x509.ReasonFlags.privilege_withdrawn: "privilege_withdrawn",
    x509.ReasonFlags.aa_compromise: "aa_compromise",
    x509.ReasonFlags.remove_from_crl: "remove_from_crl",
}


# Une réponse OCSP fait quelques Ko, certificat du répondeur compris.
_MAX_RESPONSE_BYTES = 64 * 1024
_NONCE_BYTES = 32  # RFC 9654 §2.1


def _utc(obj, name: str) -> Optional[datetime.datetime]:
    """Lit une date en UTC, avec ou sans les attributs `*_utc` de cryptography."""
    if hasattr(obj, f"{name}_utc"):
        return getattr(obj, f"{name}_utc")
    value = getattr(obj, name)
    return value.replace(tzinfo=datetime.timezone.utc) if value else None


def _matching_response(response, cert, issuer):
    """Retourne la SingleResponse qui porte sur `cert` émis par `issuer`."""
    matches = []
    for single in response.responses:
        # Le CertID attendu est recalculé avec l'algorithme choisi par le répondeur.
        expected = (
            ocsp.OCSPRequestBuilder()
            .add_certificate(cert, issuer, single.hash_algorithm)
            .build()
        )
        if (
            single.serial_number == expected.serial_number
            and single.issuer_name_hash == expected.issuer_name_hash
            and single.issuer_key_hash == expected.issuer_key_hash
        ):
            matches.append(single)
    if not matches:
        raise OCSPCheckError("La réponse OCSP ne concerne pas le certificat demandé.")
    # Plusieurs réponses pour le même certificat : une révocation l'emporte.
    return next(
        (s for s in matches if s.certificate_status == OCSPCertStatus.REVOKED),
        matches[0],
    )


def _is_responder(cert, response) -> bool:
    """`cert` est-il celui annoncé par le champ responderID ?"""
    if response.responder_name is not None:
        return cert.subject == response.responder_name
    key_hash = x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest
    return key_hash == response.responder_key_hash


def _check_delegate(cert, issuer, now, skew) -> None:
    """Contrôle un répondeur délégué par la CA (RFC 6960 §4.2.2.2)."""
    try:
        cert.verify_directly_issued_by(issuer)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise OCSPCheckError(
            "Signataire OCSP refusé : son certificat n'est pas émis directement "
            "par la CA émettrice."
        ) from exc
    if not (
        _utc(cert, "not_valid_before") - skew <= now <= _utc(cert, "not_valid_after") + skew
    ):
        raise OCSPCheckError(
            "Signataire OCSP refusé : certificat hors de sa période de validité."
        )
    try:
        usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        usages = ()
    if ExtendedKeyUsageOID.OCSP_SIGNING not in usages:
        raise OCSPCheckError("Signataire OCSP refusé : usage OCSPSigning absent.")


def _verify_rsa_pss(public_key, signature, signed) -> None:
    """RSA-PSS avec SHA-256, SHA-384 ou SHA-512, y compris dans MGF1.

    `cryptography` ne dit pas quel hachage la réponse annonce : les trois sont essayés.
    """
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise OCSPCheckError("Signature OCSP en RSA-PSS, mais la clé n'est pas une clé RSA.")
    for hash_algorithm in (hashes.SHA256(), hashes.SHA384(), hashes.SHA512()):
        pss = padding.PSS(padding.MGF1(hash_algorithm), padding.PSS.AUTO)
        try:
            public_key.verify(signature, signed, pss, hash_algorithm)
            return
        except InvalidSignature:
            continue
    raise OCSPCheckError(
        "Signature OCSP invalide, ou en RSA-PSS avec un hachage autre que SHA-256, "
        "SHA-384 ou SHA-512."
    )


def _verify_signature(public_key, response) -> None:
    """Vérifie la signature de la réponse avec `public_key`."""
    signature, signed = response.signature, response.tbs_response_bytes
    try:
        if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            public_key.verify(signature, signed)
            return
        if response.signature_algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS:
            _verify_rsa_pss(public_key, signature, signed)
            return
        hash_algorithm = response.signature_hash_algorithm
        if hash_algorithm is None or isinstance(hash_algorithm, (hashes.MD5, hashes.SHA1)):
            raise OCSPCheckError("Signature OCSP refusée : algorithme trop faible ou inattendu.")
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, signed, padding.PKCS1v15(), hash_algorithm)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, signed, ec.ECDSA(hash_algorithm))
        else:
            raise OCSPCheckError("Signature OCSP : type de clé non pris en charge.")
    except InvalidSignature as exc:
        raise OCSPCheckError("Signature OCSP invalide.") from exc


def _verify_responder(response, issuer, extra_cert, now, skew) -> None:
    """Le signataire est la CA émettrice, ou un répondeur qu'elle a délégué."""
    if _is_responder(issuer, response):
        _verify_signature(issuer.public_key(), response)
        return
    candidates = list(response.certificates)
    if extra_cert is not None:
        candidates.append(extra_cert)
    for cert in candidates:
        if _is_responder(cert, response):
            _check_delegate(cert, issuer, now, skew)
            _verify_signature(cert.public_key(), response)
            return
    raise OCSPCheckError(
        "Signataire OCSP inconnu : ni la CA émettrice, ni un certificat fourni. "
        "Si le répondeur n'envoie pas le sien, le passer dans `responder_cert_pem`."
    )


def _check_dates(single, now, skew, max_age) -> None:
    this_update, next_update = _utc(single, "this_update"), _utc(single, "next_update")
    if this_update > now + skew:
        raise OCSPCheckError(f"Réponse OCSP datée dans le futur (thisUpdate {this_update}).")
    if next_update is not None:
        if now > next_update + skew:
            raise OCSPCheckError(f"Réponse OCSP périmée (nextUpdate {next_update}).")
    elif now - this_update > max_age + skew:
        raise OCSPCheckError(
            f"Réponse OCSP trop ancienne (thisUpdate {this_update}, sans nextUpdate)."
        )


def _check_nonce(response, nonce: bytes) -> None:
    """Un nonce renvoyé doit être celui de la requête. Absent : accepté."""
    try:
        received = response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
    except x509.ExtensionNotFound:
        return
    if not hmac.compare_digest(received, nonce):
        raise OCSPCheckError("Nonce OCSP différent de celui de la requête.")


def _normalize_status(response_status: OCSPCertStatus) -> str:
    if response_status == OCSPCertStatus.GOOD:
        return "GOOD"
    if response_status == OCSPCertStatus.REVOKED:
        return "REVOKED"
    return "UNKNOWN"


def checkOCSPStatus(
    cert_pem: bytes,
    ca_cert_pem: bytes,
    ocsp_url: str,
    timeout: int = 10,
    responder_cert_pem: Optional[bytes] = None,
    max_age_seconds: int = 86400,
    clock_skew_seconds: int = 300,
) -> Tuple[str, Optional[str], datetime.datetime]:
    """
    Interroge un répondeur OCSP (RFC 6960) et retourne le statut de révocation
    d'un certificat.

    Args:
        cert_pem (bytes): Certificat à vérifier, format PEM.
        ca_cert_pem (bytes): Certificat de l'autorité émettrice (CA intermédiaire
            ou root), format PEM. Utilisé pour calculer issuerNameHash /
            issuerKeyHash de la requête OCSP.
        ocsp_url (str): URL HTTP/HTTPS du répondeur OCSP.
        timeout (int, optionnel): Timeout (secondes) de la requête HTTP. Défaut : 10.
        responder_cert_pem (bytes, optionnel): Certificat du répondeur délégué,
            s'il ne l'envoie pas dans sa réponse. Il subit les mêmes contrôles :
            émis directement par la CA, valide, usage OCSPSigning.
        max_age_seconds (int, optionnel): Âge maximal d'une réponse sans
            `nextUpdate`. Défaut : 24 heures.
        clock_skew_seconds (int, optionnel): Écart d'horloge toléré. Défaut : 5 minutes.

    Returns:
        tuple[str, str | None, datetime.datetime]:
            - status (str)            : "GOOD" | "REVOKED" | "UNKNOWN".
            - revocation_reason (str) : raison RFC 5280 si REVOKED, sinon None.
            - this_update (datetime)  : `thisUpdate` de la réponse OCSP (UTC).

    Raises:
        OCSPCheckError: Pour toute erreur réseau, réponse OCSP malformée, statut
            non `SUCCESSFUL`, ou réponse non prouvée (signature, signataire,
            certificat concerné, dates, nonce). Ne jamais traiter cette erreur
            comme un statut « GOOD ».
    """
    if not ocsp_url:
        raise OCSPCheckError("URL OCSP manquante.")
    try:
        scheme = urlsplit(ocsp_url).scheme
    except ValueError as exc:
        raise OCSPCheckError(f"URL OCSP illisible (http ou https attendu) : {exc}") from exc
    if scheme not in ("http", "https"):
        raise OCSPCheckError("URL OCSP refusée : seuls http et https sont acceptés.")

    cert = load_certificate(cert_pem, "Certificat à vérifier", OCSPCheckError)
    issuer = load_certificate(ca_cert_pem, "Certificat de la CA émettrice", OCSPCheckError)
    responder_cert = None
    if responder_cert_pem is not None:
        responder_cert = load_certificate(
            responder_cert_pem, "Certificat du répondeur", OCSPCheckError)

    try:
        cert.verify_directly_issued_by(issuer)
    except Exception as exc:
        raise OCSPCheckError(
            "Le certificat à vérifier n'a pas été émis par la CA fournie, ou son "
            f"algorithme n'est pas pris en charge ({type(exc).__name__})."
        ) from exc

    nonce = os.urandom(_NONCE_BYTES)
    try:
        ocsp_request = (
            ocsp.OCSPRequestBuilder()
            .add_certificate(cert, issuer, hashes.SHA256())
            .add_extension(x509.OCSPNonce(nonce), critical=False)
            .build()
        )
        request_der = ocsp_request.public_bytes(serialization.Encoding.DER)
    except Exception as exc:
        raise OCSPCheckError(f"Construction de la requête OCSP impossible : {exc}") from exc

    http_request = urllib.request.Request(
        url=ocsp_url,
        data=request_der,
        method="POST",
        headers={
            "Content-Type": "application/ocsp-request",
            "Accept": "application/ocsp-response",
        },
    )

    try:
        with urllib.request.urlopen(http_request, timeout=timeout) as response:
            response_der = response.read(_MAX_RESPONSE_BYTES + 1)
    except urllib.error.URLError as exc:
        raise OCSPCheckError(f"Échec réseau OCSP ({ocsp_url}) : {exc}") from exc
    except Exception as exc:
        raise OCSPCheckError(f"Erreur HTTP OCSP ({ocsp_url}) : {exc}") from exc

    if len(response_der) > _MAX_RESPONSE_BYTES:
        raise OCSPCheckError(f"Réponse OCSP trop grosse (plus de {_MAX_RESPONSE_BYTES} octets).")

    try:
        ocsp_response = ocsp.load_der_ocsp_response(response_der)
    except Exception as exc:
        raise OCSPCheckError(f"Réponse OCSP non parsable : {exc}") from exc

    if ocsp_response.response_status != OCSPResponseStatus.SUCCESSFUL:
        raise OCSPCheckError(
            f"Réponse OCSP non SUCCESSFUL : {ocsp_response.response_status.name}"
        )

    now = datetime.datetime.now(datetime.timezone.utc)
    skew = datetime.timedelta(seconds=clock_skew_seconds)
    try:
        _verify_responder(ocsp_response, issuer, responder_cert, now, skew)
        single = _matching_response(ocsp_response, cert, issuer)
        _check_dates(single, now, skew, datetime.timedelta(seconds=max_age_seconds))
        _check_nonce(ocsp_response, nonce)
        status = _normalize_status(single.certificate_status)
        reason = single.revocation_reason
        this_update = _utc(single, "this_update")
    except OCSPCheckError:
        raise
    except Exception as exc:  # champ illisible, algorithme inconnu...
        raise OCSPCheckError(f"Réponse OCSP non vérifiable : {exc}") from exc

    revocation_reason: Optional[str] = None
    if status == "REVOKED":
        revocation_reason = _REVOCATION_REASON_NAMES.get(reason, "unspecified")

    return status, revocation_reason, this_update
