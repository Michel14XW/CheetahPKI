"""Outils de test : petite PKI jetable et répondeur OCSP local (127.0.0.1).

Toutes les clés sont créées en mémoire pendant le test. Rien n'est écrit dans
le dépôt et rien ne sort de la machine.
"""
import datetime
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

UTC = datetime.timezone.utc
HEURE = datetime.timedelta(hours=1)
JOUR = datetime.timedelta(days=1)


def maintenant():
    return datetime.datetime.now(UTC).replace(microsecond=0)


def nouvelle_cle(type_cle="EC"):
    if type_cle == "RSA":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if type_cle == "Ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if type_cle == "Ed448":
        return ed448.Ed448PrivateKey.generate()
    return ec.generate_private_key(ec.SECP256R1())


def hash_pour(cle):
    """Ed25519 et Ed448 imposent `None`."""
    if isinstance(cle, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return None
    return hashes.SHA256()


def nom(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def emettre(cn, cle, emetteur_cn, cle_emetteur, *, ca=False, ocsp_signing=False,
            debut=None, fin=None):
    debut = debut or maintenant() - JOUR
    fin = fin or maintenant() + 30 * JOUR
    builder = (
        x509.CertificateBuilder()
        .subject_name(nom(cn)).issuer_name(nom(emetteur_cn))
        .public_key(cle.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(debut).not_valid_after(fin)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ocsp_signing:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
    return builder.sign(cle_emetteur, hash_pour(cle_emetteur))


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


class Pki:
    """Une CA et un certificat final."""

    def __init__(self, type_cle="EC", cn="CA de test"):
        self.cn = cn
        self.cle = nouvelle_cle(type_cle)
        self.ca = emettre(cn, self.cle, cn, self.cle, ca=True)
        self.final = self.certificat("client.test")

    def certificat(self, cn, **options):
        return emettre(cn, nouvelle_cle(), self.cn, self.cle, **options)

    def delegue(self, cn="Repondeur delegue", type_cle="EC", **options):
        options.setdefault("ocsp_signing", True)
        cle = nouvelle_cle(type_cle)
        return cle, emettre(cn, cle, self.cn, self.cle, **options)


def reponse(cert, emetteur, cle_signature, cert_repondeur, *,
            statut=ocsp.OCSPCertStatus.GOOD, raison=None, this_update=None,
            next_update="defaut", inclure=(), nonce=None, par_empreinte=False,
            hash_certid=None, hash_signature="defaut"):
    """Réponse OCSP en DER, signée avec `cle_signature`."""
    this_update = this_update or maintenant() - HEURE
    if next_update == "defaut":
        next_update = this_update + JOUR
    revoque = statut == ocsp.OCSPCertStatus.REVOKED
    encodage = (ocsp.OCSPResponderEncoding.HASH if par_empreinte
                else ocsp.OCSPResponderEncoding.NAME)
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=cert, issuer=emetteur, algorithm=hash_certid or hashes.SHA256(),
        cert_status=statut, this_update=this_update, next_update=next_update,
        revocation_time=this_update if revoque else None,
        revocation_reason=raison,
    ).responder_id(encodage, cert_repondeur)
    if inclure:
        builder = builder.certificates(list(inclure))
    if nonce is not None:
        builder = builder.add_extension(x509.OCSPNonce(nonce), critical=False)
    if hash_signature == "defaut":
        hash_signature = hash_pour(cle_signature)
    return builder.sign(cle_signature, hash_signature).public_bytes(
        serialization.Encoding.DER)


@contextmanager
def repondeur(fabrique):
    """Sert `fabrique(requete_ocsp) -> bytes` sur un port libre de 127.0.0.1."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            corps = self.rfile.read(int(self.headers["Content-Length"]))
            der = fabrique(ocsp.load_der_ocsp_request(corps))
            self.send_response(200)
            self.send_header("Content-Type", "application/ocsp-response")
            self.send_header("Content-Length", str(len(der)))
            self.end_headers()
            try:
                self.wfile.write(der)
            except ConnectionError:
                pass  # le client a coupé (réponse trop grosse)

        def log_message(self, *args):
            pass

    serveur = HTTPServer(("127.0.0.1", 0), Handler)
    fil = threading.Thread(target=serveur.serve_forever, daemon=True)
    fil.start()
    try:
        yield f"http://127.0.0.1:{serveur.server_port}/"
    finally:
        serveur.shutdown()
        serveur.server_close()
        fil.join()
