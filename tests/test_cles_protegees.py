"""Clés privées protégées par mot de passe : format écrit, anciennes clés lisibles."""
import os
import tempfile
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import cheetahpki
from cheetahpki import PrivateKeyLoadError, load_pqc_private_key_pem, pqc

MDP = "mot-de-passe-de-test"


def tours_du_conteneur(pem):
    """Nombre de tours PBKDF2 écrit dans un conteneur « PQC ENCRYPTED PRIVATE KEY »."""
    _, der = pqc._pem_to_der(pem, pqc._PQC_ENC_PRIV_LABEL)
    _, corps, _ = pqc._read_tlv(der)
    _, _oid, suite = pqc._read_tlv(corps)
    _, _algo, suite = pqc._read_tlv(corps, suite)
    _, tours, _ = pqc._read_tlv(corps, suite)
    return int.from_bytes(tours, "big")


def conteneur_piege(tours):
    return pqc._b64_pem(pqc._PQC_ENC_PRIV_LABEL, pqc._der_seq(
        pqc._der_oid(pqc._PQC_ENC_CONTAINER_OID), pqc._der_utf8("ML-DSA-65"),
        pqc._der_int(tours), pqc._der_octet(b"s" * 16), pqc._der_octet(b"n" * 12),
        pqc._der_octet(b"c" * 48)))


class CleRSA(unittest.TestCase):
    """L'ancien format (« Proc-Type: 4,ENCRYPTED ») protège mal le mot de passe."""

    def verifier_pkcs8(self, pem):
        self.assertTrue(pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"), pem[:40])
        self.assertNotIn(b"DEK-Info", pem)
        cle = serialization.load_pem_private_key(pem, MDP.encode())
        self.assertIsInstance(cle, rsa.RSAPrivateKey)

    def test_en_memoire(self):
        self.verifier_pkcs8(cheetahpki.generateKeyPairBytes(
            algorithm="RSA", key_size=2048, private_key_password=MDP)[0])

    def test_sur_disque(self):
        with tempfile.TemporaryDirectory() as dossier:
            chemin, _ = cheetahpki.generateKeyPair(
                "alice", key_size=2048, key_directory=dossier, private_key_password=MDP)
            with open(chemin, "rb") as f:
                self.verifier_pkcs8(f.read())

    def test_les_deux_formats_servent_a_signer(self):
        """Une clé de CA écrite par la 0.0.24 reste utilisable partout."""
        cle = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        chiffrement = serialization.BestAvailableEncryption(MDP.encode())
        _, sujet = cheetahpki.generateKeyPairBytes(algorithm="EC")
        for format_, entete in (("TraditionalOpenSSL", b"-----BEGIN RSA PRIVATE KEY-----"),
                                ("PKCS8", b"-----BEGIN ENCRYPTED PRIVATE KEY-----")):
            with self.subTest(format=format_):
                prive = cle.private_bytes(serialization.Encoding.PEM,
                                          getattr(serialization.PrivateFormat, format_), chiffrement)
                self.assertTrue(prive.startswith(entete))
                ca = cheetahpki.createSelfSignedRootCertFromBytes(
                    pseudo="Racine", company="ACME", city="", region="", country_code="TG",
                    email="", valid_days=30, private_key_pem=prive, key_password=MDP)
                racine = x509.load_pem_x509_certificate(ca)
                commun = dict(pseudo="alice", company="ACME", department="", city="",
                              region="", country_code="TG", email="", valid_days=10,
                              ca_private_key_pem=prive, ca_cert_pem=ca, ca_key_password=MDP)
                for emis in (
                    cheetahpki.createSignedCertFromBytes(public_key_pem=sujet, **commun),
                    cheetahpki.createSignedInterCertFromBytes(public_key_pem=sujet, **commun),
                    cheetahpki.createSignedCertHybrid(subject_public_key_pem=sujet, **commun),
                ):
                    x509.load_pem_x509_certificate(emis).verify_directly_issued_by(racine)


class ConteneurPostQuantique(unittest.TestCase):
    def test_nouvelle_cle_a_600_000_tours(self):
        pem = pqc._encrypt_secret_pem("ML-DSA-65", b"secret", MDP)
        self.assertEqual(tours_du_conteneur(pem), 600_000)
        self.assertEqual(load_pqc_private_key_pem(pem, MDP), ("ML-DSA-65", b"secret"))

    def test_cle_de_la_0_0_24_toujours_lisible(self):
        secret = os.urandom(32)
        with mock.patch.object(pqc, "_PBKDF2_ITERS", 200_000):
            ancienne = pqc._encrypt_secret_pem("ML-DSA-65", secret, MDP)
        self.assertEqual(tours_du_conteneur(ancienne), 200_000)
        self.assertEqual(load_pqc_private_key_pem(ancienne, MDP), ("ML-DSA-65", secret))

    def test_nombre_de_tours_hors_limites_refuse_sans_calcul(self):
        for tours in (0, 1, 99_999, 5_000_001, 2**31, 2**80):
            with self.subTest(tours=tours), \
                    self.assertRaisesRegex(PrivateKeyLoadError, "tours PBKDF2"):
                load_pqc_private_key_pem(conteneur_piege(tours), MDP)


if __name__ == "__main__":
    unittest.main()
