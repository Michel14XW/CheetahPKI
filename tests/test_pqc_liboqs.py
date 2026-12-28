"""Post-quantique avec la vraie liboqs. Ignoré quand elle n'est pas installée."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from cryptography import x509

import cheetahpki as pki
from cheetahpki import PQC_ALGORITHMS, PQC_AVAILABLE, PQCSigner, PublicKeyLoadError
from cheetahpki import pqc as module_pqc
from temporaire import TemporaryDirectory

SUJET = dict(pseudo="alice", company="ACME", department="", city="", region="",
             country_code="TG", email="", valid_days=10)
NOM_CA = {"common_name": "CA PQC", "company": "ACME", "country_code": "TG"}
MDP = "mot-de-passe-de-test"


def version_openssl():
    if not shutil.which("openssl"):
        return (0, 0)
    texte = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout
    trouve = re.match(r"OpenSSL (\d+)\.(\d+)", texte)
    return tuple(map(int, trouve.groups())) if trouve else (0, 0)


def ca_auto_signee(algorithme):
    cle = pki.generateKeyPairPQC(algorithme)
    return cle, pki.createSignedCertPQC(
        subject_public_key_pem=cle.public_key_pem, **{**SUJET, "pseudo": "CA PQC"},
        is_ca=True, ca_private_key_pem=cle.private_key_pem, ca_subject=NOM_CA,
        ca_algorithm=algorithme, ca_public_key_pem=cle.public_key_pem)


@unittest.skipUnless(PQC_AVAILABLE, "liboqs absente")
class VraieLiboqs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.algorithmes = pki.list_pqc_algorithms()["signature"]

    def test_les_trois_ml_dsa_sont_la(self):
        self.assertLessEqual({"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}, set(self.algorithmes))

    def test_longueurs_du_catalogue(self):
        for nom in self.algorithmes:
            with self.subTest(algorithme=nom), \
                    module_pqc._oqs().Signature(PQCSigner(nom)._mechanism) as signature:
                self.assertEqual(PQC_ALGORITHMS[nom]["public_key_size"],
                                 signature.details["length_public_key"])

    def test_signer_puis_verifier(self):
        for nom in self.algorithmes:
            with self.subTest(algorithme=nom):
                signataire = PQCSigner(nom)
                publique, secrete = signataire.generate_keypair()
                signature = signataire.sign(b"message", secrete)
                self.assertTrue(signataire.verify(b"message", signature, publique))
                self.assertFalse(signataire.verify(b"autre", signature, publique))
                for fausse in (b"", publique[:-1], publique + b"\0"):
                    self.assertFalse(signataire.verify(b"message", signature, fausse))

    def test_cle_avec_mot_de_passe(self):
        cle = pki.generateKeyPairPQC("ML-DSA-65", MDP)
        self.assertEqual((cle.backend, cle.is_experimental), ("liboqs", False))
        self.assertEqual(pki.load_pqc_private_key_pem(cle.private_key_pem, MDP),
                         ("ML-DSA-65", cle.raw_secret_key))

    def test_cle_du_repli_refusee(self):
        publique, secrete = module_pqc._Dilithium3Native().keygen()
        pem = module_pqc._b64_pem("PUBLIC KEY", module_pqc._spki_der("ML-DSA-65", publique))
        appel = dict(ca_private_key_pem=ca_auto_signee("ML-DSA-65")[0].private_key_pem,
                     ca_subject=NOM_CA, **SUJET)
        with self.assertRaisesRegex(pki.UnsupportedAlgorithmError, "repli"):
            pki.createSignedCertPQC(subject_public_key_pem=pem, allow_experimental=True, **appel)
        courte = module_pqc._b64_pem("PUBLIC KEY", module_pqc._spki_der("ML-DSA-65", b"k" * 14))
        with self.assertRaisesRegex(PublicKeyLoadError, "14 octets"):
            pki.createSignedCertPQC(subject_public_key_pem=courte, **appel)
        with self.assertRaises(Exception):
            PQCSigner("ML-DSA-65").sign(b"message", secrete)

    @unittest.skipUnless(version_openssl() >= (3, 5), "OpenSSL 3.5 ou plus : ML-DSA et SLH-DSA")
    def test_certificats_verifies_par_openssl(self):
        """Contrôle indépendant : chaîne PQC, et sujet PQC sous une CA classique."""
        cle_ec = pki.generateKeyPairBytes(algorithm="EC")[0]
        ca_ec = pki.createSelfSignedRootCertFromBytes(
            pseudo="CA", company="ACME", city="", region="", country_code="TG", email="",
            valid_days=30, private_key_pem=cle_ec)
        for nom in self.algorithmes:
            if nom.startswith("Falcon"):  # inconnu d'OpenSSL
                continue
            cle_ca, ca = ca_auto_signee(nom)
            sujet = pki.generateKeyPairPQC(nom).public_key_pem
            appel = dict(subject_public_key_pem=sujet, **SUJET)
            for cas, racine, cert in (
                ("PQC", ca, pki.createSignedCertPQC(
                    ca_private_key_pem=cle_ca.private_key_pem, ca_subject=NOM_CA,
                    ca_algorithm=nom, ca_public_key_pem=cle_ca.public_key_pem, **appel)),
                ("hybride, CA PQC", ca, pki.createSignedCertHybrid(
                    ca_private_key_pem=cle_ca.private_key_pem, ca_cert_pem=ca, **appel)),
                ("hybride, CA EC", ca_ec, pki.createSignedCertHybrid(
                    ca_private_key_pem=cle_ec, ca_cert_pem=ca_ec, **appel)),
            ):
                with self.subTest(algorithme=nom, cas=cas), \
                        TemporaryDirectory() as dossier:
                    Path(dossier, "ca.pem").write_bytes(racine)
                    Path(dossier, "cert.pem").write_bytes(cert)
                    fini = subprocess.run(
                        ["openssl", "verify", "-x509_strict", "-CAfile", "ca.pem", "cert.pem"],
                        cwd=dossier, capture_output=True, text=True)
                    self.assertEqual(fini.returncode, 0, fini.stdout + fini.stderr)
                    lu = subprocess.run(["openssl", "x509", "-in", "cert.pem", "-noout",
                                         "-pubkey"], cwd=dossier, capture_output=True)
                    self.assertEqual(lu.stdout.split(), sujet.split(), lu.stderr)
                    x509.load_pem_x509_certificate(cert)


if __name__ == "__main__":
    unittest.main()
