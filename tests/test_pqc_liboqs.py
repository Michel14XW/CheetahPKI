"""Post-quantique avec la vraie liboqs. Ignoré quand elle n'est pas installée."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import cheetahpki as pki
from cheetahpki import PQC_ALGORITHMS, PQC_BACKEND, PQCSigner
from cheetahpki import pqc as module_pqc
from cheetahpki.exceptions import CertificateSigningError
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


@unittest.skipUnless(PQC_BACKEND == "liboqs", "liboqs absente")
class VraieLiboqs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.algorithmes = pki.list_pqc_algorithms()["signature"]

    @staticmethod
    def liboqs(nom, *cle_secrete):
        """liboqs directement, sans passer par ce paquet."""
        return module_pqc._oqs().Signature(module_pqc._oqs_mechanism_for(nom), *cle_secrete)

    def test_tout_le_catalogue_est_la(self):
        self.assertEqual(self.algorithmes, list(PQC_ALGORITHMS))

    def test_longueurs_du_catalogue(self):
        for nom in self.algorithmes:
            with self.subTest(algorithme=nom), \
                    self.liboqs(nom) as signature:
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
        for nom, backend, experimental in (
                ("ML-DSA-65", "cryptography", False), ("Falcon-512", "liboqs", True),
                ("SLH-DSA-SHA2-128f", "liboqs", False)):
            with self.subTest(algorithme=nom):
                cle = pki.generateKeyPairPQC(nom, MDP)
                self.assertEqual((cle.backend, cle.is_experimental), (backend, experimental))
                self.assertEqual(pki.load_pqc_private_key_pem(cle.private_key_pem, MDP),
                                 (nom, cle.raw_secret_key))

    def test_ml_dsa_signatures_echangees_dans_les_deux_sens(self):
        for nom in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            with self.subTest(algorithme=nom):
                signataire = PQCSigner(nom)
                publique, graine = signataire.generate_keypair()
                with self.liboqs(nom) as oqs:
                    signature = signataire.sign(b"message", graine)
                    self.assertTrue(oqs.verify(b"message", signature, publique))
                    self.assertFalse(oqs.verify(b"autre", signature, publique))
                    autre = oqs.generate_keypair()
                    signature = oqs.sign(b"message")
                self.assertTrue(signataire.verify(b"message", signature, autre))
                self.assertFalse(signataire.verify(b"autre", signature, autre))

    def test_ancienne_cle_ml_dsa_de_liboqs_signe_encore(self):
        """Clé écrite jusqu'en 0.0.25, en clair ou avec mot de passe, comme clé de CA."""
        for nom in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            with self.liboqs(nom) as oqs:
                publique, secrete = oqs.generate_keypair(), oqs.export_secret_key()
            p = module_pqc
            publique = p._b64_pem("PUBLIC KEY", p._spki_der(nom, publique))
            claire = p._b64_pem("PRIVATE KEY", p._der_seq(
                p._der_int(0), p._algid(PQC_ALGORITHMS[nom]["oid"]),
                p._der_octet(p._der_octet(secrete))))
            for privee, mdp in ((claire, None), (p._encrypt_secret_pem(nom, secrete, MDP), MDP)):
                with self.subTest(algorithme=nom, mot_de_passe=bool(mdp)):
                    ca = pki.createSignedCertPQC(
                        publique, **{**SUJET, "pseudo": "CA PQC"}, is_ca=True,
                        ca_private_key_pem=privee, ca_key_password=mdp, ca_subject=NOM_CA,
                        ca_algorithm=nom, ca_public_key_pem=publique)
                    cert = pki.createSignedCertHybrid(
                        pki.generateKeyPairPQC(nom).public_key_pem, **SUJET, ca_cert_pem=ca,
                        ca_private_key_pem=privee, ca_key_password=mdp)
                    cle = serialization.load_pem_public_key(publique)
                    for lu in map(x509.load_pem_x509_certificate, (ca, cert)):
                        cle.verify(lu.signature, lu.tbs_certificate_bytes)

    @unittest.skipUnless(version_openssl() >= (3, 5), "OpenSSL 3.5 ou plus : SLH-DSA")
    def test_cles_slh_dsa_echangees_avec_openssl(self):
        for nom in self.algorithmes:
            if not nom.startswith("SLH-DSA"):
                continue
            with self.subTest(algorithme=nom), TemporaryDirectory() as dossier:
                cle = pki.generateKeyPairPQC(nom)
                Path(dossier, "cle.pem").write_bytes(cle.private_key_pem)
                lue = subprocess.run(["openssl", "pkey", "-in", "cle.pem", "-pubout"],
                                     cwd=dossier, capture_output=True)
                self.assertEqual(lue.stdout.split(), cle.public_key_pem.split(), lue.stderr)
                subprocess.run(["openssl", "genpkey", "-algorithm", nom, "-out", "autre.pem"],
                               cwd=dossier, check=True, capture_output=True)
                lu, secrete = pki.load_pqc_private_key_pem(
                    Path(dossier, "autre.pem").read_bytes())
                publique = subprocess.run(
                    ["openssl", "pkey", "-in", "autre.pem", "-pubout"], cwd=dossier,
                    check=True, capture_output=True).stdout
                self.assertEqual(lu, nom)
                self.assertTrue(PQCSigner(nom).verify(
                    b"m", PQCSigner(nom).sign(b"m", secrete),
                    pki.load_pqc_public_key_pem(publique)[1]))

    def test_cle_de_la_ca_differente_de_son_certificat(self):
        for nom in ("Falcon-512", "SLH-DSA-SHA2-128f"):
            (cle, ca), (autre, _) = ca_auto_signee(nom), ca_auto_signee(nom)
            appels = {
                "hybride": lambda privee: pki.createSignedCertHybrid(
                    cle.public_key_pem, **SUJET, ca_private_key_pem=privee, ca_cert_pem=ca),
                "PQC": lambda privee: pki.createSignedCertPQC(
                    cle.public_key_pem, **SUJET, ca_private_key_pem=privee, ca_subject=NOM_CA,
                    ca_algorithm=nom, ca_public_key_pem=cle.public_key_pem)}
            for fonction, appel in appels.items():
                with self.subTest(algorithme=nom, fonction=fonction):
                    self.assertTrue(appel(cle.private_key_pem))
                    with self.assertRaisesRegex(CertificateSigningError, "ne correspond pas"):
                        appel(autre.private_key_pem)

    def test_cle_privee_tronquee(self):
        for nom in ("Falcon-512", "SLH-DSA-SHA2-128f"):
            secrete = pki.generateKeyPairPQC(nom).raw_secret_key
            with self.subTest(algorithme=nom), self.assertRaisesRegex(ValueError, "length"):
                PQCSigner(nom).sign(b"message", secrete[:-1])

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
