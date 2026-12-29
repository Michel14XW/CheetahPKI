"""Une CA dont la clé et le certificat ne vont pas ensemble ne rend rien."""
import os
import shutil
import subprocess
import unittest
from pathlib import Path

import cheetahpki as pki
from cheetahpki.exceptions import CertificateSigningError, UnsupportedAlgorithmError
from temporaire import TemporaryDirectory

LIEU = dict(city="Kpalimé", region="Plateaux", country_code="TG", valid_days=30)
SUJET = dict(pseudo="alice", company="ACME", department="", email="", **LIEU)
RACINE = dict(pseudo="CA", company="ACME", email="", **LIEU)
CLES = {"RSA": dict(key_size=2048), "EC": dict(algorithm="EC"),
        "P-384": dict(algorithm="EC", curve="P-384"), "Ed25519": dict(algorithm="Ed25519"),
        "Ed448": dict(algorithm="Ed448")}


def paire(nom):
    if nom in CLES:
        return pki.generateKeyPairBytes(**CLES[nom])
    cle = pki.generateKeyPairPQC(nom)
    return cle.private_key_pem, cle.public_key_pem


class CleEtCertificatDeLaCA(unittest.TestCase):
    def setUp(self):
        dossier = TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        self.dossier = Path(dossier.name)
        self.sujet = paire("EC")[1]

    def fichier(self, nom, contenu):
        (self.dossier / nom).write_bytes(contenu)
        return str(self.dossier / nom)

    def appels(self, cle, ca, publique_ca, algorithme):
        """Toutes les fonctions qui signent avec une CA."""
        octets = dict(ca_private_key_pem=cle, ca_cert_pem=ca)
        fichiers = dict(ca_private_key_path=self.fichier("ca.key", cle),
                        ca_cert_path=self.fichier("ca.crt", ca))
        sujet = self.fichier("sujet.pem", self.sujet)
        sortie = str(self.dossier / "sortie")
        intermediaire = dict(SUJET)
        yield "createSignedCertFromBytes", lambda: pki.createSignedCertFromBytes(
            public_key_pem=self.sujet, **SUJET, **octets)
        yield "createSignedInterCertFromBytes", lambda: pki.createSignedInterCertFromBytes(
            public_key_pem=self.sujet, **intermediaire, **octets)
        yield "createSignedCertHybrid", lambda: pki.createSignedCertHybrid(
            self.sujet, **SUJET, **octets)
        yield "createSignedCert", lambda: pki.createSignedCert(
            public_key_path=sujet, output_folder=sortie, **SUJET, **fichiers)
        yield "createSignedInterCert", lambda: pki.createSignedInterCert(
            public_key_path=sujet, output_folder=sortie, **intermediaire, **fichiers)
        yield "generateCRL", lambda: pki.generateCRL(
            fichiers["ca_cert_path"], fichiers["ca_private_key_path"], [], crl_number=1,
            output_folder=sortie)
        yield "revokeCert", lambda: pki.revokeCert(
            fichiers["ca_cert_path"], fichiers["ca_private_key_path"], serial_number=7,
            crl_number=2, output_folder=sortie)
        if pki.is_pqc_algorithm(algorithme):
            yield "createSignedCertPQC", lambda: pki.createSignedCertPQC(
                self.sujet, **SUJET, ca_private_key_pem=cle, ca_algorithm=algorithme,
                ca_subject={"common_name": "CA"}, ca_public_key_pem=publique_ca)

    def test_mauvaise_cle(self):
        for cle_de, certificat_de in (
                ("RSA", "RSA"), ("EC", "EC"), ("EC", "P-384"), ("Ed25519", "Ed25519"),
                ("Ed448", "Ed448"), ("RSA", "EC"), ("ML-DSA-65", "ML-DSA-65"),
                ("ML-DSA-44", "ML-DSA-65"), ("ML-DSA-65", "EC"), ("EC", "ML-DSA-65")):
            privee_ca, publique_ca = paire(certificat_de)
            ca = pki.createSelfSignedRootCertFromBytes(private_key_pem=privee_ca, **RACINE)
            for fonction, appel in self.appels(paire(cle_de)[0], ca, publique_ca, cle_de):
                with self.subTest(cle=cle_de, certificat=certificat_de, fonction=fonction):
                    with self.assertRaisesRegex(CertificateSigningError, "ne correspond pas"):
                        appel()
                    sortie = self.dossier / "sortie"
                    self.assertEqual(os.listdir(sortie) if sortie.exists() else [], [])

    @unittest.skipUnless(shutil.which("openssl"), "openssl absent")
    def test_ca_rsa_pss_refusee(self):
        """Certificat dont la clé est annoncée RSA-PSS : `cryptography` ne sait pas en créer."""
        for restreinte in ([], ["-pkeyopt", "rsa_pss_keygen_md:sha256", "-pkeyopt",
                                "rsa_pss_keygen_mgf1_md:sha256"]):
            for commande in (
                    ["genpkey", "-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048",
                     *restreinte, "-out", "pss.key"],
                    ["req", "-x509", "-new", "-key", "pss.key", "-sha256", "-days", "9", "-subj",
                     "/CN=CA PSS", "-out", "pss.pem"]):
                subprocess.run(["openssl", *commande], cwd=self.dossier, check=True,
                               capture_output=True)
            privee, ca = ((self.dossier / f"pss.{e}").read_bytes() for e in ("key", "pem"))
            for fonction, appel in self.appels(privee, ca, None, "RSA"):
                with self.subTest(restreinte=bool(restreinte), fonction=fonction), \
                        self.assertRaisesRegex(UnsupportedAlgorithmError, "RSA-PSS"):
                    appel()
            self.assertFalse((self.dossier / "sortie").exists())

    def test_bonne_cle(self):
        for nom in (*CLES, "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            privee, publique = paire(nom)
            ca = pki.createSelfSignedRootCertFromBytes(private_key_pem=privee, **RACINE)
            for fonction, appel in self.appels(privee, ca, publique, nom):
                with self.subTest(cle=nom, fonction=fonction):
                    if fonction in ("createSignedCert", "createSignedInterCert"):
                        for reste in (self.dossier / "sortie").glob("*"):
                            reste.unlink()
                    self.assertTrue(appel())


if __name__ == "__main__":
    unittest.main()
