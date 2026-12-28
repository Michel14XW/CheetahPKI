"""Post-quantique : le repli Python n'est jamais utilisé sans l'avoir demandé."""
import importlib.util
import sys
import types
import unittest
from unittest import mock

from cryptography import x509

from cheetahpki import UnsupportedAlgorithmError, pqc as pqc_installe


def charger_pqc(oqs):
    """Recharge `pqc` à part, avec le module `oqs` donné (`None` : absent)."""
    nom = "cheetahpki._pqc_essai"
    spec = importlib.util.spec_from_file_location(nom, pqc_installe.__file__)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {"oqs": oqs, nom: module}):
        spec.loader.exec_module(module)
    return module


def fausse_liboqs():
    """Imite l'interface de liboqs-python. Aucune cryptographie."""

    class Signature:
        def __init__(self, mecanisme, secret=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *erreur):
            return False

        def generate_keypair(self):
            return b"publique"

        def export_secret_key(self):
            return b"secrete"

        def sign(self, message):
            return b"signature"

        def verify(self, message, signature, publique):
            return signature == b"signature"

    module = types.ModuleType("oqs")
    module.Signature = Signature
    module.get_enabled_sig_mechanisms = lambda: ["ML-DSA-65", "Falcon-512"]
    return module


SUJET = dict(pseudo="alice", company="ACME", department="", city="", region="",
             country_code="TG", email="", valid_days=10)
NOM_CA = {"common_name": "CA PQC", "company": "ACME", "country_code": "TG"}


class SansLiboqs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pqc = charger_pqc(None)
        cls.cle = cls.pqc.generateKeyPairPQC("ML-DSA-65", allow_experimental=True)

    def certificat_ca(self):
        return self.pqc.createSignedCertPQC(
            subject_public_key_pem=self.cle.public_key_pem, **SUJET, is_ca=True,
            ca_private_key_pem=self.cle.private_key_pem, ca_subject=NOM_CA,
            allow_experimental=True)

    def refuse(self):
        return self.assertRaisesRegex(UnsupportedAlgorithmError,
                                      "liboqs.*allow_experimental=True")

    def test_annonce_indisponible(self):
        self.assertFalse(self.pqc.PQC_AVAILABLE)
        liste = self.pqc.list_pqc_algorithms()
        self.assertEqual((liste["backend"], liste["signature"], liste["experimental"]),
                         ("python_native", [], ["ML-DSA-65"]))

    def test_generation_refusee(self):
        with self.refuse():
            self.pqc.generateKeyPairPQC()
        with self.refuse():
            self.pqc.PQCSigner("Dilithium3").generate_keypair()

    def test_signature_refusee(self):
        with self.refuse():
            self.pqc.PQCSigner().sign(b"message", self.cle.raw_secret_key)
        with self.refuse():
            self.pqc.createSignedCertPQC(
                subject_public_key_pem=self.cle.public_key_pem, **SUJET,
                ca_private_key_pem=self.cle.private_key_pem, ca_subject=NOM_CA)

    def test_certificat_hybride_sous_une_ca_post_quantique(self):
        ca = self.certificat_ca()
        appel = dict(subject_public_key_pem=self.cle.public_key_pem, **SUJET,
                     ca_private_key_pem=self.cle.private_key_pem, ca_cert_pem=ca)
        with self.refuse():
            self.pqc.createSignedCertHybrid(**appel)
        self.pqc.createSignedCertHybrid(**appel, allow_experimental=True)

    def test_option_explicite_puis_verification_sans_option(self):
        cert = x509.load_pem_x509_certificate(self.certificat_ca())
        with self.assertLogs(self.pqc.logger, "WARNING"):  # vérifier : permis, avec avertissement
            verificateur = self.pqc.PQCSigner("ML-DSA-65")
        publique = self.cle.raw_public_key
        self.assertTrue(verificateur.verify(
            cert.tbs_certificate_bytes, cert.signature, publique))
        self.assertFalse(verificateur.verify(b"autre", cert.signature, publique))

    def test_relecture_sans_option(self):
        self.assertEqual(self.pqc.load_pqc_private_key_pem(self.cle.private_key_pem),
                         ("ML-DSA-65", self.cle.raw_secret_key))

    def test_l_option_ne_couvre_que_ml_dsa_65(self):
        with self.assertRaisesRegex(UnsupportedAlgorithmError, "liboqs"):
            self.pqc.generateKeyPairPQC("Falcon-512", allow_experimental=True)

    def test_algorithme_annonce_different_de_la_cle_de_ca(self):
        falcon = self.pqc._b64_pem("PRIVATE KEY", self.pqc._pkcs8_der("Falcon-512", b"x" * 32))
        with self.assertRaisesRegex(ValueError, "Falcon-512.*ML-DSA-65"):
            self.pqc.createSignedCertPQC(
                subject_public_key_pem=self.cle.public_key_pem, **SUJET,
                ca_private_key_pem=falcon, ca_subject=NOM_CA, allow_experimental=True)


class AvecLiboqsSimulee(unittest.TestCase):
    """Rien ne change quand liboqs est là. Simulé : la vraie liboqs reste à essayer."""

    def test_aucune_option_necessaire(self):
        pqc = charger_pqc(fausse_liboqs())
        self.assertTrue(pqc.PQC_AVAILABLE)
        self.assertEqual(pqc.PQC_BACKEND, "liboqs")
        self.assertEqual(pqc.list_pqc_algorithms()["signature"], ["ML-DSA-65", "Falcon-512"])
        cle = pqc.generateKeyPairPQC("ML-DSA-65")
        self.assertEqual((cle.backend, cle.raw_secret_key), ("liboqs", b"secrete"))
        pqc.createSignedCertPQC(
            subject_public_key_pem=cle.public_key_pem, **SUJET,
            ca_private_key_pem=cle.private_key_pem, ca_subject=NOM_CA)


if __name__ == "__main__":
    unittest.main()
