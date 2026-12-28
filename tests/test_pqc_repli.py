"""Post-quantique : le repli Python n'est jamais utilisé sans l'avoir demandé."""
import importlib.util
import os
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import cheetahpki as pki
from cheetahpki import PublicKeyLoadError, UnsupportedAlgorithmError, pqc as pqc_installe
from temporaire import TemporaryDirectory


def charger_pqc(oqs):
    """Recharge `pqc` à part, avec le module `oqs` donné (`None` : absent)."""
    nom = "cheetahpki._pqc_essai"
    spec = importlib.util.spec_from_file_location(nom, pqc_installe.__file__)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {nom: module}):
        spec.loader.exec_module(module)
    module._oqs = lambda: oqs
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
            return b"p" * 1952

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


class OptionBooleenne(unittest.TestCase):
    def test_texte_ou_nombre_refuse(self):
        """`"False"` lu dans une variable d'environnement vaut « vrai » en Python."""
        privee, publique = pki.generateKeyPairBytes(algorithm="EC")
        sujet = dict(pseudo="a", company="ACME", department="", city="", region="",
                     country_code="TG", email="", valid_days=1)
        ca = pki.createSelfSignedRootCertFromBytes(
            private_key_pem=privee, pseudo="Racine", company="ACME", city="", region="",
            country_code="TG", email="", valid_days=1)
        for valeur in ("False", "0", "non", "True", 1, 0, None):
            for nom, fonction in (
                ("PQCSigner", lambda: pki.PQCSigner(allow_experimental=valeur)),
                ("paire", lambda: pki.generateKeyPairPQC(allow_experimental=valeur)),
                ("hybride", lambda: pki.createSignedCertHybrid(
                    publique, **sujet, ca_cert_pem=ca, ca_private_key_pem=privee,
                    allow_experimental=valeur)),
                ("PQC", lambda: pki.createSignedCertPQC(
                    publique, **sujet, ca_private_key_pem=privee, ca_subject={},
                    allow_experimental=valeur)),
            ):
                with self.subTest(fonction=nom, valeur=valeur), \
                        self.assertRaisesRegex(TypeError, "True ou False"):
                    fonction()


class ImportSansEffet(unittest.TestCase):
    """`import oqs` peut télécharger, compiler, puis lever SystemExit."""

    FAUX_OQS = "import pathlib\npathlib.Path(__file__).with_name('trace').touch()\n"

    def executer(self, code, fin_du_module, **env):
        """Lance `code` avec un faux module `oqs`. Retourne (sortie, module importé ?)."""
        with TemporaryDirectory() as dossier:
            Path(dossier, "oqs.py").write_text(self.FAUX_OQS + fin_du_module, encoding="utf-8")
            chemins = [dossier, str(Path(pki.__file__).parent.parent)]
            env = {**os.environ, "PYTHONPATH": os.pathsep.join(chemins),
                   "OQS_INSTALL_PATH": dossier, "PYTHONIOENCODING": "utf-8", **env}
            fini = subprocess.run([sys.executable, "-c", code], env=env, cwd=dossier,
                                  capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(fini.returncode, 0, fini.stderr)
            return fini.stdout.split(), Path(dossier, "trace").exists()

    def test_import_du_paquet(self):
        self.assertEqual(self.executer("import cheetahpki", "raise SystemExit(1)"), ([], False))

    def test_sans_bibliotheque_c_oqs_n_est_jamais_importe(self):
        code = ("import ctypes.util; ctypes.util.find_library = lambda nom: None\n"
                "from cheetahpki import PQC_AVAILABLE, PQC_BACKEND, pqc\n"
                "print(PQC_AVAILABLE, PQC_BACKEND, pqc.PQC_AVAILABLE)")
        self.assertEqual(self.executer(code, "raise SystemExit(1)"),
                         (["False", "python_native", "False"], False))

    def test_echec_du_chargement_de_oqs(self):
        code = ("from cheetahpki import pqc; pqc._liboqs_library_found = lambda: True\n"
                "print(pqc.PQC_AVAILABLE, pqc.PQC_BACKEND)")
        for fin in ("raise SystemExit(1)", "raise RuntimeError('non')", "import absent_du_pc"):
            with self.subTest(fin=fin):
                self.assertEqual(self.executer(code, fin), (["False", "python_native"], True))

    def test_oqs_utilise_quand_la_bibliotheque_c_est_la(self):
        code = ("from cheetahpki import pqc; pqc._liboqs_library_found = lambda: True\n"
                "import cheetahpki as p\n"
                "print(p.PQC_AVAILABLE, p.PQC_BACKEND, *p.list_pqc_algorithms()['signature'])")
        self.assertEqual(
            self.executer(code, "get_enabled_sig_mechanisms = lambda: ['ML-DSA-65']"),
            (["True", "liboqs", "ML-DSA-65"], True))

    def test_memes_dossiers_que_liboqs_python(self):
        """Chercher ailleurs que lui laisserait croire que la bibliothèque est là."""
        ici, maison = Path.cwd(), Path.home() / "_oqs"
        for valeur, racine in ((None, maison), ("", ici), (str(ici / "x"), ici / "x")):
            env = {} if valeur is None else {"OQS_INSTALL_PATH": valeur}
            with self.subTest(valeur=valeur), mock.patch.dict(os.environ, env), \
                    mock.patch("ctypes.util.find_library", return_value=None), \
                    mock.patch("ctypes.CDLL", side_effect=OSError) as charger:
                if valeur is None:
                    os.environ.pop("OQS_INSTALL_PATH", None)
                self.assertFalse(pqc_installe._liboqs_library_found())
                self.assertEqual({Path(appel.args[0]).parent.parent
                                  for appel in charger.call_args_list}, {racine})

    def test_nom_inconnu(self):
        for module in (pki, pqc_installe):
            with self.assertRaises(AttributeError):
                module.PQC_INCONNU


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

    def test_cle_du_repli_annoncee_experimentale(self):
        self.assertIs(self.cle.is_experimental, True)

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


class LongueurDeLaClePublique(unittest.TestCase):
    """Une CA classique certifiait toute clé marquée « ML-DSA-65 », même 14 octets."""

    @classmethod
    def setUpClass(cls):
        cls.pqc = charger_pqc(None)
        cls.repli = cls.pqc.generateKeyPairPQC(allow_experimental=True).public_key_pem
        cls.cle_ca = pki.generateKeyPairBytes(algorithm="EC")[0]
        cls.ca = pki.createSelfSignedRootCertFromBytes(
            pseudo="CA", company="ACME", city="", region="", country_code="TG", email="",
            valid_days=30, private_key_pem=cls.cle_ca)

    def cle(self, algorithme, taille):
        return self.pqc._b64_pem(
            "PUBLIC KEY", self.pqc._spki_der(algorithme, b"k" * taille))

    def emettre(self, cle_publique, pqc=None, **options):
        return (pqc or self.pqc).createSignedCertHybrid(
            subject_public_key_pem=cle_publique, **SUJET, ca_private_key_pem=self.cle_ca,
            ca_cert_pem=self.ca, **options)

    def test_longueur_de_la_norme_exigee(self):
        for algorithme, infos in self.pqc.PQC_ALGORITHMS.items():
            taille = infos["public_key_size"]
            with self.subTest(algorithme=algorithme):
                self.emettre(self.cle(algorithme, taille))
                for autre in (0, 14, taille - 1, taille + 1):
                    with self.assertRaisesRegex(PublicKeyLoadError, f"{autre} octets.*{taille}"):
                        self.emettre(self.cle(algorithme, autre), allow_experimental=True)

    def test_cle_du_repli_refusee_sans_option(self):
        with self.assertRaisesRegex(UnsupportedAlgorithmError, "repli.*allow_experimental=True"):
            self.emettre(self.repli)
        self.emettre(self.repli, allow_experimental=True)

    def test_cle_du_repli_toujours_refusee_avec_liboqs(self):
        avec = charger_pqc(fausse_liboqs())
        for option in (False, True):
            with self.subTest(allow_experimental=option), \
                    self.assertRaisesRegex(UnsupportedAlgorithmError, "repli"):
                self.emettre(self.repli, pqc=avec, allow_experimental=option)

    def test_certificat_signe_par_une_ca_post_quantique(self):
        """Clé du sujet et clé publique de la CA."""
        ca = self.pqc.generateKeyPairPQC(allow_experimental=True)
        appel = dict(**SUJET, ca_private_key_pem=ca.private_key_pem, ca_subject=NOM_CA,
                     allow_experimental=True)
        courte = self.cle("ML-DSA-65", 14)
        for cles in (dict(subject_public_key_pem=courte),
                     dict(subject_public_key_pem=self.repli, ca_public_key_pem=courte)):
            with self.assertRaisesRegex(PublicKeyLoadError, "14 octets"):
                self.pqc.createSignedCertPQC(**cles, **appel)

    def test_verification_avec_une_cle_trop_courte(self):
        """GHSA-w696-4vrr-x6x3 : la fausse liboqs, elle, répond « valide »."""
        verificateur = charger_pqc(fausse_liboqs()).PQCSigner("ML-DSA-65")
        self.assertTrue(verificateur.verify(b"m", b"signature", b"k" * 1952))
        for taille in (0, 14, 1951, 1953, 6184):
            with self.subTest(taille=taille):
                self.assertFalse(verificateur.verify(b"m", b"signature", b"k" * taille))

    def test_sujet_classique_inchange(self):
        publique = pki.generateKeyPairBytes(algorithm="Ed25519")[1]
        cert = x509.load_pem_x509_certificate(self.emettre(publique))
        self.assertEqual(cert.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), publique)


class AvecLiboqsSimulee(unittest.TestCase):
    """Rien ne change quand liboqs est là. Simulé : la vraie liboqs reste à essayer."""

    def test_aucune_option_necessaire(self):
        pqc = charger_pqc(fausse_liboqs())
        self.assertTrue(pqc.PQC_AVAILABLE)
        self.assertEqual(pqc.PQC_BACKEND, "liboqs")
        self.assertEqual(pqc.list_pqc_algorithms()["signature"], ["ML-DSA-65", "Falcon-512"])
        cle = pqc.generateKeyPairPQC("ML-DSA-65")
        self.assertEqual((cle.backend, cle.raw_secret_key), ("liboqs", b"secrete"))
        self.assertIs(cle.is_experimental, False)
        self.assertIs(pqc.generateKeyPairPQC("Falcon-512").is_experimental, True)
        pqc.createSignedCertPQC(
            subject_public_key_pem=cle.public_key_pem, **SUJET,
            ca_private_key_pem=cle.private_key_pem, ca_subject=NOM_CA)


if __name__ == "__main__":
    unittest.main()
