"""Post-quantique sans liboqs : ML-DSA par `cryptography`, anciennes clés, imports."""
import datetime
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import cheetahpki as pki
from cheetahpki import (PrivateKeyLoadError, PublicKeyLoadError, UnsupportedAlgorithmError,
                        pqc as pqc_installe)
from temporaire import TemporaryDirectory

MDP = "mot-de-passe-de-test"
ML_DSA = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def version_openssl():
    if not shutil.which("openssl"):
        return (0, 0)
    texte = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout
    trouve = re.match(r"OpenSSL (\d+)\.(\d+)", texte)
    return tuple(map(int, trouve.groups())) if trouve else (0, 0)


avec_openssl = unittest.skipUnless(version_openssl() >= (3, 5), "OpenSSL 3.5 ou plus : ML-DSA")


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
            return b"p" * 897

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
                         (["True", "cryptography", "True"], False))

    def test_echec_du_chargement_de_oqs(self):
        code = ("from cheetahpki import pqc; pqc._liboqs_library_found = lambda: True\n"
                "print(pqc.PQC_AVAILABLE, pqc.PQC_BACKEND)")
        for fin in ("raise SystemExit(1)", "raise RuntimeError('non')", "import absent_du_pc"):
            with self.subTest(fin=fin):
                self.assertEqual(self.executer(code, fin), (["True", "cryptography"], True))

    def test_oqs_utilise_quand_la_bibliotheque_c_est_la(self):
        code = ("from cheetahpki import pqc; pqc._liboqs_library_found = lambda: True\n"
                "import cheetahpki as p\n"
                "print(p.PQC_AVAILABLE, p.PQC_BACKEND, *p.list_pqc_algorithms()['signature'])")
        self.assertEqual(
            self.executer(code, "get_enabled_sig_mechanisms = lambda: ['Falcon-512']"),
            (["True", "liboqs", *ML_DSA, "Falcon-512"], True))

    def test_ml_dsa_ne_charge_pas_liboqs(self):
        code = ("import cheetahpki as p; k = p.generateKeyPairPQC()\n"
                "s = p.PQCSigner().sign(b'm', k.raw_secret_key)\n"
                "print(p.PQCSigner().verify(b'm', s, k.raw_public_key), p.PQC_AVAILABLE)")
        self.assertEqual(self.executer(code, "raise SystemExit(1)"), (["True", "True"], False))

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


def pem(etiquette, der):
    return pqc_installe._b64_pem(etiquette, der)


def cle_publique(algorithme, taille):
    return pem("PUBLIC KEY", pqc_installe._spki_der(algorithme, b"k" * taille))


def ancienne_cle_privee(algorithme, taille):
    """Clé privée en clair telle que l'écrivaient liboqs et le repli jusqu'en 0.0.25."""
    p = pqc_installe
    return pem("PRIVATE KEY", p._der_seq(
        p._der_int(0), p._algid(p.PQC_ALGORITHMS[algorithme]["oid"]),
        p._der_octet(p._der_octet(b"k" * taille))))


def ca_pqc(algorithme="ML-DSA-65", mdp=None):
    cle = pki.generateKeyPairPQC(algorithme, mdp)
    return cle, pki.createSignedCertPQC(
        cle.public_key_pem, **{**SUJET, "pseudo": "CA PQC"}, is_ca=True,
        ca_private_key_pem=cle.private_key_pem, ca_key_password=mdp, ca_subject=NOM_CA,
        ca_algorithm=algorithme, ca_public_key_pem=cle.public_key_pem)


def ca_ec():
    privee = pki.generateKeyPairBytes(algorithm="EC")[0]
    return privee, pki.createSelfSignedRootCertFromBytes(private_key_pem=privee, **RACINE)


RACINE = dict(pseudo="CA PQC", company="ACME", city="", region="", country_code="TG",
              email="", valid_days=30)


class MlDsaParCryptography(unittest.TestCase):
    def test_signer_et_verifier(self):
        for nom in ML_DSA:
            with self.subTest(algorithme=nom):
                signataire = pki.PQCSigner(nom)
                self.assertEqual(signataire.backend, "cryptography")
                publique, graine = signataire.generate_keypair()
                self.assertEqual((len(publique), len(graine)),
                                 (pki.PQC_ALGORITHMS[nom]["public_key_size"], 32))
                signature = signataire.sign(b"message", graine)
                self.assertTrue(signataire.verify(b"message", signature, publique))
                fausse = bytearray(signature)
                fausse[100] ^= 1
                for message, sig, cle in (
                    (b"autre", signature, publique), (b"message", bytes(fausse), publique),
                    (b"message", b"", publique), (b"message", signature[:-1], publique),
                    (b"message", signature, publique[:-1]), (b"message", signature, b""),
                    (b"message", signature, signataire.generate_keypair()[0]),
                ):
                    self.assertFalse(signataire.verify(message, sig, cle))

    def test_cles_relues_par_cryptography(self):
        for nom in ML_DSA:
            with self.subTest(algorithme=nom):
                cle = pki.generateKeyPairPQC(nom)
                self.assertEqual((cle.backend, cle.is_experimental), ("cryptography", False))
                privee = serialization.load_pem_private_key(cle.private_key_pem, None)
                self.assertEqual(privee.private_bytes_raw(), cle.raw_secret_key)
                publique = privee.public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
                self.assertEqual(publique, cle.public_key_pem)
                self.assertEqual(pki.load_pqc_public_key_pem(publique), (nom, cle.raw_public_key))

    def test_cle_avec_mot_de_passe(self):
        for nom in ML_DSA:
            with self.subTest(algorithme=nom):
                cle = pki.generateKeyPairPQC(nom, MDP)
                self.assertTrue(cle.is_password_protected)
                self.assertEqual(pki.load_pqc_private_key_pem(cle.private_key_pem, MDP),
                                 (nom, cle.raw_secret_key))
                for faux in (None, "", "autre"):
                    with self.assertRaises(PrivateKeyLoadError):
                        pki.load_pqc_private_key_pem(cle.private_key_pem, faux)

    def test_pkcs8_chiffre_standard(self):
        """« ENCRYPTED PRIVATE KEY », écrit par un autre logiciel."""
        cle = pki.generateKeyPairPQC()
        standard = serialization.load_pem_private_key(cle.private_key_pem, None).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(MDP.encode()))
        self.assertEqual(pki.load_pqc_private_key_pem(standard, MDP),
                         ("ML-DSA-65", cle.raw_secret_key))
        ca = pki.createSelfSignedRootCertFromBytes(
            private_key_pem=standard, key_password=MDP, **RACINE)
        cert = pki.createSignedCertHybrid(cle.public_key_pem, **SUJET, ca_cert_pem=ca,
                                          ca_private_key_pem=standard, ca_key_password=MDP)
        cert = x509.load_pem_x509_certificate(cert)
        self.assertTrue(pki.PQCSigner().verify(
            cert.tbs_certificate_bytes, cert.signature, cle.raw_public_key))
        ec = pki.generateKeyPairBytes(algorithm="EC", private_key_password=MDP)[0]
        with self.assertRaisesRegex(PrivateKeyLoadError, "pas post-quantique"):
            pki.load_pqc_private_key_pem(ec, MDP)

    def test_certificats_verifies_par_cryptography(self):
        ec = ca_ec()
        for nom in ML_DSA:
            for mdp in (None, MDP):
                with self.subTest(algorithme=nom, mot_de_passe=bool(mdp)):
                    cle, ca = ca_pqc(nom, mdp)
                    sujet = pki.generateKeyPairPQC(nom).public_key_pem
                    certs = [ca, pki.createSignedCertPQC(
                        sujet, **SUJET, ca_private_key_pem=cle.private_key_pem,
                        ca_key_password=mdp, ca_subject=NOM_CA, ca_algorithm=nom)]
                    certs.append(pki.createSignedCertHybrid(
                        sujet, **SUJET, ca_private_key_pem=cle.private_key_pem,
                        ca_key_password=mdp, ca_cert_pem=ca))
                    racine = x509.load_pem_x509_certificate(ca)
                    for cert in map(x509.load_pem_x509_certificate, certs):
                        racine.public_key().verify(cert.signature, cert.tbs_certificate_bytes)
                        self.assertEqual(cert.signature_algorithm_oid.dotted_string,
                                         pki.PQC_ALGORITHMS[nom]["oid"])
                    x509.load_pem_x509_certificate(pki.createSignedCertHybrid(
                        sujet, **SUJET, ca_private_key_pem=ec[0], ca_cert_pem=ec[1]
                    )).verify_directly_issued_by(x509.load_pem_x509_certificate(ec[1]))

    def test_algorithme_annonce_different_de_la_cle_de_ca(self):
        cle = pki.generateKeyPairPQC("ML-DSA-44")
        with self.assertRaisesRegex(ValueError, "ML-DSA-44.*ML-DSA-65"):
            pki.createSignedCertPQC(cle.public_key_pem, **SUJET, ca_subject=NOM_CA,
                                    ca_private_key_pem=cle.private_key_pem)

    def test_cryptography_sans_ml_dsa(self):
        """Paquet d'une distribution, lié à un vieil OpenSSL. Simulé."""
        pqc = charger_pqc(None)
        pqc._mldsa_supported = lambda: False
        self.assertEqual((pqc.PQC_AVAILABLE, pqc.PQC_BACKEND), (False, "none"))
        self.assertEqual(pqc.list_pqc_algorithms()["signature"], [])
        with self.assertRaisesRegex(UnsupportedAlgorithmError, "OpenSSL antérieur à la 3.5"):
            pqc.generateKeyPairPQC()


class FonctionsOrdinaires(unittest.TestCase):
    """Une clé ML-DSA sert aussi avec les fonctions faites pour RSA, EC et Ed25519."""

    def chaine(self, nom, mdp=None):
        """Racine, intermédiaire, certificat final : tout en ML-DSA."""
        cles = [pki.generateKeyPairPQC(nom, mdp) for _ in range(3)]
        racine = pki.createSelfSignedRootCertFromBytes(
            private_key_pem=cles[0].private_key_pem, key_password=mdp, **RACINE)
        inter = pki.createSignedInterCertFromBytes(
            cles[1].public_key_pem, **{**SUJET, "pseudo": "Inter"}, ca_cert_pem=racine,
            ca_private_key_pem=cles[0].private_key_pem, ca_key_password=mdp)
        final = pki.createSignedCertFromBytes(
            cles[2].public_key_pem, **SUJET, ca_cert_pem=inter,
            ca_private_key_pem=cles[1].private_key_pem, ca_key_password=mdp)
        return cles, (racine, inter, final)

    def crl(self, dossier, cle, ca, revoque, mdp=None):
        Path(dossier, "cle.pem").write_bytes(cle.private_key_pem)
        Path(dossier, "ca.pem").write_bytes(ca)
        serie = x509.load_pem_x509_certificate(revoque).serial_number
        return pki.generateCRL(
            str(Path(dossier, "ca.pem")), str(Path(dossier, "cle.pem")),
            [pki.CRLRevocationEntry(serie, datetime.datetime.now(datetime.timezone.utc))], crl_number=1, ca_key_password=mdp,
            output_folder=dossier, output_filename="liste")

    def test_chaine_crl_et_demande(self):
        for nom in ML_DSA:
            for mdp in (None, MDP):
                with self.subTest(algorithme=nom, mot_de_passe=bool(mdp)), \
                        TemporaryDirectory() as dossier:
                    cles, pems = self.chaine(nom, mdp)
                    racine, inter, final = map(x509.load_pem_x509_certificate, pems)
                    for cert, emetteur in ((racine, racine), (inter, racine), (final, inter)):
                        cert.verify_directly_issued_by(emetteur)
                    self.crl(dossier, cles[1], pems[1], pems[2], mdp)
                    liste = next(Path(dossier).glob("liste*")).read_bytes()
                    liste = x509.load_pem_x509_crl(liste)
                    self.assertTrue(liste.is_signature_valid(inter.public_key()))
                    self.assertIsNotNone(
                        liste.get_revoked_certificate_by_serial_number(final.serial_number))
                    infos = pki.getCertificateInfo(str(Path(dossier, "ca.pem")))
                    self.assertEqual(infos["key_algorithm"], nom)
        cle = serialization.load_pem_private_key(pki.generateKeyPairPQC().private_key_pem, None)
        demande = pki.generateCsr(cle, country="TG", state="Kara", city="Kara", org="ACME",
                                  common_name="a", alt_names=["a.test"])
        self.assertTrue(x509.load_pem_x509_csr(demande).is_signature_valid)

    def test_variantes_avec_fichiers(self):
        with TemporaryDirectory() as dossier:
            racine = Path(dossier)
            for nom in ("ca", "inter", "final"):
                cle = pki.generateKeyPairPQC("ML-DSA-65", MDP)
                (racine / f"{nom}.key").write_bytes(cle.private_key_pem)
                (racine / f"{nom}.pub").write_bytes(cle.public_key_pem)
            sortie = dict(output_folder=dossier)
            ca = pki.createSelfSignedRootCert(
                private_key_path=str(racine / "ca.key"), key_password=MDP,
                output_filename="ca", **RACINE, **sortie)
            sujet = {**SUJET, "ca_key_password": MDP, **sortie}
            inter = pki.createSignedInterCert(
                public_key_path=str(racine / "inter.pub"), ca_cert_path=ca,
                ca_private_key_path=str(racine / "ca.key"), output_filename="inter", **sujet)
            final = pki.createSignedCert(
                public_key_path=str(racine / "final.pub"), ca_cert_path=inter,
                ca_private_key_path=str(racine / "inter.key"), output_filename="final", **sujet)
            ca, inter, final = (x509.load_pem_x509_certificate(Path(c).read_bytes())
                                for c in (ca, inter, final))
            inter.verify_directly_issued_by(ca)
            final.verify_directly_issued_by(inter)

    def test_mauvais_mot_de_passe(self):
        cle = pki.generateKeyPairPQC("ML-DSA-65", MDP)
        for mdp, motif in ((None, "requis"), ("autre", "incorrect")):
            with self.subTest(motif=motif), self.assertRaisesRegex(Exception, motif):
                pki.createSelfSignedRootCertFromBytes(
                    private_key_pem=cle.private_key_pem, key_password=mdp, **RACINE)

    @avec_openssl
    def test_chaine_et_crl_verifiees_par_openssl(self):
        for nom in ML_DSA:
            with self.subTest(algorithme=nom), TemporaryDirectory() as dossier:
                cles, pems = self.chaine(nom)
                autre = pki.createSignedCertFromBytes(
                    cles[2].public_key_pem, **SUJET, ca_cert_pem=pems[1],
                    ca_private_key_pem=cles[1].private_key_pem)
                self.crl(dossier, cles[1], pems[1], pems[2])
                liste = next(Path(dossier).glob("liste*")).name
                for fichier, contenu in zip(("racine", "inter", "revoque", "bon"), (*pems, autre)):
                    Path(dossier, fichier).write_bytes(contenu)
                for fichier, attendu in (("bon", 0), ("revoque", 2)):
                    fini = subprocess.run(
                        ["openssl", "verify", "-x509_strict", "-crl_check", "-CRLfile", liste,
                         "-CAfile", "racine", "-untrusted", "inter", fichier],
                        cwd=dossier, capture_output=True, text=True)
                    self.assertEqual(fini.returncode, attendu, fini.stdout + fini.stderr)
                self.assertIn("revoked", fini.stdout + fini.stderr)


@avec_openssl
class EchangesAvecOpenssl(unittest.TestCase):
    def setUp(self):
        dossier = TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        self.dossier = Path(dossier.name)

    def openssl(self, *arguments):
        fini = subprocess.run(["openssl", *arguments], cwd=self.dossier, capture_output=True)
        self.assertEqual(fini.returncode, 0, fini.stderr)
        return fini.stdout

    def test_openssl_lit_nos_cles_et_verifie_nos_signatures(self):
        for nom in ML_DSA:
            with self.subTest(algorithme=nom):
                cle = pki.generateKeyPairPQC(nom)
                (self.dossier / "cle.pem").write_bytes(cle.private_key_pem)
                (self.dossier / "pub.pem").write_bytes(cle.public_key_pem)
                self.assertEqual(self.openssl("pkey", "-in", "cle.pem", "-pubout").split(),
                                 cle.public_key_pem.split())
                (self.dossier / "m").write_bytes(b"message")
                (self.dossier / "s").write_bytes(
                    pki.PQCSigner(nom).sign(b"message", cle.raw_secret_key))
                self.openssl("pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-rawin",
                             "-in", "m", "-sigfile", "s")
                self.openssl("pkeyutl", "-sign", "-inkey", "cle.pem", "-rawin", "-in", "m",
                             "-out", "s2")
                self.assertTrue(pki.PQCSigner(nom).verify(
                    b"message", (self.dossier / "s2").read_bytes(), cle.raw_public_key))

    def test_cles_ecrites_par_openssl(self):
        """Graine et forme développée (défaut d'OpenSSL), graine seule, développée seule."""
        for nom in ML_DSA:
            for forme, octets in (("seed-priv", 32), ("seed-only", 32),
                                  ("priv-only", pqc_installe._MLDSA_EXPANDED_SIZES[nom])):
                with self.subTest(algorithme=nom, forme=forme):
                    self.openssl("genpkey", "-algorithm", nom, "-provparam",
                                 f"ml-dsa.output_formats={forme}", "-out", "cle.pem")
                    lu, secret = pki.load_pqc_private_key_pem(
                        (self.dossier / "cle.pem").read_bytes())
                    self.assertEqual((lu, len(secret)), (nom, octets))
                    if octets == 32:
                        publique = self.openssl("pkey", "-in", "cle.pem", "-pubout")
                        self.assertTrue(pki.PQCSigner(nom).verify(
                            b"m", pki.PQCSigner(nom).sign(b"m", secret),
                            pki.load_pqc_public_key_pem(publique)[1]))


    def test_cle_par_defaut_d_openssl_avec_les_fonctions_ordinaires(self):
        """Graine et forme développée : ce qu'écrit `openssl genpkey` sans option."""
        for nom in ML_DSA:
            with self.subTest(algorithme=nom):
                self.openssl("genpkey", "-algorithm", nom, "-out", "cle.pem")
                privee = (self.dossier / "cle.pem").read_bytes()
                publique = self.openssl("pkey", "-in", "cle.pem", "-pubout")
                ca = pki.createSelfSignedRootCertFromBytes(private_key_pem=privee, **RACINE)
                (self.dossier / "ca.pem").write_bytes(ca)
                (self.dossier / "cert.pem").write_bytes(pki.createSignedCertFromBytes(
                    publique, **SUJET, ca_private_key_pem=privee, ca_cert_pem=ca))
                pki.generateCRL(str(self.dossier / "ca.pem"), str(self.dossier / "cle.pem"), [],
                                crl_number=1, output_folder=str(self.dossier),
                                output_filename="crl.pem")
                self.openssl("verify", "-x509_strict", "-crl_check", "-CRLfile", "crl.pem",
                             "-CAfile", "ca.pem", "cert.pem")

    def test_cle_openssl_chiffree_a_convertir(self):
        """La commande de conversion donnée dans le README."""
        self.openssl("genpkey", "-algorithm", "ML-DSA-65", "-aes-256-cbc", "-pass",
                     f"pass:{MDP}", "-out", "cle.pem")
        with self.assertRaises(PrivateKeyLoadError):
            pki.load_pqc_private_key_pem((self.dossier / "cle.pem").read_bytes(), MDP)
        self.openssl("pkcs8", "-topk8", "-v2", "aes-256-cbc", "-iter", "600000", "-provparam",
                     "ml-dsa.output_formats=seed-only", "-in", "cle.pem", "-passin",
                     f"pass:{MDP}", "-passout", f"pass:{MDP}", "-out", "convertie.pem")
        convertie = (self.dossier / "convertie.pem").read_bytes()
        self.assertEqual(pki.load_pqc_private_key_pem(convertie, MDP)[0], "ML-DSA-65")
        self.assertTrue(pki.createSelfSignedRootCertFromBytes(
            private_key_pem=convertie, key_password=MDP, **RACINE))


class AnciennesCles(unittest.TestCase):
    """Clés écrites jusqu'en 0.0.25. Tailles réelles, contenu inventé."""

    REPLI_PUBLIC, REPLI_PRIVE = 6184, 17528

    def appels(self, cle_publique_pem, cle_privee_pem, pqc=pki):
        """Toutes les façons de certifier ou de signer avec ces clés."""
        ca = ca_pqc()
        bonne = pki.generateKeyPairPQC()
        if cle_publique_pem:
            yield "hybride, sujet", lambda: pqc.createSignedCertHybrid(
                cle_publique_pem, **SUJET, ca_private_key_pem=ca[0].private_key_pem,
                ca_cert_pem=ca[1])
            yield "PQC, sujet", lambda: pqc.createSignedCertPQC(
                cle_publique_pem, **SUJET, ca_private_key_pem=ca[0].private_key_pem,
                ca_subject=NOM_CA)
            yield "PQC, clé publique de la CA", lambda: pqc.createSignedCertPQC(
                bonne.public_key_pem, **SUJET, ca_private_key_pem=ca[0].private_key_pem,
                ca_subject=NOM_CA, ca_public_key_pem=cle_publique_pem)
        if cle_privee_pem:
            yield "hybride, CA", lambda: pqc.createSignedCertHybrid(
                bonne.public_key_pem, **SUJET, ca_private_key_pem=cle_privee_pem,
                ca_cert_pem=ca[1])
            yield "PQC, CA", lambda: pqc.createSignedCertPQC(
                bonne.public_key_pem, **SUJET, ca_private_key_pem=cle_privee_pem,
                ca_subject=NOM_CA)

    def test_cles_du_repli_refusees(self):
        """La même chose que liboqs soit là ou non."""
        publique = cle_publique("ML-DSA-65", self.REPLI_PUBLIC)
        privee = ancienne_cle_privee("ML-DSA-65", self.REPLI_PRIVE)
        for pqc in (charger_pqc(None), charger_pqc(fausse_liboqs())):
            for nom, appel in self.appels(publique, privee, pqc):
                with self.subTest(appel=nom, backend=pqc.PQC_BACKEND), \
                        self.assertRaisesRegex(UnsupportedAlgorithmError, "repli.*nouvelle clé"):
                    appel()
        self.assertFalse(pki.PQCSigner().verify(b"m", b"s", b"k" * self.REPLI_PUBLIC))

    def test_cle_du_repli_avec_mot_de_passe(self):
        privee = pqc_installe._encrypt_secret_pem("ML-DSA-65", b"k" * self.REPLI_PRIVE, MDP)
        with self.assertRaisesRegex(PrivateKeyLoadError, "repli.*nouvelle clé"):
            pki.createSelfSignedRootCertFromBytes(
                private_key_pem=privee, key_password=MDP, **RACINE)

    def test_cle_de_liboqs_relue_mais_ne_signe_pas_sans_elle(self):
        pqc = charger_pqc(None)
        for nom, taille in pqc._MLDSA_EXPANDED_SIZES.items():
            privee = ancienne_cle_privee(nom, taille)
            with self.subTest(algorithme=nom):
                self.assertEqual(pqc.load_pqc_private_key_pem(privee), (nom, b"k" * taille))
                with self.assertRaisesRegex(UnsupportedAlgorithmError, "créée par liboqs"):
                    pqc.PQCSigner(nom).sign(b"m", b"k" * taille)

    def test_cle_slh_dsa_ancien_et_nouveau_format(self):
        for nom, infos in pki.PQC_ALGORITHMS.items():
            if infos["family"] == "SLH-DSA":
                secrete = os.urandom(2 * infos["public_key_size"])
                ancienne = ancienne_cle_privee(nom, len(secrete))
                nouvelle = pqc_installe._pkcs8_pem(nom, secrete)
                with self.subTest(algorithme=nom):
                    self.assertEqual(pki.load_pqc_private_key_pem(ancienne),
                                     (nom, b"k" * len(secrete)))
                    self.assertEqual(pki.load_pqc_private_key_pem(nouvelle), (nom, secrete))

    def test_longueur_de_la_cle_privee(self):
        for taille in (0, 31, 33, 4031, 4896):
            with self.subTest(taille=taille), \
                    self.assertRaisesRegex(PrivateKeyLoadError, f"{taille} octets.*32"):
                pki.PQCSigner("ML-DSA-65").sign(b"m", b"k" * taille)

    def test_longueur_de_la_cle_publique(self):
        privee, ca = ca_ec()
        for nom, infos in pki.PQC_ALGORITHMS.items():
            taille = infos["public_key_size"]
            with self.subTest(algorithme=nom):
                appel = dict(**SUJET, ca_private_key_pem=privee, ca_cert_pem=ca)
                pki.createSignedCertHybrid(cle_publique(nom, taille), **appel)
                for autre in (0, 14, taille - 1, taille + 1):
                    with self.assertRaisesRegex(PublicKeyLoadError, f"{autre} octets.*{taille}"):
                        pki.createSignedCertHybrid(cle_publique(nom, autre), **appel)

    def test_sujet_classique_inchange(self):
        privee, ca = ca_ec()
        publique = pki.generateKeyPairBytes(algorithm="Ed25519")[1]
        cert = x509.load_pem_x509_certificate(pki.createSignedCertHybrid(
            publique, **SUJET, ca_private_key_pem=privee, ca_cert_pem=ca))
        self.assertEqual(cert.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), publique)


class AvecLiboqsSimulee(unittest.TestCase):
    """Partage des rôles. La vraie liboqs a ses propres tests."""

    @classmethod
    def setUpClass(cls):
        cls.pqc = charger_pqc(fausse_liboqs())

    def test_qui_fait_quoi(self):
        self.assertEqual((self.pqc.PQC_AVAILABLE, self.pqc.PQC_BACKEND), (True, "liboqs"))
        self.assertEqual(self.pqc.list_pqc_algorithms()["signature"], [*ML_DSA, "Falcon-512"])
        self.assertEqual(self.pqc.generateKeyPairPQC("ML-DSA-65").backend, "cryptography")
        falcon = self.pqc.generateKeyPairPQC("Falcon-512")
        self.assertEqual((falcon.backend, falcon.raw_secret_key, falcon.is_experimental),
                         ("liboqs", b"secrete", True))

    def test_verification_avec_une_cle_trop_courte(self):
        """GHSA-w696-4vrr-x6x3 : la fausse liboqs, elle, répond « valide »."""
        verificateur = self.pqc.PQCSigner("Falcon-512")
        self.assertTrue(verificateur.verify(b"m", b"signature", b"k" * 897))
        for taille in (0, 14, 896, 898):
            with self.subTest(taille=taille):
                self.assertFalse(verificateur.verify(b"m", b"signature", b"k" * taille))

    def test_sans_liboqs_falcon_dit_quoi_installer(self):
        with self.assertRaisesRegex(UnsupportedAlgorithmError, "liboqs-python"):
            charger_pqc(None).generateKeyPairPQC("Falcon-512")


if __name__ == "__main__":
    unittest.main()
