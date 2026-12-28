"""Tests de référence : comportement de la 0.0.24 qui ne doit PAS changer.

Écrits avant les corrections de sécurité, ils doivent passer avant et après. Seule
exception voulue : une clé existante n'est remplacée qu'avec `overwrite=True`.
Lancer : ``python -m unittest discover -s tests`` ou ``python -m pytest tests/``
"""
import datetime
import hashlib
import os
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import ocsp

import cheetahpki
from cheetahpki import pqc
from repondeur_ocsp import Pki, maintenant, HEURE, pem, repondeur, reponse

MDP = "mot-de-passe-de-test"


class ReferenceOCSP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = Pki()

    def _statut(self, **options):
        p = self.pki
        der = reponse(p.final, p.ca, p.cle, p.ca, **options)
        with repondeur(lambda requete: der) as url:
            return cheetahpki.checkOCSPStatus(pem(p.final), pem(p.ca), url, timeout=30)

    def test_good(self):
        quand = maintenant() - HEURE
        self.assertEqual(self._statut(this_update=quand), ("GOOD", None, quand))

    def test_revoked_avec_raison(self):
        statut, raison, _ = self._statut(
            statut=ocsp.OCSPCertStatus.REVOKED, raison=x509.ReasonFlags.key_compromise)
        self.assertEqual((statut, raison), ("REVOKED", "key_compromise"))

    def test_revoked_sans_raison(self):
        statut, raison, _ = self._statut(statut=ocsp.OCSPCertStatus.REVOKED)
        self.assertEqual((statut, raison), ("REVOKED", "unspecified"))

    def test_unknown(self):
        self.assertEqual(self._statut(statut=ocsp.OCSPCertStatus.UNKNOWN)[:2],
                         ("UNKNOWN", None))

    def test_reponse_en_erreur(self):
        der = ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.UNAUTHORIZED).public_bytes(serialization.Encoding.DER)
        with repondeur(lambda requete: der) as url:
            with self.assertRaisesRegex(cheetahpki.OCSPCheckError, "UNAUTHORIZED"):
                cheetahpki.checkOCSPStatus(pem(self.pki.final), pem(self.pki.ca), url)

    def test_reponse_illisible(self):
        with repondeur(lambda requete: b"pas de l'OCSP") as url:
            with self.assertRaises(cheetahpki.OCSPCheckError):
                cheetahpki.checkOCSPStatus(pem(self.pki.final), pem(self.pki.ca), url)

    def test_url_vide(self):
        with self.assertRaises(cheetahpki.OCSPCheckError):
            cheetahpki.checkOCSPStatus(pem(self.pki.final), pem(self.pki.ca), "")


class ReferenceCles(unittest.TestCase):
    ALGOS = (("RSA", {"key_size": 2048}), ("EC", {"curve": "P-256"}),
             ("Ed25519", {}), ("Ed448", {}))

    def test_fichiers_sans_mot_de_passe(self):
        for algo, options in self.ALGOS:
            with self.subTest(algo=algo), tempfile.TemporaryDirectory() as racine:
                dossier = os.path.join(racine, "a", "cles")
                priv, pub = cheetahpki.generateKeyPair(
                    "alice.b-1_x@test", key_directory=dossier, algorithm=algo, **options)
                self.assertEqual(priv, os.path.join(dossier, "alice.b-1_x@test_private_key.pem"))
                self.assertEqual(pub, os.path.join(dossier, "alice.b-1_x@test_public_key.pem"))
                with open(priv, "rb") as f:
                    prive = f.read()
                with open(pub, "rb") as f:
                    public = f.read()
                entete = (b"-----BEGIN RSA PRIVATE KEY-----" if algo == "RSA"
                          else b"-----BEGIN PRIVATE KEY-----")
                self.assertTrue(prive.startswith(entete))
                cle = serialization.load_pem_private_key(prive, None)
                self.assertEqual(public, cle.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo))

    def test_relancer_avec_le_meme_uid_remplace_la_paire(self):
        with tempfile.TemporaryDirectory() as dossier:
            contenus = []
            for _ in range(2):
                priv, pub = cheetahpki.generateKeyPair("bob", key_directory=dossier,
                                                       algorithm="EC", overwrite=True)
                with open(priv, "rb") as f:
                    contenus.append(f.read())
            self.assertNotEqual(*contenus)
            self.assertEqual(sorted(os.listdir(dossier)),
                             ["bob_private_key.pem", "bob_public_key.pem"])

    def test_cle_avec_mot_de_passe_relue(self):
        for algo, options in self.ALGOS:
            with self.subTest(algo=algo):
                r = cheetahpki.generateKeyPairBytesEx(
                    algorithm=algo, private_key_password=MDP, **options)
                self.assertTrue(r.is_password_protected)
                serialization.load_pem_private_key(r.private_key_pem, MDP.encode())
                with self.assertRaises((ValueError, TypeError)):
                    serialization.load_pem_private_key(r.private_key_pem, None)
                with self.assertRaises(ValueError):
                    serialization.load_pem_private_key(r.private_key_pem, b"faux")

    def test_resultat_enrichi(self):
        r = cheetahpki.generateKeyPairBytesEx(algorithm="RSA", key_size=2048)
        spki = serialization.load_pem_public_key(r.public_key_pem).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(r.fingerprint_sha256.replace(":", "").lower(),
                         hashlib.sha256(spki).hexdigest())
        self.assertEqual((r.key_algorithm, r.key_size_or_curve, r.is_password_protected),
                         ("RSA", "2048", False))

    def test_erreurs_de_parametres(self):
        with self.assertRaises(cheetahpki.UnsupportedAlgorithmError):
            cheetahpki.generateKeyPairBytes(algorithm="DSA")
        with self.assertRaises(cheetahpki.UnsupportedAlgorithmError):
            cheetahpki.generateKeyPairBytes(algorithm="EC", curve="P-1")
        with self.assertRaises(cheetahpki.InvalidKeySizeError):
            cheetahpki.generateKeyPairBytes(algorithm="RSA", key_size=100)


class ReferenceDemandeEtCRL(unittest.TestCase):
    def test_demande_generee_puis_lue(self):
        for algo in ("RSA", "EC", "Ed25519", "Ed448"):
            with self.subTest(algo=algo), tempfile.TemporaryDirectory() as dossier:
                priv, _ = cheetahpki.generateKeyPairBytes(algorithm=algo, key_size=2048)
                cle = serialization.load_pem_private_key(priv, None)
                csr = cheetahpki.generateCsr(cle, "TG", "Maritime", "Lomé", "ACME",
                                             "www.acme.test", alt_names=["acme.test"])
                chemin = os.path.join(dossier, "demande.pem")
                with open(chemin, "wb") as f:
                    f.write(csr)
                lu = cheetahpki.parseCsr(chemin)
                self.assertEqual(
                    (lu["pseudo"], lu["company"], lu["city"], lu["country_code"],
                     lu["alt_names"]),
                    ("www.acme.test", "ACME", "Lomé", "TG", ["acme.test"]))

    def test_crl_puis_revocation_cumulee(self):
        with tempfile.TemporaryDirectory() as d:
            # CA dont la clé est protégée : elle doit rester utilisable telle quelle.
            priv, _ = cheetahpki.generateKeyPairBytes(
                algorithm="RSA", key_size=2048, private_key_password=MDP)
            ca = cheetahpki.createSelfSignedRootCertFromBytes(
                pseudo="Racine", company="ACME", city="", region="", country_code="TG",
                email="", valid_days=30, private_key_pem=priv, key_password=MDP)
            chemins = [os.path.join(d, n) for n in ("ca.pem", "ca.key")]
            for chemin, contenu in zip(chemins, (ca, priv)):
                with open(chemin, "wb") as f:
                    f.write(contenu)
            entree = cheetahpki.CRLRevocationEntry(
                11, datetime.datetime(2026, 1, 2), "superseded")
            crl1, _ = cheetahpki.generateCRL(*chemins, [entree], 1, ca_key_password=MDP,
                                             output_folder=d)
            crl2, der = cheetahpki.revokeCert(
                *chemins, serial_number=22, crl_number=2, existing_crl_path=crl1,
                reason="key_compromise", ca_key_password=MDP, output_folder=d)
            crl = x509.load_der_x509_crl(der)
            self.assertEqual(sorted(r.serial_number for r in crl), [11, 22])
            self.assertTrue(crl.is_signature_valid(
                x509.load_pem_x509_certificate(ca).public_key()))


class ReferencePQC(unittest.TestCase):
    def test_conteneur_chiffre_relu(self):
        secret = os.urandom(64)
        chiffre = pqc._encrypt_secret_pem("ML-DSA-65", secret, MDP)
        self.assertEqual(cheetahpki.load_pqc_private_key_pem(chiffre, MDP),
                         ("ML-DSA-65", secret))
        for mauvais in ("faux", None):
            with self.assertRaises(cheetahpki.PrivateKeyLoadError):
                cheetahpki.load_pqc_private_key_pem(chiffre, mauvais)

    def test_noms(self):
        self.assertEqual(cheetahpki.resolve_pqc_algorithm("Dilithium3"), "ML-DSA-65")
        self.assertTrue(cheetahpki.is_pqc_algorithm("Falcon-512"))
        with self.assertRaises(cheetahpki.UnsupportedAlgorithmError):
            cheetahpki.resolve_pqc_algorithm("ROT13")

    def test_certificat_a_sujet_pqc_signe_par_une_ca_classique(self):
        priv, _ = cheetahpki.generateKeyPairBytes(algorithm="EC")
        ca = cheetahpki.createSelfSignedRootCertFromBytes(
            pseudo="Racine", company="ACME", city="", region="", country_code="TG",
            email="", valid_days=30, private_key_pem=priv)
        sujet = pqc._b64_pem("PUBLIC KEY", pqc._spki_der("ML-DSA-65", os.urandom(1952)))
        cert = x509.load_pem_x509_certificate(cheetahpki.createSignedCertHybrid(
            sujet, "alice", "ACME", "", "", "", "TG", "", 30, priv, ca))
        cert.verify_directly_issued_by(x509.load_pem_x509_certificate(ca))


if __name__ == "__main__":
    unittest.main()
