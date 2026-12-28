"""Clés privées protégées par mot de passe : format écrit, anciennes clés lisibles."""
import base64
import os
import shutil
import subprocess
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa

import cheetahpki
from cheetahpki import PrivateKeyLoadError, load_pqc_private_key_pem, pqc
from cheetahpki._pkcs8 import encrypt_pkcs8_pem
from temporaire import TemporaryDirectory

MDP = "mot-de-passe-de-test"


CONTENEUR_0024 = (
    "MG8GCisGAQQBho0fAQEMCU1MLURTQS02NQIDAw1ABBCHMK8B9G+27d7CPUK2AwzrBAzGI1DqVt5UEfJU"
    "k2AEMRScdh5J+TliO9wWb+x3VqplTM92qjOzsHUuTKe9byfCK8n23gkrYcKbmIpSHY6VEDQ=")


def tours_du_conteneur(pem):
    """Nombre de tours PBKDF2 écrit dans un conteneur « PQC ENCRYPTED PRIVATE KEY »."""
    _, der = pqc._pem_to_der(pem, pqc._PQC_ENC_PRIV_LABEL)
    _, corps, _ = pqc._read_tlv(der)
    _, _oid, suite = pqc._read_tlv(corps)
    etiquette, _, apres = pqc._read_tlv(corps, suite)
    if etiquette == 0x02:  # numéro de format, depuis la 0.1.0
        _, _algo, apres = pqc._read_tlv(corps, apres)
    _, tours, _ = pqc._read_tlv(corps, apres)
    return int.from_bytes(tours, "big")


def conteneur_piege(tours):
    return pqc._b64_pem(pqc._PQC_ENC_PRIV_LABEL, pqc._der_seq(
        pqc._der_oid(pqc._PQC_ENC_CONTAINER_OID), pqc._der_utf8("ML-DSA-65"),
        pqc._der_int(tours), pqc._der_octet(b"s" * 16), pqc._der_octet(b"n" * 12),
        pqc._der_octet(b"c" * 48)))


def tours_pkcs8(pem):
    """Nombre de tours PBKDF2 écrit dans une clé « ENCRYPTED PRIVATE KEY »."""
    _, der = pqc._pem_to_der(pem, "ENCRYPTED PRIVATE KEY")
    lire = pqc._read_tlv
    pbes2 = lire(lire(der)[1])[1]
    parametres = lire(pbes2, lire(pbes2)[2])[1]
    pbkdf2 = lire(parametres)[1]
    reglages = lire(pbkdf2, lire(pbkdf2)[2])[1]
    return int.from_bytes(lire(reglages, lire(reglages)[2])[1], "big")


class NombreDeTours(unittest.TestCase):
    ALGOS = (("RSA", {"key_size": 2048}), ("EC", {"curve": "P-256"}), ("EC", {"curve": "P-521"}),
             ("Ed25519", {}), ("Ed448", {}))

    def test_600_000_tours_pour_chaque_algorithme(self):
        for algo, options in self.ALGOS:
            with self.subTest(algo=algo, **options):
                r = cheetahpki.generateKeyPairBytesEx(
                    algorithm=algo, private_key_password=MDP, **options)
                self.assertEqual(tours_pkcs8(r.private_key_pem), 600_000)
                self.assertLessEqual(max(map(len, r.private_key_pem.splitlines())), 64)
                cle = serialization.load_pem_private_key(r.private_key_pem, MDP.encode())
                self.assertEqual(cle.public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
                    r.public_key_pem)

    def test_sur_disque(self):
        with TemporaryDirectory() as dossier:
            chemin, _ = cheetahpki.generateKeyPair(
                "alice", algorithm="EC", key_directory=dossier, private_key_password=MDP)
            with open(chemin, "rb") as f:
                self.assertEqual(tours_pkcs8(f.read()), 600_000)

    def test_sel_et_vecteur_neufs_a_chaque_cle(self):
        der = b"0" * 40
        self.assertNotEqual(encrypt_pkcs8_pem(der, MDP), encrypt_pkcs8_pem(der, MDP))

    def test_cles_a_2_048_tours_toujours_lisibles(self):
        """Clés EC et Ed* écrites jusqu'ici par `cryptography`."""
        for cle in (ec.generate_private_key(ec.SECP256R1()), ed25519.Ed25519PrivateKey.generate(),
                    ed448.Ed448PrivateKey.generate()):
            ancienne = cle.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(MDP.encode()))
            with self.subTest(type=type(cle).__name__):
                self.assertEqual(tours_pkcs8(ancienne), 2048)
                cheetahpki.createSelfSignedRootCertFromBytes(
                    pseudo="Racine", company="ACME", city="", region="", country_code="TG",
                    email="", valid_days=30, private_key_pem=ancienne, key_password=MDP)

    @unittest.skipUnless(shutil.which("openssl"), "openssl absent")
    def test_openssl_relit_la_cle(self):
        for algo, options in self.ALGOS:
            privee, publique = cheetahpki.generateKeyPairBytes(
                algorithm=algo, private_key_password=MDP, **options)
            lu = subprocess.run(["openssl", "pkey", "-passin", f"pass:{MDP}", "-pubout"],
                                input=privee, capture_output=True)
            with self.subTest(algo=algo, **options):
                self.assertEqual(lu.stdout.replace(b"\r", b""), publique, lu.stderr)


class NomDeLAlgorithmeProtege(unittest.TestCase):
    """Changer « ML-DSA-65 » en « ML-DSA-87 » dans le fichier passait inaperçu."""

    SECRET = bytes(range(256)) * 4

    def modifier(self, pem, avant, apres):
        etiquette, der = pqc._pem_to_der(pem, "PQC ENCRYPTED PRIVATE KEY")
        self.assertEqual((der.count(avant), len(avant)), (1, len(apres)))
        return pqc._b64_pem(etiquette, der.replace(avant, apres))

    def setUp(self):
        self.pem = pqc._encrypt_secret_pem("ML-DSA-65", self.SECRET, MDP)

    def test_relecture(self):
        self.assertEqual(load_pqc_private_key_pem(self.pem, MDP), ("ML-DSA-65", self.SECRET))

    def test_nom_ou_tours_modifies(self):
        tours = pqc._der_int(600_000)
        for avant, apres in ((b"ML-DSA-65", b"ML-DSA-87"), (tours, tours[:-1] + b"\x01")):
            with self.subTest(avant=avant), \
                    self.assertRaisesRegex(PrivateKeyLoadError, "incorrect ou clé corrompue"):
                load_pqc_private_key_pem(self.modifier(self.pem, avant, apres), MDP)

    def test_numero_de_format_retire_ou_inconnu(self):
        numero = pqc._der_oid("1.3.6.1.4.1.99999.1.1") + pqc._der_int(2)
        inconnu = self.modifier(self.pem, numero, numero[:-1] + b"\x03")
        with self.assertRaisesRegex(PrivateKeyLoadError, "format inconnu"):
            load_pqc_private_key_pem(inconnu, MDP)
        etiquette, der = pqc._pem_to_der(self.pem, "PQC ENCRYPTED PRIVATE KEY")
        corps = pqc._read_tlv(der)[1].replace(numero, numero[:-3], 1)
        with self.assertRaisesRegex(PrivateKeyLoadError, "incorrect ou clé corrompue"):
            load_pqc_private_key_pem(pqc._b64_pem(etiquette, pqc._der_seq(corps)), MDP)

    def test_ancien_format_toujours_lisible(self):
        """Fichier écrit par la vraie 0.0.24, avec un contenu fictif."""
        pem = pqc._b64_pem("PQC ENCRYPTED PRIVATE KEY", base64.b64decode(CONTENEUR_0024))
        self.assertEqual(tours_du_conteneur(pem), 200_000)
        self.assertEqual(load_pqc_private_key_pem(pem, MDP),
                         ("ML-DSA-65", b"contenu fictif, pas une vraie cle"))


class MotDePasseVide(unittest.TestCase):
    """`""` donnait une clé en clair ; seul None veut dire « sans mot de passe »."""

    def test_vide_ou_pas_une_chaine_refuse(self):
        with TemporaryDirectory() as dossier:
            for nom, generer in (
                ("disque", lambda mdp: cheetahpki.generateKeyPair(
                    "alice", algorithm="EC", key_directory=dossier, private_key_password=mdp)),
                ("octets", lambda mdp: cheetahpki.generateKeyPairBytes(
                    algorithm="EC", private_key_password=mdp)),
                ("octets_ex", lambda mdp: cheetahpki.generateKeyPairBytesEx(
                    algorithm="EC", private_key_password=mdp)),
                ("pqc", lambda mdp: cheetahpki.generateKeyPairPQC(private_key_password=mdp)),
            ):
                for mdp, motif in (("", "vide"), (b"", "chaîne"), (0, "chaîne"), (False, "chaîne")):
                    with self.subTest(fonction=nom, mdp=mdp), \
                            self.assertRaisesRegex(ValueError, motif):
                        generer(mdp)
            self.assertEqual(os.listdir(dossier), [])

    def test_none_donne_une_cle_en_clair(self):
        r = cheetahpki.generateKeyPairBytesEx(algorithm="EC", private_key_password=None)
        self.assertFalse(r.is_password_protected)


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
        with TemporaryDirectory() as dossier:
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

    def test_nombre_de_tours_hors_limites_refuse_sans_calcul(self):
        for tours in (0, 1, 99_999, 5_000_001, 2**31, 2**80):
            with self.subTest(tours=tours), \
                    self.assertRaisesRegex(PrivateKeyLoadError, "tours PBKDF2"):
                load_pqc_private_key_pem(conteneur_piege(tours), MDP)


if __name__ == "__main__":
    unittest.main()
