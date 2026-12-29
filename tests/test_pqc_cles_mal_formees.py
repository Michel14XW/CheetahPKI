"""Clés post-quantiques mal formées : refusées, avec le type d'erreur annoncé."""
import hashlib
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

import cheetahpki as pki
from cheetahpki import pqc
from cheetahpki.exceptions import PrivateKeyLoadError, PublicKeyLoadError

OCTETS = pqc._der_octet


class CleChiffreeStandard(unittest.TestCase):
    def test_type_d_erreur(self):
        """Même type que dans la 0.0.25 et que pour le format maison."""
        pem = mldsa.MLDSA65PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"bon"))
        for mot_de_passe in (None, "", "faux", "\ud800"):
            with self.subTest(mot_de_passe=ascii(mot_de_passe)):
                with self.assertRaises(PrivateKeyLoadError):
                    pki.load_pqc_private_key_pem(pem, mot_de_passe)
        self.assertEqual(pki.load_pqc_private_key_pem(pem, "bon")[0], "ML-DSA-65")


def pem_prive(nom, contenu, parametre=None, suite=b"", apres=b""):
    return pqc._b64_pem("PRIVATE KEY", pqc._der_seq(
        pqc._der_int(0), pqc._algid(pqc.PQC_ALGORITHMS[nom]["oid"], parametre),
        OCTETS(contenu), suite) + apres)


class ClePublique(unittest.TestCase):
    def test_encodages_refuses(self):
        for nom in ("ML-DSA-65", "SLH-DSA-SHA2-128f", "Falcon-512"):
            brute = bytes(pqc.PQC_ALGORITHMS[nom]["public_key_size"])
            algo, bits = pqc._algid(pqc.PQC_ALGORITHMS[nom]["oid"]), pqc._der_bitstring
            avec_null = pqc._algid(pqc.PQC_ALGORITHMS[nom]["oid"], pqc._der_null())
            for cas, der in (
                    ("surplus après", pqc._der_seq(algo, bits(brute)) + b"\0"),
                    ("surplus dedans", pqc._der_seq(algo, bits(brute), pqc._der_null())),
                    ("paramètre", pqc._der_seq(avec_null, bits(brute))),
                    ("nombre de bits", pqc._der_seq(algo, bits(brute, unused=3))),
                    ("tronquée", pqc._der_seq(algo, bits(brute))[:-1])):
                pem = pqc._b64_pem("PUBLIC KEY", der)
                with self.subTest(algorithme=nom, cas=cas):
                    with self.assertRaises(PublicKeyLoadError):
                        pki.load_pqc_public_key_pem(pem)
            self.assertEqual(pki.load_pqc_public_key_pem(pqc._b64_pem(
                "PUBLIC KEY", pqc._der_seq(algo, bits(brute)))), (nom, brute))


class ClePrivee(unittest.TestCase):
    def test_encodages_refuses(self):
        for nom, contenu in (("ML-DSA-65", b"\x80\x20" + bytes(32)),
                             ("SLH-DSA-SHA2-128f", bytes(64)), ("Falcon-512", OCTETS(bytes(1281)))):
            for cas, pem in (
                    ("surplus après", pem_prive(nom, contenu, apres=b"\0")),
                    ("surplus dedans", pem_prive(nom, contenu, suite=pqc._der_null())),
                    ("surplus dans la clé", pem_prive(nom, contenu + b"\0")),
                    ("paramètre", pem_prive(nom, contenu, parametre=pqc._der_null())),
                    ("tronquée", pem_prive(nom, contenu[:-1]))):
                with self.subTest(algorithme=nom, cas=cas):
                    with self.assertRaises(PrivateKeyLoadError):
                        pki.load_pqc_private_key_pem(pem)
            attributs = pqc._der_ctx(0, b"")
            for suite in (b"", attributs):
                self.assertEqual(
                    pki.load_pqc_private_key_pem(pem_prive(nom, contenu, suite=suite))[0], nom)

    def test_graine_d_une_autre_longueur(self):
        """Le message parlait d'une clé créée par liboqs."""
        for taille in (0, 31, 33):
            pem = pem_prive("ML-DSA-65", bytes([0x80, taille]) + bytes(taille))
            with self.subTest(taille=taille), self.assertRaisesRegex(
                    PrivateKeyLoadError, f"de {taille} octets, au lieu de 32"):
                pki.createSelfSignedRootCertFromBytes(
                    pseudo="CA", company="ACME", city="", region="", country_code="TG", email="",
                    valid_days=9, private_key_pem=pem)

    def test_graine_et_forme_developpee_differentes(self):
        """Seuls le début et l'empreinte de la clé publique sont comparés : reste à zéro ici."""
        def developpee(publique, taille):
            debut = publique[:32] + bytes(32) + hashlib.shake_256(publique).digest(64)
            return debut + bytes(taille - len(debut))

        for nom, (classe, _) in pqc._MLDSA.items():
            taille, graine = pqc._MLDSA_EXPANDED_SIZES[nom], b"g" * 32
            publique, autre = (classe.from_seed_bytes(g).public_key().public_bytes_raw()
                               for g in (graine, b"a" * 32))
            bonne = developpee(publique, taille)
            for cas, forme, admise in (
                    ("même clé", bonne, True), ("autre clé", developpee(autre, taille), False),
                    ("empreinte changée", bonne[:64] + bytes(64) + bonne[128:], False),
                    ("trop courte", bonne[:-1], False)):
                pem = pem_prive(nom, pqc._der_seq(OCTETS(graine), OCTETS(forme)))
                with self.subTest(algorithme=nom, cas=cas):
                    if admise:
                        self.assertEqual(pki.load_pqc_private_key_pem(pem), (nom, graine))
                    else:
                        with self.assertRaisesRegex(PrivateKeyLoadError, "ne vont pas"):
                            pki.load_pqc_private_key_pem(pem)


if __name__ == "__main__":
    unittest.main()
