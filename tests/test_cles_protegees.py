"""Clés privées protégées par mot de passe : format écrit, anciennes clés lisibles."""
import os
import unittest
from unittest import mock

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
