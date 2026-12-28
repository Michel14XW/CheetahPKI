"""Clés post-quantiques mal formées : refusées, avec le type d'erreur annoncé."""
import base64
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

import cheetahpki as pki
from cheetahpki import pqc
from cheetahpki.exceptions import PrivateKeyLoadError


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


if __name__ == "__main__":
    unittest.main()
