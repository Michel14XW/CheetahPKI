"""checkOCSPStatus ne rend un statut que si la réponse est prouvée (RFC 6960 §3.2)."""
import datetime
import os
import unittest
from pathlib import Path
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import SignatureAlgorithmOID

from cheetahpki import OCSPCheckError, checkOCSPStatus
from cheetahpki.checkOCSP import _matching_response, _verify_signature
from repondeur_ocsp import (HEURE, JOUR, Pki, emettre, en_rsa_pss, maintenant, nouvelle_cle,
                            pem, repondeur, reponse)
from temporaire import TemporaryDirectory

MINUTE = datetime.timedelta(minutes=1)
# Début de `thisUpdate`, une date de 15 caractères « 20... ». Il suit le statut ([2] UNKNOWN,
# [0] GOOD) : trois octets seuls se retrouvent parfois par hasard dans la signature.
DATE = b"\x18\x0f20"


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = Pki()

    def interroger(self, der, pki=None, **options):
        """`der` : octets, ou fonction qui reçoit la requête."""
        p = pki or self.pki
        with repondeur(der if callable(der) else lambda requete: der) as url:
            return checkOCSPStatus(pem(p.final), pem(p.ca), url, timeout=30, **options)

    def signee_par_ca(self, **options):
        p = self.pki
        return reponse(p.final, p.ca, p.cle, p.ca, **options)

    def refuse(self, motif, der, **options):
        with self.assertRaisesRegex(OCSPCheckError, motif):
            self.interroger(der, **options)


class ReponsesAcceptees(Base):
    def test_signee_par_la_ca_pour_chaque_type_de_cle(self):
        for type_cle in ("RSA", "EC", "Ed25519", "Ed448"):
            for par_empreinte in (False, True):
                with self.subTest(cle=type_cle, par_empreinte=par_empreinte):
                    p = Pki(type_cle)
                    der = reponse(p.final, p.ca, p.cle, p.ca, par_empreinte=par_empreinte)
                    self.assertEqual(self.interroger(der, pki=p)[0], "GOOD")

    def test_signee_par_un_delegue_pour_chaque_type_de_cle(self):
        p = self.pki
        for type_cle in ("RSA", "EC", "Ed25519", "Ed448"):
            with self.subTest(cle=type_cle):
                cle, cert = p.delegue(type_cle=type_cle)
                der = reponse(p.final, p.ca, cle, cert, inclure=[cert])
                self.assertEqual(self.interroger(der)[0], "GOOD")

    def test_delegue_absent_de_la_reponse_mais_fourni_par_l_appelant(self):
        p = self.pki
        cle, cert = p.delegue()
        der = reponse(p.final, p.ca, cle, cert)
        self.refuse("[Ss]ignataire", der)
        self.assertEqual(self.interroger(der, responder_cert_pem=pem(cert))[0], "GOOD")

    def test_certid_en_sha1(self):
        """SHA-1 sert ici d'index, pas de signature : courant chez les répondeurs."""
        self.assertEqual(
            self.interroger(self.signee_par_ca(hash_certid=hashes.SHA1()))[0], "GOOD")

    def test_nonce_renvoye_ou_absent(self):
        recus = []

        def avec_nonce(requete):
            nonce = requete.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
            recus.append(nonce)
            return self.signee_par_ca(nonce=nonce)

        self.interroger(avec_nonce)
        self.interroger(avec_nonce)
        self.assertEqual(self.interroger(self.signee_par_ca())[0], "GOOD")
        self.assertEqual([len(n) for n in recus], [32, 32])
        self.assertNotEqual(*recus)

    def test_ecart_d_horloge_tolere(self):
        self.interroger(self.signee_par_ca(this_update=maintenant() + 3 * MINUTE))
        self.interroger(self.signee_par_ca(next_update=maintenant() - 3 * MINUTE))


class SignataireRefuse(Base):
    def test_signature_modifiee(self):
        der = bytearray(self.signee_par_ca())
        der[-1] ^= 1
        self.refuse("[Ss]ignature", bytes(der))

    def test_statut_modifie_apres_signature(self):
        """REVOKED transformé en GOOD dans les octets signés."""
        revoque = self.signee_par_ca(statut=ocsp.OCSPCertStatus.UNKNOWN)
        avant, apres = (statut + b"\x00" + DATE for statut in (b"\x82", b"\x80"))
        self.assertEqual(revoque.count(avant), 1)
        self.refuse("[Ss]ignature", revoque.replace(avant, apres))

    def test_autre_ca(self):
        autre = Pki(cn="Autre CA")
        p = self.pki
        self.refuse("[Ss]ignataire", reponse(p.final, p.ca, autre.cle, autre.ca,
                                            inclure=[autre.ca]))

    def test_autre_ca_au_meme_nom(self):
        autre = Pki(cn=self.pki.cn)
        p = self.pki
        self.refuse("[Ss]ignature", reponse(p.final, p.ca, autre.cle, autre.ca))

    def test_delegue_sans_ocsp_signing(self):
        p = self.pki
        cle, cert = p.delegue(ocsp_signing=False)
        self.refuse("OCSPSigning", reponse(p.final, p.ca, cle, cert, inclure=[cert]))

    def test_delegue_expire_ou_pas_encore_valide(self):
        p = self.pki
        for debut, fin in ((-30 * JOUR, -JOUR), (JOUR, 30 * JOUR)):
            with self.subTest(debut=debut):
                cle, cert = p.delegue(debut=maintenant() + debut, fin=maintenant() + fin)
                self.refuse("validité", reponse(p.final, p.ca, cle, cert, inclure=[cert]))

    def test_delegue_d_une_autre_ca(self):
        p = self.pki
        cle, cert = Pki(cn=p.cn).delegue()
        self.refuse("CA émettrice", reponse(p.final, p.ca, cle, cert, inclure=[cert]))

    def test_delegue_emis_par_un_intermediaire_de_la_ca(self):
        """La délégation doit venir directement de la CA émettrice."""
        p = self.pki
        cle_inter = nouvelle_cle()
        inter = emettre("Intermediaire", cle_inter, p.cn, p.cle, ca=True)
        cle = nouvelle_cle()
        cert = emettre("Repondeur", cle, "Intermediaire", cle_inter, ocsp_signing=True)
        self.refuse("CA émettrice",
                    reponse(p.final, p.ca, cle, cert, inclure=[cert, inter]))

    def test_responder_cert_pem_ne_contourne_pas_les_controles(self):
        p = self.pki
        cle, cert = Pki(cn="Autre CA").delegue()
        self.refuse("CA émettrice", reponse(p.final, p.ca, cle, cert),
                    responder_cert_pem=pem(cert))


class ContenuRefuse(Base):
    def test_reponse_pour_un_autre_certificat(self):
        p = self.pki
        self.refuse("ne concerne pas",
                    reponse(p.certificat("autre.test"), p.ca, p.cle, p.ca))

    def test_meme_numero_mais_autre_emetteur(self):
        """Même numéro de série, réponse portant sur une autre CA."""
        p, autre = self.pki, Pki(cn="Autre CA")
        jumeau = (x509.CertificateBuilder().subject_name(p.final.subject)
                  .issuer_name(autre.ca.subject).public_key(p.final.public_key())
                  .serial_number(p.final.serial_number)
                  .not_valid_before(maintenant() - JOUR).not_valid_after(maintenant() + JOUR)
                  .sign(autre.cle, hashes.SHA256()))
        self.refuse("ne concerne pas", reponse(jumeau, autre.ca, p.cle, p.ca))

    def test_certificat_non_emis_par_la_ca_fournie(self):
        p, autre = self.pki, Pki(cn=self.pki.cn)
        with repondeur(lambda r: reponse(autre.final, p.ca, p.cle, p.ca)) as url:
            with self.assertRaisesRegex(OCSPCheckError, "pas été émis"):
                checkOCSPStatus(pem(autre.final), pem(p.ca), url)

    def test_reponse_perimee(self):
        self.refuse("périmée", self.signee_par_ca(this_update=maintenant() - 3 * JOUR,
                                                  next_update=maintenant() - JOUR))

    def test_date_future(self):
        self.refuse("futur", self.signee_par_ca(this_update=maintenant() + HEURE))

    def test_sans_next_update_age_maximal(self):
        recente = self.signee_par_ca(this_update=maintenant() - 2 * HEURE, next_update=None)
        ancienne = self.signee_par_ca(this_update=maintenant() - 2 * JOUR, next_update=None)
        self.assertEqual(self.interroger(recente)[0], "GOOD")
        self.refuse("trop ancienne", ancienne)
        self.refuse("trop ancienne", recente, max_age_seconds=3600)
        self.assertEqual(
            self.interroger(ancienne, max_age_seconds=3 * 86400)[0], "GOOD")

    def test_tolerance_reglable(self):
        self.refuse("futur", self.signee_par_ca(this_update=maintenant() + 3 * MINUTE),
                    clock_skew_seconds=0)

    def test_nonce_different(self):
        self.refuse("[Nn]once", self.signee_par_ca(nonce=os.urandom(32)))

    def test_reponse_trop_grosse(self):
        self.refuse("trop", self.signee_par_ca() + b"\0" * 70_000)

    def test_adresse_non_http(self):
        p = self.pki
        with TemporaryDirectory() as dossier:
            fichier = Path(dossier, "reponse.der")
            fichier.write_bytes(self.signee_par_ca())
            for url in (fichier.as_uri(), "ftp://127.0.0.1/x", "127.0.0.1/ocsp", "http://["):
                with self.subTest(url=url), self.assertRaisesRegex(OCSPCheckError, "http"):
                    checkOCSPStatus(pem(p.final), pem(p.ca), url)


class CasQueLeConstructeurNeSaitPasProduire(Base):
    """`OCSPResponseBuilder` ne crée ni ces signatures, ni les réponses multiples."""

    def test_signature_en_sha1_refusee(self):
        with self.assertRaisesRegex(OCSPCheckError, "faible"):
            _verify_signature(nouvelle_cle("RSA").public_key(), SimpleNamespace(
                signature=b"x", tbs_response_bytes=b"y",
                signature_algorithm_oid=SignatureAlgorithmOID.RSA_WITH_SHA1,
                signature_hash_algorithm=hashes.SHA1()))

    def test_rsa_pss(self):
        """Admis avec un hachage sûr (CA/Browser Forum BR §7.1.3.2.1), jamais avec SHA-1."""
        p = Pki("RSA")
        der = reponse(p.final, p.ca, p.cle, p.ca)
        for hachage in (hashes.SHA256(), hashes.SHA384(), hashes.SHA512()):
            for sel in (None, 20, 0):
                with self.subTest(hachage=hachage.name, sel=sel):
                    self.assertEqual(self.interroger(
                        en_rsa_pss(der, p.cle, hachage, sel=sel), pki=p)[0], "GOOD")
        for options in (dict(hachage=hashes.SHA1()),
                        dict(hachage=hashes.SHA256(), hachage_mgf=hashes.SHA1())):
            with self.subTest(**{k: h.name for k, h in options.items()}):
                self.refuse("invalide", en_rsa_pss(der, p.cle, **options), pki=p)

    def test_rsa_pss_modifiee_ou_d_une_autre_cle(self):
        p = Pki("RSA")
        der = reponse(p.final, p.ca, p.cle, p.ca)
        modifiee = bytearray(en_rsa_pss(der, p.cle, hashes.SHA256()))
        modifiee[-1] ^= 1
        self.refuse("invalide", bytes(modifiee), pki=p)
        self.refuse("invalide", en_rsa_pss(der, nouvelle_cle("RSA"), hashes.SHA256()), pki=p)
        inconnu = reponse(p.final, p.ca, p.cle, p.ca, statut=ocsp.OCSPCertStatus.UNKNOWN)
        falsifiee = en_rsa_pss(inconnu, p.cle, hashes.SHA256())
        avant, apres = (statut + b"\x00" + DATE for statut in (b"\x82", b"\x80"))
        self.assertEqual(falsifiee.count(avant), 1)
        self.refuse("invalide", falsifiee.replace(avant, apres), pki=p)

    def test_rsa_pss_annonce_par_un_repondeur_a_cle_ec(self):
        self.refuse("pas une clé RSA",
                    en_rsa_pss(self.signee_par_ca(), nouvelle_cle("RSA"), hashes.SHA256()))

    def test_reponses_multiples(self):
        p = self.pki

        def simple(cert, statut):
            r = ocsp.load_der_ocsp_response(reponse(cert, p.ca, p.cle, p.ca, statut=statut))
            return next(iter(r.responses))

        bon = simple(p.final, ocsp.OCSPCertStatus.GOOD)
        revoque = simple(p.final, ocsp.OCSPCertStatus.REVOKED)
        autre = simple(p.certificat("autre.test"), ocsp.OCSPCertStatus.REVOKED)
        choisir = lambda *r: _matching_response(SimpleNamespace(responses=r), p.final, p.ca)
        self.assertIs(choisir(autre, bon), bon)
        self.assertIs(choisir(bon, revoque), revoque)


if __name__ == "__main__":
    unittest.main()
