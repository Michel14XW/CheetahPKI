"""generateKeyPair : droits du fichier, uid, avertissement, affichage des résultats."""
import errno
import os
import shutil
import stat
import subprocess
import sys
import threading
import unittest
import warnings
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import cheetahpki
from cryptography.hazmat.primitives import serialization

from cheetahpki import _keyfiles
from cheetahpki import KeyPairResult, PQCKeyPairResult, generateKeyPair, generateKeyPairBytesEx
from temporaire import TemporaryDirectory

MDP = "mot-de-passe-de-test"


class Etapes:
    """Pendant le bloc, la `rang`-ième opération sur le disque passe par `panne`."""

    NOMS = ("open", "fsync", "link", "rename", "replace")

    def __init__(self, rang, panne):
        self.rang, self.panne, self.atteinte = rang, panne, None

    def __enter__(self):
        reste = iter(range(self.rang + 1))

        def espionner(nom, operation):
            def appel(*args, **kwargs):
                if next(reste, None) == self.rang:
                    self.atteinte = nom
                    return self.panne(operation, *args, **kwargs)
                return operation(*args, **kwargs)
            return appel

        self.pieges = [mock.patch.object(_keyfiles.os, n, espionner(n, getattr(os, n)))
                       for n in self.NOMS]
        if hasattr(_keyfiles, "_create_windows"):
            self.pieges.append(mock.patch.object(
                _keyfiles, "_create_windows",
                espionner("CreateFile", _keyfiles._create_windows)))
        for piege in self.pieges:
            piege.start()
        return self

    def __exit__(self, *_):
        for piege in self.pieges:
            piege.stop()


class FichiersDeCles(unittest.TestCase):
    def setUp(self):
        temporaire = TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        self.racine = temporaire.name
        self.dossier = os.path.join(self.racine, "cles")

    def generer(self, uid="alice", **options):
        options.setdefault("private_key_password", MDP)
        return generateKeyPair(uid, key_directory=self.dossier, algorithm="EC", **options)

    @unittest.skipIf(sys.platform == "win32", "droits POSIX ; Windows : test_ecriture_privee")
    def test_cle_privee_en_600_et_dossier_en_700(self):
        self.addCleanup(os.umask, os.umask(0))
        for remplacer in (False, True):
            privee, publique = self.generer(overwrite=remplacer)
            self.assertEqual(stat.S_IMODE(os.stat(privee).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(publique).st_mode), 0o666)  # umask 0
            os.chmod(privee, 0o644)
        self.assertEqual(stat.S_IMODE(os.stat(self.dossier).st_mode), 0o700)

    def test_uid_contenant_un_chemin_refuse_sans_rien_creer(self):
        for uid in ("../evade", "..\\evade", "sous/dossier",
                    os.path.join(self.racine, "evade"), "C:evade", ".."):
            with self.subTest(uid=uid), self.assertRaisesRegex(ValueError, "uid invalide"):
                self.generer(uid)
        self.assertEqual(os.listdir(self.racine), [])

    def test_uid_entier_toujours_accepte(self):
        self.assertTrue(self.generer(42)[0].endswith("42_private_key.pem"))

    def test_erreur_d_ecriture_annoncee(self):
        with mock.patch("os.replace", side_effect=OSError("disque plein")):
            with self.assertRaises(cheetahpki.KeySaveError):
                self.generer(overwrite=True)
        self.assertEqual(os.listdir(self.dossier), [])

    def contenu(self):
        return {nom: Path(self.dossier, nom).read_bytes() for nom in os.listdir(self.dossier)}

    def test_cle_existante_jamais_ecrasee_sans_le_demander(self):
        privee, publique = self.generer()
        avant = self.contenu()
        with self.assertRaisesRegex(cheetahpki.KeySaveError, "existe déjà.*overwrite=True"):
            self.generer()
        self.assertEqual(self.contenu(), avant)
        self.assertEqual(self.generer(overwrite=True), (privee, publique))
        self.assertTrue(all(self.contenu()[nom] != avant[nom] for nom in avant))

    def test_une_seule_des_deux_cles_suffit_a_refuser(self):
        for nom in ("alice_private_key.pem", "alice_public_key.pem"):
            with self.subTest(present=nom):
                os.makedirs(self.dossier, exist_ok=True)
                Path(self.dossier, nom).write_bytes(b"existante")
                with self.assertRaisesRegex(cheetahpki.KeySaveError, "existe déjà"):
                    self.generer()
                self.assertEqual(self.contenu(), {nom: b"existante"})
                _keyfiles._retry(os.unlink, os.path.join(self.dossier, nom))

    @unittest.skipUnless(sys.platform == "win32", "noms sans casse : Windows")
    def test_meme_nom_a_la_casse_pres(self):
        self.generer("Alice")
        with self.assertRaisesRegex(cheetahpki.KeySaveError, "existe déjà"):
            self.generer("alice")

    def verifier_paire(self, uid="alice"):
        """Les deux fichiers sont là, entiers, et vont ensemble."""
        contenu = self.contenu()
        privee = serialization.load_pem_private_key(
            contenu[f"{uid}_private_key.pem"], MDP.encode())
        self.assertEqual(privee.public_key(), serialization.load_pem_public_key(
            contenu[f"{uid}_public_key.pem"]))

    def pannes(self, panne):
        """Rejoue une génération en appelant `panne` à chaque étape du disque, tour à tour.

        Rend la main après chaque essai, avec l'erreur obtenue et le contenu d'avant.
        """
        for remplacer in (False, True):
            for etape in range(40):
                for nom in os.listdir(self.dossier) if os.path.exists(self.dossier) else ():
                    _keyfiles._retry(os.unlink, os.path.join(self.dossier, nom))
                if remplacer:
                    self.generer()
                avant = self.contenu() if remplacer else {}
                compteur = Etapes(etape, panne)
                erreur = None
                with compteur:
                    try:
                        self.generer(overwrite=remplacer)
                    except BaseException as e:
                        erreur = e
                if not compteur.atteinte:
                    self.assertGreater(etape, 5)
                    self.assertIsNone(erreur)
                    break
                with self.subTest(remplacer=remplacer, etape=etape, operation=compteur.atteinte):
                    yield erreur, avant
            else:
                self.fail("nombre d'étapes inattendu")

    def test_disque_plein_a_n_importe_quelle_etape(self):
        """L'ancienne paire reste entière, ou rien n'est créé. Aucune copie ne traîne."""
        def panne(operation, *args, **kwargs):
            raise OSError(errno.ENOSPC, "disque plein")

        for erreur, avant in self.pannes(panne):
            if erreur is None:  # étape facultative : verrou, lien
                self.verifier_paire()
                self.assertEqual(len(self.contenu()), 2)
            else:
                self.assertIsInstance(erreur, cheetahpki.KeySaveError)
                self.assertEqual(self.contenu(), avant)

    def test_remise_en_place_impossible(self):
        """Rare : l'ancienne clé publique ne revient pas. L'erreur le dit, rien n'est perdu."""
        self.generer()
        avant = self.contenu()
        vrai, appels = os.replace, []

        def une_seule_fois(*args):
            appels.append(args)
            if len(appels) > 1:
                raise OSError(errno.EIO, "disque en panne")
            vrai(*args)

        with mock.patch.object(_keyfiles.os, "replace", une_seule_fois), \
                self.assertRaisesRegex(cheetahpki.KeySaveError, "recalculer la clé publique"):
            self.generer(overwrite=True)
        apres = self.contenu()
        self.assertEqual(apres.pop("alice_private_key.pem"), avant["alice_private_key.pem"])
        apres.pop("alice_public_key.pem")
        self.assertEqual(list(apres.values()), [avant["alice_public_key.pem"]])  # copie gardée

    def test_ctrl_c_a_n_importe_quelle_etape(self):
        def panne(operation, *args, **kwargs):
            resultat = _keyfiles._retry(lambda: operation(*args, **kwargs))
            if isinstance(resultat, int):  # descripteur perdu, fermé à la fin du programme
                os.close(resultat)
            raise KeyboardInterrupt

        for erreur, avant in self.pannes(panne):
            self.assertIsInstance(erreur, KeyboardInterrupt)
            cles = {nom: c for nom, c in self.contenu().items() if nom.startswith("alice")}
            if cles != avant:
                self.verifier_paire()

    def test_arret_brutal_a_n_importe_quelle_etape(self):
        """Jamais de clé privée vide, seule ou perdue."""
        programme = (
            "import os, sys\n"
            "sys.path[:0] = sys.argv[4:6]\n"
            "from test_fichiers_de_cles import Etapes\n"
            "import cheetahpki\n"
            "def panne(operation, *args, **kwargs):\n"
            "    cheetahpki._keyfiles._retry(lambda: operation(*args, **kwargs))\n"
            "    os._exit(9)\n"
            "with Etapes(int(sys.argv[2]), panne):\n"
            "    cheetahpki.generateKeyPair('alice', key_directory=sys.argv[1], algorithm='EC',\n"
            f"        private_key_password={MDP!r}, overwrite=sys.argv[3] == '1')\n")
        ici = Path(__file__).resolve().parent

        def lancer(cas):
            etape, remplacer = cas
            self_dossier = os.path.join(self.racine, f"{etape}-{remplacer}")
            if remplacer:
                generateKeyPair("alice", key_directory=self_dossier, algorithm="EC",
                                private_key_password=MDP)
            code = subprocess.run([sys.executable, "-c", programme, self_dossier, str(etape),
                                   str(int(remplacer)), str(ici.parent), str(ici)]).returncode
            return cas, self_dossier, code

        with ThreadPoolExecutor(3) as lanceur:
            essais = list(lanceur.map(lancer, [(e, r) for r in (False, True) for e in range(14)]))
        self.assertIn(0, [code for _, _, code in essais])
        conseils = set()
        for (etape, remplacer), dossier, code in essais:
            with self.subTest(etape=etape, remplacer=remplacer):
                self.assertIn(code, (0, 9))
                presents = {n for n in os.listdir(dossier) if n.startswith("alice")}
                if remplacer:
                    self.assertEqual(len(presents), 2)
                elif presents != {"alice_public_key.pem"}:  # instant entre les deux
                    self.assertIn(len(presents), (0, 2))
                if "alice_private_key.pem" in presents:
                    serialization.load_pem_private_key(
                        Path(dossier, "alice_private_key.pem").read_bytes(), MDP.encode())
                # L'appel suivant, sans overwrite : il réussit, ou dit quoi faire.
                self.dossier = dossier
                avant = self.contenu()
                if not presents:
                    self.generer()
                    self.verifier_paire()
                    continue
                with self.assertRaisesRegex(cheetahpki.KeySaveError, "existe déjà") as refus:
                    self.generer()
                self.assertEqual(self.contenu(), avant)
                if presents == {"alice_public_key.pem"}:
                    self.assertIn("sans sa clé privée", str(refus.exception))
                    conseils.add("seule")
                else:
                    try:
                        self.verifier_paire()
                    except AssertionError:
                        self.assertIn("ne vont pas ensemble", str(refus.exception))
                        conseils.add("dépareillée")
                    else:
                        self.assertNotIn("ne vont pas ensemble", str(refus.exception))
        self.assertEqual(conseils, {"seule", "dépareillée"})  # les deux instants ont été joués

    def test_paire_incomplete_ou_depareillee_expliquee(self):
        privee, publique = (Path(p) for p in self.generer())
        ancienne = privee.read_bytes()
        _, autre = self.generer("bob")
        for nom, options, preparer, conseil in (
            ("intacte", {}, lambda: None, None),
            ("dépareillée", {}, lambda: publique.write_bytes(Path(autre).read_bytes()),
             "ne vont pas ensemble.*openssl pkey -pubout"),
            ("mot de passe inconnu", {"private_key_password": "autre"}, lambda: None, None),
            ("reste d'une écriture", {"private_key_password": "autre"},
             lambda: Path(self.dossier, "cheetahpki-0.tmp").touch(), "cheetahpki-.*interrompue"),
            ("sans clé publique", {}, publique.unlink, "sans sa clé publique"),
        ):
            with self.subTest(paire=nom):
                preparer()
                with self.assertRaisesRegex(cheetahpki.KeySaveError, "overwrite=True") as refus:
                    self.generer(**options)
                if conseil:
                    self.assertRegex(str(refus.exception), conseil)
                else:
                    self.assertTrue(str(refus.exception).endswith("overwrite=True."))
                self.assertEqual(privee.read_bytes(), ancienne)

    @unittest.skipUnless(shutil.which("openssl"), "openssl absent")
    def test_commande_du_readme_pour_recalculer_la_cle_publique(self):
        for algorithme in ("RSA", "EC", "Ed25519", "Ed448"):
            for mdp in (None, MDP):
                with self.subTest(algorithme=algorithme, mot_de_passe=bool(mdp)), \
                        warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    privee, publique = generateKeyPair(
                        "carole", key_size=2048, key_directory=self.dossier, algorithm=algorithme,
                        private_key_password=mdp, overwrite=True)
                    attendue = Path(publique).read_bytes()
                    os.unlink(publique)
                    subprocess.run(["openssl", "pkey", "-in", privee, "-pubout", "-out", publique,
                                    "-passin", f"pass:{mdp or 'inutile'}"], check=True)
                    self.assertEqual(serialization.load_pem_public_key(
                        Path(publique).read_bytes()),
                        serialization.load_pem_public_key(attendue))

    def test_cle_publique_impossible_a_remplacer(self):
        """Cas réel, sans simulation : l'ancienne clé privée n'est pas perdue."""
        self.generer()
        publique = Path(self.dossier, "alice_public_key.pem")
        avant = self.contenu()
        if sys.platform == "win32":  # ouverte par un autre programme
            with open(publique, "rb"), self.assertRaises(cheetahpki.KeySaveError):
                self.generer(overwrite=True)
            with open(Path(self.dossier, "alice_private_key.pem"), "rb"), \
                    self.assertRaises(cheetahpki.KeySaveError):
                self.generer(overwrite=True)
            self.assertEqual(self.contenu(), avant)
        else:
            publique.unlink()
            publique.mkdir()
            with self.assertRaises(cheetahpki.KeySaveError):
                self.generer(overwrite=True)
            self.assertEqual(Path(self.dossier, "alice_private_key.pem").read_bytes(),
                             avant["alice_private_key.pem"])

    def test_verrou_remplace_par_un_lien(self):
        """`cheetahpki.lock` désigne un autre fichier : il n'est ni effacé, ni vidé, ni créé."""
        for existe in (True, False):
            with self.subTest(cible_existe=existe):
                cible = Path(self.racine, f"precieux-{existe}")
                if existe:
                    cible.write_bytes(b"precieux")
                os.makedirs(self.dossier, exist_ok=True)
                verrou = Path(self.dossier, "cheetahpki.lock")
                try:
                    verrou.symlink_to(cible)
                except OSError:
                    self.skipTest("ce compte Windows n'a pas le droit de créer un lien")
                self.generer(overwrite=True)
                self.assertEqual(cible.exists(), existe)
                if existe:
                    self.assertEqual(cible.read_bytes(), b"precieux")
                if os.path.lexists(verrou):  # Linux verrouille le dossier, pas ce fichier
                    verrou.unlink()
                self.verifier_paire()

    @unittest.skipUnless(hasattr(os, "fork"), "fork : pas sous Windows")
    def test_verrou_rendu_malgre_un_processus_fils(self):
        """Un fils créé pendant l'écriture gardait le verrou jusqu'à sa propre fin."""
        os.makedirs(self.dossier)
        lecture, ecriture = os.pipe()
        with _keyfiles._lock(self.dossier):
            fils = os.fork()
            if not fils:
                os.close(ecriture)
                os.read(lecture, 1)  # vit jusqu'à la fin du test
                os._exit(0)
        try:
            with mock.patch.object(_keyfiles, "_LOCK_SECONDS", 0.2):
                self.generer()
        finally:
            os.close(ecriture)
            os.close(lecture)
            os.waitpid(fils, 0)
        self.verifier_paire()

    def test_appels_simultanes(self):
        """Deux générations du même `uid` : jamais la clé privée de l'une avec l'autre."""
        for tour in range(5):
            depart = threading.Barrier(6)

            def lancer(_):
                depart.wait()
                self.generer(overwrite=True)

            with ThreadPoolExecutor(6) as lanceur:
                list(lanceur.map(lancer, range(6)))
            self.verifier_paire()
        self.assertEqual(len(self.contenu()), 2)

    def test_avertit_sans_mot_de_passe(self):
        with self.assertWarnsRegex(UserWarning, "sans mot de passe"):
            self.generer(private_key_password=None)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            self.generer("bob")
            generateKeyPairBytesEx(algorithm="EC")  # rien sur disque : pas d'avertissement


class Affichage(unittest.TestCase):
    def test_la_cle_privee_n_apparait_pas_dans_repr(self):
        r = generateKeyPairBytesEx(algorithm="EC")
        self.assertIn(b"PRIVATE KEY", r.private_key_pem)
        pqc = PQCKeyPairResult(b"-----BEGIN PRIVATE KEY-----", b"pub", "ML-DSA-65", "ML-DSA-65",
                               False, "AA", "liboqs", False, b"pub", b"SECRET-BRUT")
        for resultat in (r, pqc):
            with self.subTest(type=type(resultat).__name__):
                self.assertNotIn("PRIVATE KEY", repr(resultat))
                self.assertNotIn("SECRET-BRUT", f"{resultat}")
                self.assertIn("key_algorithm", repr(resultat))

    def test_champs_et_ordre_inchanges(self):
        self.assertEqual(list(KeyPairResult.__dataclass_fields__), [
            "private_key_pem", "public_key_pem", "key_algorithm", "key_size_or_curve",
            "is_password_protected", "fingerprint_sha256"])


if __name__ == "__main__":
    unittest.main()
