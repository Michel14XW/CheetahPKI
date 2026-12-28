"""Contenu suivi par git : ni paquet construit, ni clé, ni certificat."""
import contextlib
import io
import re
import subprocess
import textwrap
import unittest
from pathlib import Path

from cryptography import x509

import cheetahpki

RACINE = Path(__file__).resolve().parent.parent


def git(*arguments, entree=None):
    return subprocess.run(["git", "-C", str(RACINE), *arguments], input=entree,
                          capture_output=True, text=True)


@unittest.skipUnless((RACINE / ".git").exists(), "hors du dépôt git")
class Depot(unittest.TestCase):
    def test_aucun_paquet_construit_suivi(self):
        """Un `build/` suivi fait installer l'ancien code depuis une archive du dépôt."""
        suivis = git("ls-files").stdout.split("\n")
        construits = [f for f in suivis if f.startswith(("build/", "dist/", "cheetahpki-"))
                      or ".egg-info/" in f]
        self.assertEqual(construits, [])

    def test_ignores(self):
        for fichier in ("build/lib/x.py", "dist/x.whl", "cheetahpki.egg-info/PKG-INFO",
                        "ca.pem", "sous/ca.key", "a.crt", "a.p12", "a.pfx", ".env",
                        ".env.local"):
            with self.subTest(fichier=fichier):
                self.assertEqual(git("check-ignore", "-q", "--no-index", fichier).returncode, 0)


def lire(fichier):
    return (RACINE / fichier).read_text(encoding="utf-8")


class Versions(unittest.TestCase):
    def test_meme_numero_partout(self):
        version = cheetahpki.__version__
        self.assertIn(f"VERSION = '{version}'", lire("setup.py"))
        self.assertIn(f"**Version** : {version}\n", lire("README.md"))
        self.assertRegex(lire("CHANGELOG.md"), rf"(?m)^## {re.escape(version)} ")

    def test_memes_bornes_partout(self):
        """setup.py, requirements.txt et la CI doivent dire la même chose."""
        exigence = re.search(r'install_requires=\["(.+?)"\]', lire("setup.py"))[1]
        self.assertIn(exigence, lire("requirements.txt").splitlines())
        minimum, plafond = re.fullmatch(r"cryptography>=([\d.]+),<(\d+)", exigence).groups()
        pqc = re.search(r'"pqc": \["(.+?)"\]', lire("setup.py"))[1]
        self.assertIn(pqc, lire("requirements-pqc.txt").splitlines())
        self.assertIn(f"`{pqc}`", lire("README.md"))
        ci = lire(".github/workflows/tests.yml")
        self.assertIn(f'"=={minimum}", ">={int(plafond) - 1},<{plafond}"', ci)

    def test_versions_vulnerables_de_liboqs_refusees(self):
        """Jusqu'à 0.16.0.1, une signature ML-DSA peut être falsifiée."""
        minimum = re.search(r'"pqc": \["liboqs-python>=([\d.]+)"\]', lire("setup.py"))[1]
        self.assertGreaterEqual(tuple(map(int, minimum.split("."))), (0, 17))


class Readme(unittest.TestCase):
    """Le paquet n'est installé que depuis ce dépôt, sans étiquette inventée."""

    def test_historique_non_reecrit(self):
        """La 0.0.23 demandait liboqs-python 0.14, quel que soit le minimum actuel."""
        entree = lire("README.md").split("### 0.0.23 ")[1].split("\n### ")[0]
        self.assertIn("`liboqs-python>=0.14`", entree)

    def test_liboqs_python_jamais_conseille_seul(self):
        """Sans la bibliothèque C, il peut la télécharger et la compiler."""
        self.assertNotIn("pip install liboqs-python", lire("README.md"))

    def test_exemples_post_quantiques(self):
        """Les exemples de cette partie marchent, à la suite, tels qu'ils sont écrits."""
        partie = lire("README.md").split("\n## Post-quantique\n")[1].split("\n## ")[0]
        exemples = re.findall(r"^( *)```python\n(.*?)^\1```", partie, re.MULTILINE | re.DOTALL)
        self.assertGreater(len(exemples), 5)
        noms = {}
        for retrait, code in exemples:
            with self.subTest(exemple=code[:60]), contextlib.redirect_stdout(io.StringIO()):
                exec(textwrap.dedent(code), noms)
        for certificat, cle_ca in (("final", noms["racine"]), ("hybride", noms["ca_rsa"])):
            x509.load_pem_x509_certificate(noms[certificat]).verify_directly_issued_by(
                x509.load_pem_x509_certificate(cle_ca))
        self.assertFalse(noms["vient_du_repli"](noms["cle"].public_key_pem))
        self.assertEqual(cheetahpki.load_pqc_private_key_pem(noms["standard"], "motdepasse"),
                         ("ML-DSA-65", noms["graine"]))

    def test_aucun_chemin_personnel(self):
        """Un exemple citait le dossier et le PC de l'auteur, dans le code livré."""
        chemin = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/](?![\\/])\w|/(?:home|Users)/\w")
        fichiers = [RACINE / f for f in ("README.md", "CHANGELOG.md", "setup.py")]
        fichiers += (RACINE / "tests").glob("*.py")
        fichiers += Path(cheetahpki.__file__).parent.glob("*.py")
        for fichier in fichiers:
            with self.subTest(fichier=fichier.name):
                self.assertIsNone(chemin.search(fichier.read_text(encoding="utf-8")))

    def test_commandes_d_installation(self):
        commandes = re.findall(r"^pip install (.+)$", lire("README.md"), re.MULTILINE)
        self.assertTrue(commandes)
        for commande in commandes:
            with self.subTest(commande=commande):
                if "cheetahpki" in commande.lower():
                    self.assertIn("git+https://github.com/Michel14XW/cheetahpki.git", commande)
                    self.assertNotRegex(commande, r"\.git@")


if __name__ == "__main__":
    unittest.main()
