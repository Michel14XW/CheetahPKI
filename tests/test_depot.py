"""Contenu suivi par git : ni paquet construit, ni clé, ni certificat."""
import re
import subprocess
import unittest
from pathlib import Path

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


class Dependances(unittest.TestCase):
    def test_memes_bornes_partout(self):
        """setup.py, requirements.txt et la CI doivent dire la même chose."""
        lire = lambda f: (RACINE / f).read_text(encoding="utf-8")
        exigence = re.search(r'install_requires=\["(.+?)"\]', lire("setup.py"))[1]
        self.assertIn(exigence, lire("requirements.txt").splitlines())
        minimum, plafond = re.fullmatch(r"cryptography>=([\d.]+),<(\d+)", exigence).groups()
        ci = lire(".github/workflows/tests.yml")
        self.assertIn(f'"=={minimum}", ">={int(plafond) - 1},<{plafond}"', ci)


class Readme(unittest.TestCase):
    """Le paquet n'est installé que depuis ce dépôt, sans étiquette inventée."""

    def test_commandes_d_installation(self):
        texte = (RACINE / "README.md").read_text(encoding="utf-8")
        commandes = re.findall(r"^pip install (.+)$", texte, re.MULTILINE)
        self.assertTrue(commandes)
        for commande in commandes:
            with self.subTest(commande=commande):
                if "cheetahpki" in commande.lower():
                    self.assertIn("git+https://github.com/Michel14XW/cheetahpki.git", commande)
                    self.assertNotRegex(commande, r"\.git@")


if __name__ == "__main__":
    unittest.main()
