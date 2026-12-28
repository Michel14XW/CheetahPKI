"""Contenu suivi par git : ni paquet construit, ni clé, ni certificat."""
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


if __name__ == "__main__":
    unittest.main()
