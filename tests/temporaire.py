"""Dossier temporaire des tests, effacé même si un antivirus y regarde encore."""
import tempfile

from cheetahpki._keyfiles import _retry


class TemporaryDirectory(tempfile.TemporaryDirectory):
    def cleanup(self):
        """Windows : effacer échoue tant qu'un autre programme a un fichier ouvert.

        Même reprise courte que dans le paquet ; une vraie erreur finit par être levée.
        """
        _retry(super().cleanup)
