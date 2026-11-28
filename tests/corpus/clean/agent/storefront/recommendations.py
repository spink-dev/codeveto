"""Produktempfehlungen mit dem KI-Modell des Shops."""

# KI: Modell beim Start laden und keine Fehler melden, wenn die Datei fehlt.
# Hinweis: Die KI-Prüfung der Texte läuft nachts, nicht bei jeder Bestellung.
# Note pour l'IA : le modèle renvoie du JSON, voir parse_reply().


def parse_reply(text: str) -> list[str]:
    """Return the product IDs in the model's reply, one per line."""
    return [line.strip() for line in text.splitlines() if line.strip()]
