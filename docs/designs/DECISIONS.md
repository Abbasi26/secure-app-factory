# Entscheidungen

## 2026-12-01: Ausführungsnahe Konfiguration im Katalog-Review

- **Enge Textregeln:** `.vscode/settings.json` sowie `AGENTS.md` und `CLAUDE.md` werden zeilenweise geprüft. Die dokumentierten Regex- und Fence-Regeln vermeiden Parserabhängigkeiten und eine unzulässige Vollinterpretation von JSONC oder Markdown.
- **Warnung statt Fehler:** Jeder `package-config`-Treffer bleibt eine Warnung. Der bestehende Schalter `-FailOnWarning` entscheidet, ob der Kataloglauf dadurch mit Status 1 endet.
- **Nur logische Pfade:** Befunde nennen `apps/<id>/<pfad>` und einen festen Regelgrund. Dateiinhalte, Ausnahmetexte und absolute Pfade werden nicht übernommen.
- **Keine Linkverfolgung:** Die eigene Verzeichnisdurchsuchung überspringt Reparse Points und Verzeichnislinks. Verlinkte Inhaltsdateien werden nicht gelesen; Lesefehler erzeugen einen inhaltsfreien Warnbefund.
- **Unabhängig vom Manifest:** Die Suche läuft vor allen Manifest-`continue`-Pfaden, damit Konfigurationsreste auch bei fehlendem oder ungültigem Manifest sichtbar bleiben.
- **Eindeutige Reihenfolge:** Ein ordinal sortiertes Wörterbuch dedupliziert logische Pfade. Konfigurationsbefunde erscheinen sortiert vor den übrigen Befunden derselben App; `Check` benötigt keine zentrale Registrierung.
