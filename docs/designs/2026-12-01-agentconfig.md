# Ausführungsnahe Konfiguration im Katalog-Review

## Ziel und Nutzerszenario

- `Test-SafAppCatalog` soll zusätzlich Dateien in `apps/<id>` finden, deren Übernahme in ein Staging- oder Paketverzeichnis Befehle, Freigaben oder Verbindungen ungewollt mitliefern kann.
- Ein Reviewer erhält pro Treffer eine Warnung mit logischem Pfad, beispielsweise `apps/example/.mcp.json`, ohne Dateiinhalte offenzulegen.
- Nutzen: Der bestehende Aufruf `pwsh -NoLogo -File ./scripts/Test-Apps.ps1 -Path ./apps -FailOnWarning` kann solche Reste vor einer Freigabe sichtbar machen und den Lauf bei Bedarf mit Status 1 beenden.
- Bestandsprüfung: Die Katalogfunktion prüft derzeit Manifest, Lock und Metadaten; die geforderten Pfade und Inhalte werden nicht gelesen. Die Erweiterung baut auf dem Katalog-Review aus ROADMAP 0.2 auf, ersetzt aber keinen Roadmap-Punkt und erweitert dessen Erkennungsumfang.

## Abgrenzung

- Nur lesende, offline arbeitende Heuristik; kein Ausführen, Verändern, Verschieben oder Löschen und keine Netzaufrufe.
- `New-PsadtPackage` kopiert heute nicht den gesamten App-Ordner. Die Warnung zeigt ein mögliches Übernahmerisiko, behauptet aber nicht, die Datei befinde sich bereits im Paket.
- Keine Bewertung beliebiger Skripte, keine Vollprüfung von JSONC oder Markdown und keine neue öffentliche Funktion.
- Keine Inhalte, Zeilen, Zugangsdaten, Ausnahmetexte oder absoluten Pfade in Befunden; nur App-ID, relativer Pfad und ein fester Regelgrund.
- Keine Änderung am Paketbau, an Workflow-Dateien oder am Standardverhalten von `-FailOnWarning`.

## Erkennungsregeln

- Rekursiv innerhalb jedes App-Ordners, einschließlich versteckter Einträge. Eine eigene, ebenenweise Verzeichnisdurchsuchung überspringt Reparse Points und Verzeichnislinks; inhaltsabhängige Datei-Links werden nicht gelesen.
- `.mcp.json` und `mcp.json`: jede so benannte Datei allein aufgrund ihres Vorhandenseins warnen, auch bei leerem oder ungültigem Inhalt.
- `.cursor/`: jedes so benannte Verzeichnis genau einmal warnen; der ausgegebene Pfad endet auf `/`. Das Verzeichnis selbst wird danach durchsucht, sofern es kein Link ist.
- `.vscode/settings.json`: nur warnen, wenn eine aktive Zeile nach optionalen Leerzeichen mit einer in Anführungszeichen stehenden Eigenschaft beginnt, deren Name auf `autoApprove` oder `auto-approve` endet, gefolgt von Doppelpunkt und booleschem `true`. Groß-/Kleinschreibung ist irrelevant. Zeilen, die nach optionalen Leerzeichen mit `//` beginnen, bleiben unbeachtet; `false` und `"true"` sind keine Treffer.
- Die Prüfung von `settings.json` ist ausdrücklich eine zeilenbasierte Regex-Heuristik ohne JSONC-Parser. Mehrzeilige Konstrukte und sämtliche Kommentar- oder Stringvarianten werden nicht vollständig interpretiert.
- `AGENTS.md` und `CLAUDE.md`: nur warnen, wenn ein fenced Codeblock mit Sprachangabe `sh`, `bash`, `shell`, `zsh`, `powershell`, `pwsh` oder `cmd` mindestens eine nicht leere, nicht auskommentierte Befehlszeile enthält.
- Markdown-Fences werden zeilenweise ohne vollständigen Markdown-Parser erkannt: bis zu drei Leerzeichen Einrückung, Backtick- oder Tilde-Fence, Sprache als erstes Token der Info-Zeile und Abschluss durch mindestens dieselbe Anzahl desselben Fence-Zeichens. Für Shell- und PowerShell-Blöcke gelten führende `#`-Zeilen als Kommentare, für `cmd` zusätzlich `REM` und `::`.
- Pro logischem Pfad genau ein Befund mit `Severity = 'Warning'` und `Check = 'package-config'`; Pfade werden als `apps/<id>/<relativer-pfad>` mit `/` ausgegeben. Der bisher erweiterbare Befundtyp benötigt keine separate Registrierung des neuen Check-Namens.
- Die Konfigurationsprüfung läuft vor allen Manifest-`continue`-Pfaden und damit unabhängig von Manifestfehlern. Lesefehler an inhaltsabhängigen Kandidaten sowie nicht aufzählbare Verzeichnisse erzeugen ebenfalls einen Warnbefund mit Pfad und brechen den Kataloglauf nicht ab.
- Eine Pfad-Deduplizierung verhindert Doppeltreffer. Treffer werden je App ordinal nach logischem Pfad sortiert und vor den bisherigen Manifestbefunden ausgegeben; gleiche Eingaben erzeugen auf allen unterstützten Systemen dieselbe Reihenfolge.

## Betroffene Dateien und Funktionen

- `tests/Catalog.Tests.ps1`: neue `$TestDrive`-Fixtures und Assertions für Regeln, Ausgabe, Linkbehandlung, Lesefehler und Nebenwirkungsfreiheit.
- `src/SecureAppFactory/Private/SafAppConfig.ps1`: **neu anlegen** mit internen Such- und Textprüffunktionen, keine Exportänderung.
- `src/SecureAppFactory/Public/Test-SafAppCatalog.ps1`: interne Prüfung zu Beginn jeder App-Iteration aufrufen, vor allen `continue`-Pfaden für Manifestfehler.
- `README.md`: kurze Warnungsbeschreibung, `package-config` in der Warning-Zeile und obiger Beispielaufruf; kein neuer Befehl.
- `CHANGELOG.md`: Eintrag unter `Unreleased` mit Warnung, Pfadangabe und rein lesendem Verhalten.
- `docs/designs/DECISIONS.md`: **neu anlegen** mit kurzen Begründungen für enge Textregeln, relative Pfade, Warnung statt Fehler, Deduplizierung und kein Folgen von Verzeichnislinks.
- `scripts/Test-Apps.ps1`, Modulmanifest und Paketbericht bleiben unverändert, da sie vorhandene Befundobjekte bereits übernehmen.

## Schritte

1. Zuerst die neuen Pester-Tests mit kleinen Text-Fixtures schreiben und beobachten, dass sie ohne die Erweiterung gezielt fehlschlagen.
2. Die interne Pfadsuche und die engen Inhaltsregeln implementieren; ausschließlich `-LiteralPath`, Textlesezugriffe und portable .NET-/PowerShell-5.1-Syntax verwenden.
3. Die Befunde über `New-SafCatalogFinding` integrieren, ohne bestehende Checks oder deren Schweregrade zu ändern.
4. Bestehende Tests auf unveränderte Ergebnisse für die mitgelieferten Apps prüfen; anschließend JSON-, Markdown- und Exitcode-Weitergabe testen.
5. README, CHANGELOG und Entscheidungsnotiz knapp ergänzen. Produktivcode und Tests sollen als Richtwert zusammen unter 300 geänderten Codezeilen bleiben; nachvollziehbare Grenzfälle und Plattformtests haben Vorrang vor dieser Richtgröße.
6. Gesamte Offline-Tests sowie statische Prüfungen ausführen und den Diff auf ausschließlich vorgesehene Dateien begrenzen.

## Konkrete Testfälle

1. `.mcp.json` und `mcp.json` liefern jeweils genau eine Warnung mit `package-config` und vollständigem logischem Pfad.
2. Ein verschachteltes `.cursor`-Verzeichnis liefert genau einen Treffer; ein gleichnamiger Präfix wie `.cursor-notes` liefert keinen.
3. `.vscode/settings.json` mit `"autoApprove": true` und Eigenschaften mit Präfix sowie gemischter Groß-/Kleinschreibung und Endung `auto-approve` liefern jeweils eine Warnung.
4. Werte `false` und `"true"`, eine Zeile mit `//`-Kommentar sowie eine Datei ohne passende Eigenschaft liefern keinen Konfigurationsbefund.
5. `AGENTS.md` mit `sh`-Fence und harmlosem `echo example` sowie `CLAUDE.md` mit `pwsh`-Fence liefern jeweils eine Warnung.
6. Reiner Prosatext, ein Fence ohne Befehlszeile, nur kommentierte Befehlszeilen und ein `text`-Fence liefern keinen Befund; andere Markdown-Dateien bleiben unbeachtet.
7. Mehrere Treffer in zwei Apps werden eindeutig ihrer App zugeordnet, nicht dupliziert und ordinal nach Pfad sortiert.
8. Ein ungültiges Manifest erzeugt weiterhin seinen bisherigen Fehler und zusätzlich den Konfigurationsbefund; die Prüfung wird nicht durch `continue` übersprungen.
9. Ein Fixture mit Befehlstext erzeugt keine Markerdatei; Dateiinhalte und Änderungszeitstempel bleiben nach dem Kataloglauf unverändert.
10. `scripts/Test-Apps.ps1` bleibt bei einer reinen neuen Warnung ohne Schalter bei Exit 0, liefert mit `-FailOnWarning` Exit 1 und schreibt identische Pfadangaben in JSON und Markdown.
11. Die mitgelieferten App-Ordner erzeugen weiterhin weder Fehler noch Warnungen.
12. Ein Verzeichnislink auf einen Baum mit Trefferkandidaten wird nicht durchlaufen; ein `.cursor`-Link selbst kann weiterhin genau einen Verzeichnisbefund liefern.
13. Ein Lesefehler an `settings.json`, `AGENTS.md` oder `CLAUDE.md` erzeugt genau einen inhaltsfreien Warnbefund und keinen Abbruch.

## Akzeptanzkriterien

- Alle genannten positiven und negativen Fälle bestehen offline und deterministisch mit Pester 5; Linktests dürfen nur bei fehlender Plattformberechtigung nachvollziehbar übersprungen werden.
- Jeder Treffer ist eine Warnung, nennt App und logischen Pfad und enthält keinen gelesenen Dateiinhalt oder Ausnahmetext.
- Die öffentliche Funktionssignatur und das Befundschema bleiben unverändert; JSON, Markdown, Bericht und Exitverhalten funktionieren ohne Sonderfallcode.
- Die Prüfung schreibt nichts, führt keine gefundenen Inhalte aus und folgt keinen Verzeichnislinks.
- Die Suite läuft unter Windows PowerShell 5.1 sowie pwsh 7.6 und 7.7; der Offline-Demolauf bleibt unverändert erfolgreich.
- README und CHANGELOG beschreiben nur tatsächlich vorhandenes Verhalten; Entscheidungen sind dokumentiert. Die 300-Zeilen-Vorgabe ist ein Richtwert, kein hartes Abnahmekriterium.

## Risiken

- Enge Textregeln können unübliche Formatierungen oder Befehle außerhalb gekennzeichneter Blöcke übersehen; dies wird als bewusste Heuristik dokumentiert.
- Kommentar-, String- oder Fence-Konstruktionen können trotz Negativtests Fehlwarnungen verursachen; Warnung statt Fehler begrenzt die Auswirkung, `-FailOnWarning` bleibt eine bewusste Verschärfung.
- Große oder unlesbare App-Bäume können Laufzeit und Befundzahl erhöhen; keine Linkverfolgung, ein Treffer pro Pfad und lokale Fehlerbehandlung begrenzen dies.
- Plattformabhängige Pfadtrenner und Sortierungen werden durch normalisierte logische Pfade und ordinale Sortierung adressiert.

## Entscheidungen

- `SafAppConfig.ps1` wird als neue private Datei angelegt; das vorhandene Modul lädt sie ohne Manifeständerung. Es gibt keine neue öffentliche Funktion.
- Die Roadmap bleibt unverändert: Die Arbeit erweitert den vorhandenen Katalog-Review und ersetzt keinen geplanten Punkt.
- `package-config` wird als neuer Wert des bereits erweiterbaren `Check`-Felds verwendet; eine zentrale Registrierung ist nicht erforderlich.
- JSONC und Markdown werden bewusst nur mit dokumentierten, zeilenbasierten Textregeln geprüft. Es werden keine Parserabhängigkeiten eingeführt.
- Die Suche durchläuft Verzeichnisse selbst und verwendet keine rekursive `Get-ChildItem`-Suche. Dadurch werden Reparse Points und Verzeichnislinks plattformübergreifend nicht verfolgt; verlinkte Inhaltsdateien werden nicht gelesen.
- Die Konfigurationssuche steht am Anfang jeder App-Iteration. Dadurch bleibt sie auch bei fehlendem oder ungültigem Manifest wirksam, ohne bisherige Fehlerbefunde zu verändern.
- Ein sortiertes Wörterbuch mit ordinalem Schlüsselvergleich dedupliziert logische Pfade und bestimmt ihre Reihenfolge. Die Konfigurationsbefunde stehen vor den übrigen Befunden derselben App.
- Befunde enthalten ausschließlich feste Regelgründe und normalisierte logische Pfade. Lesefehler werden ohne Ausnahmetext als Warnung gemeldet.
- Die 300-Zeilen-Vorgabe bleibt ein Richtwert; erforderliche Link-, Fehler- und Plattformtests werden nicht zugunsten der Zeilenzahl ausgelassen.
