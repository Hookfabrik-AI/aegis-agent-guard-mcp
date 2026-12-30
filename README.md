# AEGIS Agent Guard MCP

**0.1.0-alpha.1 · Linux x86_64 · [Windows via WSL2](windows/README.md) (experimentell) · Apache-2.0**

Ein lokaler MCP-Server für ein Projekt pro Sitzung. Du bestimmst, welche Dateien ein Agent lesen und ändern darf. Im Vollmodus kommen isolierte Tests und Terminalbefehle hinzu. Thin wird nicht benötigt.

**Vor dem Start** [Schutzgrenzen lesen](SECURITY.md), ein Testprojekt verwenden und parallele Shell-, Datei- und Desktop-Werkzeuge des Agenten abschalten. AEGIS kontrolliert ausschließlich Aufrufe über diesen Server. Änderungen wirken im echten Projekt.

## Linux

Als normaler Benutzer mit System-Python 3.13 oder neuer in /usr/bin, Rust/Cargo ab 1.85, C-Compiler und OpenSSL 3 samt Entwicklungsdateien. Für Debian 13 sind die Paketnamen in der [Windows-Anleitung](windows/README.md) aufgeführt. Archiv im Linux-Home entpacken. Im entpackten Ordner ausführen.

```sh
sh build.sh --files-only
mkdir -p "$HOME/aegis-demo"
sh aegis init "$HOME/aegis-policy.json"
sh aegis doctor --files-only --root "$HOME/aegis-demo" --policy "$HOME/aegis-policy.json"
```

Der Doctor startet eine Sitzung, handelt MCP aus, listet Werkzeuge und prüft das signierte Abschlussprotokoll. Ein zweites init überschreibt keine vorhandene Datei. Projekt in einem sichtbaren Ordner unter dem eigenen Home anlegen. Guard, Regeln und Protokollordner getrennt vom Projekt halten.

Im MCP-Client die Beispielpfade durch **absolute** Pfade ersetzen.

```json
{
  "mcpServers": {
    "aegis": {
      "command": "/bin/sh",
      "args": ["/home/demo/aegis-agent-guard-mcp/aegis", "serve", "--files-only",
               "--root", "/home/demo/aegis-demo", "--policy", "/home/demo/aegis-policy.json"]
    }
  }
}
```

Für lokale Rückfragen `--dialog` als weiteres Argument hinzufügen. Zenity zeigt den Vorgang einmalig an. Ohne Dialog, bei Abbruch, fehlender Anzeige oder Zeitüberschreitung verweigert AEGIS die Freigabe. Der Client kann keine Freigabe erteilen.

## Regeln

`sh aegis init DATEI --profile balanced` erzeugt die vollständige JSON-Datei. Änderungen greifen nach einem Neustart. Unbekannte Felder führen zum Abbruch.

| Profil | Verhalten |
| --- | --- |
| balanced | Normale Projektarbeit ohne Rückfragen. Geschützte Änderungen, sensible Lesezugriffe und Löschungen brauchen Zustimmung. Netzwerk standardmäßig gesperrt. |
| readonly | Nur project_list und project_read. |
| review | Schreibzugriffe und Terminalstarts mit Zustimmung. Die Vorlage deaktiviert Tests. |

* `deny` sperrt Pfade, `read_only` verhindert Änderungen. `ask_read` schützt Lesen und Schreiben, `ask_write` das Schreiben. Beispiel für eine Liste ist `["kunden/**", "**/*.private"]`. Relative POSIX-Muster verwenden, für ganze Ordner immer `/**` anhängen. Die eingebauten Regeln für .git, Schlüssel, .env, CI und weitere Dateien stehen in [policy.py](research/p7/policy.py).
* `terminal` und `delete` akzeptieren allow, ask oder deny. `tests` ist ein Boolean. `approval_seconds` liegt zwischen 10 und 3600.
* `network.default` ist deny oder ask. `network.allow` und `network.deny` enthalten Host-Port-Muster wie `["docs.example.org:443"]`. Sperren haben Vorrang. Freigaben gelten für das Ziel und können Datenübertragung erlauben.

Eine erste Entscheidung simulieren, ohne das Werkzeug auszuführen oder eine Datei anzulegen.

```sh
sh aegis check --root "$HOME/aegis-demo" --policy "$HOME/aegis-policy.json" project_create '{"path":"hello.txt","content":"Hallo"}'
```

## Vollmodus

Erfordert zusätzlich bubblewrap mit Overlay-Unterstützung, Linux-Header ab 6.12, unprivilegierte User-Namespaces, OverlayFS, seccomp und Landlock ABI ab 4. Im Guard-Ordner ausführen.

```sh
sh build.sh
sh aegis doctor --root "$HOME/aegis-demo" --policy "$HOME/aegis-policy.json"
python3 -B -m unittest discover -s research/p7/tests
```

Nach erfolgreichem Doctor im Client `--files-only` entfernen. Der Server prüft die Isolation bei jedem vollständigen Start. Bei Fehlern gibt es keinen automatischen Wechsel. Im Dateimodus bleiben Terminal und Tests gesperrt. Die erste Prüfung eines Befehls kann dessen spätere Dateiänderungen nicht vorhersagen.

Protokolle liegen unter `~/.local/state/aegis-agent-guard/`. Nach regulärem Sitzungsende mit `sh aegis verify PFAD_ZUR_JSONL` prüfen. Den zugehörigen Ordner mit Endung .operator aufbewahren.

## English quick start

Extract under your Linux home directory, away from the project. Follow the Linux commands above as a regular user. Start with a disposable project and the files-only configuration. Add `--dialog` for one-time Zenity prompts. Pending approvals are denied by default. Use `--profile readonly` during init for browsing only. Disable independent client tools and read [security limitations](SECURITY.md). Windows clients can use [WSL2](windows/README.md). No native Windows sandbox or independent audit is claimed.
