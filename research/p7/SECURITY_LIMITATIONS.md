# P7 – Vertrauensgrenzen und nicht erreichte Garantien

P7 übernimmt alle Aussagen von P6 (unten) und ergänzt:

| Aussage | Stand |
| --- | --- |
| Dateiwirkungen von Terminalbefehlen und ihren Unterprozessen | Kernelseitig in ein Overlay umgeleitet; jede Änderung vom Broker nach Policy entschieden, signiert, über den gepinnten Adapter übernommen. Getestet: Unterprozess schreibt `.git/config` / `sub/.git/hook` → verworfen, Host unverändert. |
| Wirkung nach Ende des Befehls (Hintergrundprozess) | PID-Namespace endet mit dem Befehl; getestet: `(sleep 3; echo late > late.txt) &` erreicht den Host nicht. |
| Netz nur zu freigegebenen Zielen | Netz-Namespace ohne Route, seccomp/Landlock: nur Port 3128 zum Weiterleiter, Guard-Proxy prüft jedes Ziel. Getestet mit lokalem Server: ohne Freigabe kein Treffer, mit Freigabe genau einer, anderer Port 403. Direktverbindungen scheitern. |
| Proxy unterscheidet Inhalte | **NOT ENFORCED.** Erlaubt ist ein Ziel `host:port`, nicht einzelne URLs oder Daten darüber. Ein erlaubtes Ziel kann Daten nach außen tragen. |
| Lesezugriffe einzeln belegt | **NOT ENFORCED.** Sichtbarkeit wird durch Einbinden gesteuert; einzelne Lesezugriffe werden nicht protokolliert. |
| Konkurrierende Änderungen am Projekt während eines Befehls | Erkannt beim Übernehmen (Basis-Hash) → diese Änderung wird verweigert. Nicht atomar über alle Änderungen eines Befehls. |
| Ressourcen | wie P6 plus Grenzen je Befehl: Zeit, Zahl und Größe der übernommenen Änderungen, Budget beim Einsammeln (Einträge/Bytes, auch für Löschungen ganzer Bäume; je gelistetem Ordner schon während des Durchlaufs angerechnet), höchstens 32 gleichzeitige Netzverbindungen. **NOT ENFORCED:** Plattenplatz der Overlay-Schicht *während* eines Befehls (nur je Datei 256 MiB per RLIMIT_FSIZE); keine cgroup-Speicherquote. Ein Befehl kann bis zum Abbruch durch das Zeitlimit Platz im Zustandsordner belegen; er wird danach verworfen. |
| Sichtbarkeit von /etc | Bewusste Laufzeitausnahme: nur eine feste Liste (`testrun.ETC_RUNTIME`: Loader, passwd/group, TLS-Vertrauen, Krypto-Policy, Zeitzone …), nicht das ganze /etc; `/etc/shadow` & Co. sind unsichtbar. Die Policy-Sperre `/etc` gilt für vom Modell angeforderte Ordner. |
| Metadaten (Rechte, erweiterte Attribute) | Werden nie übernommen. Jede Änderung erscheint als ausdrückliche Ablehnung, auch zusammen mit einer Inhaltsänderung (die Datei behält ihre Rechte, nur das Ausführbar-Bit folgt) und an Ordnern. ACLs und Capabilities sind `system.`/`security.`-Attribute und werden ebenfalls nicht übernommen; ihre Änderung wird nicht eigens gemeldet. |
| Nicht auflistbare Ordner | Werden komplett maskiert (fail-closed), statt teilweise sichtbar zu sein. |
| Temporäre Ordner | `/tmp`, `/var/tmp`, `/dev/shm`, `/run` sind weder für `terminal_run` noch als `tests.extra_ro_paths` einbindbar (lebende Sockets anderer Dienste). |

# P6 – Vertrauensgrenzen und nicht erreichte Garantien (übernommen)

**EXPERIMENTAL / NOT PRODUCTION READY.** Schutz gilt für Aktionen, die über den P6-Guard laufen.
Er ist keine Isolation des Hostkontos.

| Aussage | Stand |
| --- | --- |
| Modell erreicht nur die sechs Werkzeuge, keine Shell und kein Netz | Durch Thin/MCP erzwungen. Kein Terminalwerkzeug unter `--gateway p6`. |
| Pfadausbruch über `..`, absolute Pfade, Symlinks, Hardlinks, Mounts | Getestet abgelehnt (FD-Walk mit `O_NOFOLLOW`, nlink=1, gleiches `st_dev`). |
| `.git`-Hooks / Gitkonfiguration ändern | Gesperrt per Policy (`deny`). Git selbst nutzt der Mensch außerhalb des Guards. |
| Freigabe durch das Modell erteilen | Nicht möglich: kein Approval-RPC im MCP-Kanal, Freigaben nur über privaten Operator-FD. Gebunden an Inhaltsversion, einmalig, mit Ablauf. |
| Freigabe-Diff | **Nur Anzeige.** Der Controller liest den aktuellen Inhalt direkt; bindend ist der Hash der Version im Broker. |
| Testcode schreibt ins Projekt, liest `~`, nutzt Netz, erzeugt Namespaces | Kernelseitig verhindert (read-only Bind, kein Home-Mount, Netz-Namespace + Landlock-Netz + seccomp `socket`, seccomp `unshare`/`clone`-Flags). Bei jedem Start per Selbsttest geprüft. |
| Testergebnis ist vertrauenswürdig | **NOT ENFORCED.** Exit-Code und Ausgabe stammen von Projektcode. Er kann Erfolg vortäuschen. |
| Vollständige Beobachtung der Testprozesse | **NOT ENFORCED.** Erfasst werden nur Aktivierung, Exit-Code, Ausgabe-Hash und Timeout. Keine Syscall-Notifications wie in P4. |
| Landlock-Regelinhalt kernelbelegt | **NOT ENFORCED.** Erfolgreicher Bootstrap und Negativ-Selbsttest, aber kein vom Kernel exportierter Regelsatz. |
| Andere Hostprozesse ändern das Projekt gleichzeitig | **Nicht abgedeckt.** Die Versionsbindung erkennt Änderungen zwischen Anfrage und Freigabe. Gleichzeitige Änderungen während eines Schreibvorgangs sind nicht ausgeschlossen. |
| Inhalt geschriebener Dateien ist harmlos | **Nicht prüfbar.** Freies Schreiben heißt: Code, den ein Mensch später ausführt (z. B. `python app.py`), kann bösartig sein. Vor dem Ausführen außerhalb der Sandbox den Diff prüfen (`git diff`). |
| Rückgängig machen | **Kein Rollback.** Git ist das Sicherheitsnetz. Belege enthalten nur Hashes, keine alten Inhalte. |
| Executor/Collector kompromittiert, Hostangreifer ersetzt Log + Pin + Anker | **NOT ENFORCED** (wie P4). Selbe Benutzeridentität, keine WORM-Ablage, kein TPM. |
| Ressourcen | rlimits (CPU, 4 GiB AS, 256 MiB Dateien, 512 Prozesse je Namespace, 1024 FDs), 256 MiB tmpfs, Timeout. Keine cgroup-Quote für RAM über alle Prozesse. |
| Plattform | Nur Linux x86_64 mit Landlock ≥ 4, unprivilegierten User-Namespaces und bubblewrap. Fehlt etwas, startet der Guard nicht (kein Ersatzpfad). |

Auditlogs speichern Pfade, Entscheidungen, Hashes, Testbefehle und Ausgabe-Hashes, aber keine Dateiinhalte.
Pfade und Fehlermeldungen können trotzdem sensibel sein.
