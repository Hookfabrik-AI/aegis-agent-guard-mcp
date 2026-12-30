# Windows mit WSL2

Der Windows-Client startet den Guard über wsl.exe. Projekt, Guard und Regeln liegen im Linux-Dateisystem. Der Server bearbeitet keine Windows-Projekte auf C: und bietet keine native Windows-Sandbox. Die PowerShell-Konfiguration wurde unter Linux geprüft. Der Test auf einem echten Windows-Rechner steht aus.

1. In PowerShell mit `wsl.exe --list --verbose` prüfen, ob Debian unter Version 2 läuft. Bei Bedarf [WSL installieren](https://learn.microsoft.com/en-us/windows/wsl/basic-commands). Ziel ist Debian 13 auf x64 mit einem normalen Linux-Benutzer und Standard-WSL2-Kernel.
2. In Debian das Quellarchiv unter dem [Linux-Home](https://learn.microsoft.com/en-us/windows/wsl/filesystems) entpacken. Den enthaltenen Ordner in aegis-agent-guard-mcp umbenennen, falls nötig. Einmalig in Debian vorbereiten.

```sh
sudo apt update
sudo apt install python3 build-essential cargo rustc libssl-dev
cd ~/aegis-agent-guard-mcp
mkdir -p ~/aegis-demo
sh aegis init ~/aegis-policy.json
sh build.sh --files-only
sh aegis doctor --files-only --root ~/aegis-demo --policy ~/aegis-policy.json
whoami
```

3. In PowerShell im entpackten Windows-Ordner mit Start-Aegis.ps1 den Namen demo durch die Ausgabe von whoami ersetzen. Die Pfade beziehen sich auf Debian. Den Distro-Namen gegebenenfalls anpassen.

```powershell
$options = @{
    Distro = 'Debian'
    GuardPath = '/home/demo/aegis-agent-guard-mcp'
    Project = '/home/demo/aegis-demo'
    Policy = '/home/demo/aegis-policy.json'
    FilesOnly = $true
}
.\Start-Aegis.ps1 @options -Action Doctor
.\Start-Aegis.ps1 @options -Action Config
```

4. Die erzeugte JSON-Konfiguration in die MCP-Einstellungen übernehmen und den Client neu verbinden. Die Konfiguration ruft wsl.exe direkt auf. Zur Kontrolle project_list mit dem Pfad . anfordern. Im Dateimodus dürfen tests_run und terminal_run nicht angeboten werden.

Für Rückfragen in Debian zenity installieren, [WSLg](https://learn.microsoft.com/en-us/windows/wsl/tutorials/gui-apps) prüfen und Config mit -Dialog aufrufen. Doctor prüft die Installation von Zenity, öffnet aber keinen Dialog. Ohne funktionierende Anzeige werden Anfragen abgelehnt.

Optional für den Vollmodus in Debian bubblewrap und linux-libc-dev installieren. In PowerShell `$options.FilesOnly = $false` setzen, dann jeweils mit denselben Optionen -Action Build, -Action Doctor und erst nach Erfolg -Action Config ausführen. Fehlt Kernel-Unterstützung, den Dateimodus beibehalten. Keine Schutzmechanismen ausschalten.

Test für die reine Konfiguration ohne WSL mit `./Test-Config.ps1`. Build und Doctor reichen den Exitcode von wsl.exe weiter. Config erzeugt nur Text und ändert keine Client-Einstellungen.
