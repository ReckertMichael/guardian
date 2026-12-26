# Wächter

**Kurzbeschreibung:** Wächter ist eine Sicherheitsprüfung mit grafischer Oberfläche für Linux-Systeme auf Basis von Arch (CachyOS, Garuda, EndeavourOS) und Debian (Ubuntu, Mint, Parrot). Das Programm bündelt bewährte Werkzeuge (ClamAV, rkhunter, unhide, AppArmor, arch-audit oder debsecan, Lynis) mit eigenen Prüfungen für fremde Pakete, Autostart, Firewall und Netzwerk. Aus dem Protokoll von OpenSnitch wertet es aus, welches Programm mit wem spricht, und zeigt die Verbindungen auf einer Weltkarte. Die Ergebnisse sind nach Dringlichkeit sortiert und auf Deutsch oder Englisch erklärt. Auf Wunsch wertet ein lokales Sprachmodell in LM Studio oder Ollama den Bericht aus. Automatisch gelöscht oder umkonfiguriert wird nichts.

**Voraussetzung für die KI-Funktionen:** LM Studio oder Ollama muss installiert sein, mit mindestens einem heruntergeladenen Sprachmodell. Läuft der lokale Server nicht, startet Wächter ihn selbst. Alle anderen Prüfungen funktionieren auch ohne KI.

| | |
|---|---|
| Version | 2.1 |
| Programm | eine Datei, `waechter.py` |
| Programmiersprache | Python 3 mit PySide6 oder PyQt6 (Qt 6) |
| Oberfläche | Deutsch und Englisch, hell und dunkel |
| System | Arch und Debian mit ihren Ablegern |
| Lizenz | GPL-3.0 |

## Inhalt

1. [Schnellstart](#schnellstart)
2. [Bedienung](#bedienung)
3. [Die Prüfungen](#die-prüfungen)
4. [KI-Anbindung](#ki-anbindung)
5. [Technischer Aufbau](#technischer-aufbau)
6. [Sicherheitskonzept](#sicherheitskonzept)
7. [Dateien und Netzwerkverbindungen](#dateien-und-netzwerkverbindungen)
8. [Fehlerbehebung](#fehlerbehebung)
9. [Grenzen](#grenzen)
10. [Erweitern](#erweitern)
11. [Versionen](#versionen)
12. [Lizenz](#lizenz)

## Schnellstart

```bash
python3 waechter.py
```

Als normaler Benutzer starten, nicht mit `sudo`. Das Passwort fragt das Programm bei Bedarf selbst ab.

- Fehlt die Qt-Bibliothek für Python, installiert das Programm sie beim ersten Start über die Paketverwaltung.
- Fehlen Prüfprogramme, listet es sie vor der Prüfung auf und bietet die Installation an.

Danach fest installieren, entweder mit dem Knopf „Fest installieren“ oder im Terminal:

```bash
sudo python3 waechter.py --installieren
```

Ab dann startet das Programm über das Menü oder mit `waechter`. Eine neue Version wird genauso installiert und ersetzt die alte.

### Befehle

| Aufruf | Wirkung |
|---|---|
| `waechter` | Oberfläche starten |
| `waechter --version` | Version anzeigen |
| `sudo waechter --entfernen` | Programm entfernen, Berichte und Quarantäne bleiben erhalten |

### Voraussetzungen

| Wofür | Arch | Debian |
|---|---|---|
| Oberfläche | `pyside6` | `python3-pyside6.qtwidgets` ab Debian 13, sonst `python3-pyqt6` |
| Passwortabfrage | `polkit` | `pkexec` |
| Polkit-Agent des Desktops | zum Beispiel `xfce-polkit` | meist schon vorhanden, sonst `mate-polkit` |
| Virenscan | `clamav` | `clamav`, `clamav-daemon` |
| Rootkits | `rkhunter`, `unhide`, `rk-expose` | `rkhunter`, `unhide` |
| AppArmor | `apparmor` | `apparmor` |
| Paketdateien | `pacutils` (`paccheck`) | `dpkg`, schon vorhanden |
| Schwachstellen und Updates | `arch-audit`, `pacman-contrib` | `debsecan`, `apt` |
| Härtung | `lynis` | `lynis` |
| IP-Verkehrsanalyse, freiwillig | `opensnitch` | `opensnitch` ab Version 1.6 (Debian 13) |

Dazu kommt für CVE-Abgleich und KI-Auswertung, für alles andere nicht nötig:

| | |
|---|---|
| LM Studio oder Ollama | mit mindestens einem Sprachmodell |

Alle Prüfprogramme bezieht Wächter aus den eingerichteten Paketquellen, bewusst nichts aus dem AUR. Unter Debian lässt er empfohlene Zusatzpakete weg, sonst brächte rkhunter einen Mailserver mit.

## Bedienung

- **„Alles prüfen“** startet alle Prüfungen nacheinander und danach die KI-Auswertung. Lynis läuft dabei nicht mit.
- **Links steht jede Prüfung mit zwei Knöpfen:** Der Name zeigt ihre Befunde, „Start“ führt nur sie aus. Mehrere Starts landen in einer Warteschlange.
- **Rechtsklick auf eine Prüfung** nimmt sie von „Alles prüfen“ aus oder zeigt ihr Protokoll.
- **Oben** stehen der Umfang des Virenscans, die Ordnerauswahl, helle oder dunkle Ansicht und die Sprache.

Der Punkt oben blinkt gelb, solange geprüft wird. Danach zeigt er das Gesamturteil.

### Menü

| Menü | Inhalt |
|---|---|
| Datei | Bericht speichern, Berichte und Protokolle öffnen, Quarantäne, Beenden |
| Bearbeiten | Befunde oder Bericht kopieren, suchen, bekannte Befunde verwalten, Ordner für den Virenscan |
| Prüfung | alle oder einzelne Prüfungen starten, einzelnen Ordner prüfen, Prüfungen überspringen, laufende Prüfung stoppen |
| KI | LM Studio und Ollama starten oder beenden, Bericht auswerten, AppImage wählen |
| Extras | fehlende Software installieren, OpenSnitch einrichten, Standortdaten laden, Wächter fest installieren |
| Ansicht | Tabs, helle oder dunkle Ansicht, Sprache |
| Hilfe | Anleitung, Fehlerbehebung, Lizenz, Über Wächter |

| Taste | Wirkung |
|---|---|
| F5 | Alles prüfen |
| Esc | laufende Prüfung stoppen, mit Rückfrage |
| Strg+F | in Befunden oder Protokoll suchen |
| Strg+Umschalt+C | angezeigte Befunde kopieren |
| Strg+S | Bericht speichern |
| Strg+1 bis Strg+4 | Tab wechseln |
| F1 | Anleitung |
| Strg+Q | Beenden |

### Gespeicherte Ergebnisse

Nach dem Start zeigt Wächter die letzten Ergebnisse mit ihrem Alter. Sie bleiben stehen, bis die Prüfung neu gelaufen ist. Bricht ein Lauf ab oder fehlt das Passwort, gelten weiter die alten Daten. Sind Ergebnisse älter als eine Woche oder fehlen welche, lautet das Gesamturteil nie „Keine Auffälligkeiten“.

### Stufen

| Farbe | Stufe | Bedeutung |
|---|---|---|
| Rot | Dringend | Ernster Befund |
| Gelb | Ansehen | Auffällig, kann harmlos sein |
| Violett | Unvollständig | Die Prüfung konnte nicht oder nicht ganz laufen |
| Blau | Hinweis | Zur Kenntnis |
| Grün | In Ordnung | Nichts gefunden |

### Mit Befunden arbeiten

- **Als bekannt markieren:** Der Befund zählt nicht mehr mit. Ändert sich der Inhalt, etwa bei einer Dienstdatei, meldet er sich wieder. Markierungen aus älteren Versionen gelten weiter. Unter „Bearbeiten“ stehen sie alle in einer Liste.
- **In Quarantäne:** Für Virenfunde aus dem Benutzer-Scan. Die Datei verliert alle Rechte und lässt sich später wiederherstellen oder löschen. Dateien von Mailprogrammen und Browsern verschiebt das Programm nicht, weil eine Postfachdatei oft alle Mails eines Ordners enthält.
- **Einzelnen Ordner prüfen:** Sofortiger Virenscan, zum Beispiel für einen USB-Stick.
- **Berichte öffnen:** Jeder Lauf wird als Textdatei gespeichert.

## Die Prüfungen

| Prüfung | Rechte | Läuft bei „Alles prüfen“ |
|---|---|---|
| Virenscan | Benutzer und Root | ja |
| Rootkits | Root | ja |
| AppArmor | Root | ja |
| Paketdateien | Root | ja |
| AUR-Pakete (Arch) oder Fremde Pakete (Debian) | Benutzer | ja |
| Autostart & Prozesse | Benutzer und Root | ja |
| Firewall | Root | ja |
| Netzwerk & Zugänge | Root | ja |
| Updates & Lücken | Benutzer | ja |
| CVE-Abgleich (KI), nur Arch | Benutzer | ja |
| IP-Verkehrsanalyse | Root und Benutzer | ja |
| Härtung (Lynis) | Root | nein, eigener Tab |

### Virenscan

Aktualisiert die Signaturen mit `freshclam` und prüft dann mit einem eigenen `clamd`, der nur für diesen Scan läuft. Er nutzt 80 % der Kerne bei niedriger Priorität und lässt den Systemdienst `clamav-daemon` in Ruhe. Startet er nicht, übernimmt `clamscan` mit einem Kern. Unter Debian sperrt ein AppArmor-Profil `clamd` ein, dort bekommt er die Dateien von Wächter durch eine Leitung. Läuft der Dienst `clamav-freshclam`, wird er für das Update kurz angehalten und danach wieder gestartet. Signaturen, die älter als sieben Tage sind, werden gemeldet.

| Umfang | Ordner |
|---|---|
| Schnell | Downloads, Schreibtisch, eigene Programme und Autostart, AUR-Cache, `/tmp`, `/var/tmp`, `/dev/shm`, `/etc`, `/root`, Cron, `/usr/local`, `/srv`, `/var/www` |
| Empfohlen (Voreinstellung) | wie Schnell, dazu Dokumente, Thunderbird, Browserprofile, Nextcloud und Syncthing, Wine, eingehängte externe Datenträger, `/opt` |
| Gründlich | ganzer Benutzerordner, Cloud-Ordner, externe Datenträger, alle Systemordner aus „Empfohlen“, dazu `/usr` und `/boot` |
| Eigene Auswahl | frei zusammengestellt, auch mit eigenen Ordnern |

- Dateien über 200 MB überspringt der Scan, aus einer Datei werden höchstens 400 MB ausgewertet.
- `/proc`, `/sys`, Snapshots (`.snapshots`), die ClamAV-Datenbank und die eigene Quarantäne sind ausgenommen.
- Unterordner eines bereits gewählten Ordners werden nicht doppelt geprüft.
- **Ordner abwählen:** Unter „Ordner …“ den Eintrag „Ganzer Benutzerordner“ aufklappen und Häkchen entfernen, zum Beispiel bei „Bilder“. Das gilt für jeden Umfang, nur „Einzelnen Ordner prüfen“ prüft immer alles. Neue Ordner werden automatisch mitgeprüft. Im Ergebnis steht, was ausgelassen wurde.

### Rootkits

- **rkhunter** ohne die Prüfgruppen, die nach jedem Update Fehlalarme auslösen. Den Vergleich der Programmdateien übernimmt die Prüfung „Paketdateien“ zuverlässiger.
- **unhide** und unter Arch **rk-expose** suchen versteckte Prozesse. Ein Treffer zählt erst, wenn er in zwei Läufen hintereinander auftaucht.
- **eBPF-Spuren:** Sucht unter `/sys/fs/bpf` nach den Tabellen `hidden_pids`, `hidden_names` und `hidden_inodes`, die das Rootkit der AUR-Angriffswelle vom Juni 2026 anlegt.

### AppArmor

Prüft Kernel-Unterstützung, aktive Sicherheitsmodule, den Dienst, die geladenen Profile und Netzwerkdienste ohne Profil. Ist AppArmor aus, zeigt das Programm den passenden `lsm=`-Parameter und die Anleitung für den gefundenen Bootloader (Limine, systemd-boot, GRUB, rEFInd). Den Bootloader ändert es nicht. Den Dienst `apparmor.service` kann ein Knopf einschalten.

### Paketdateien

Vergleicht mit `paccheck` (Arch) oder `dpkg --verify` (Debian) die Prüfsummen aller installierten Dateien. Veränderte Programme, Bibliotheken und Kernelmodule sind rot, veränderte Skripte und sonstige Dateien gelb. Verweise auf Dateien aus anderen Paketen und bekannte, vom System erzeugte Dateien sind nur ein Hinweis. Konfigurationsdateien werden nicht verglichen.

### AUR-Pakete

- Sucht in den Caches von npm, Bun, yay und paru nach den Schadpaketen `atomic-lockfile`, `js-digest` und `lockfile-js`.
- Listet Fremdpakete (`pacman -Qm`) und installierte Pakete aus Chaotic-AUR.
- Durchsucht deren Installationsskripte nach Downloads und verdächtigen Befehlen.
- Meldet AUR-Pakete, die zwischen dem 9. und 20. Juni 2026 installiert oder aktualisiert wurden.
- Fragt das AUR nach Betreuern und meldet Wechsel seit dem letzten Lauf, verwaiste und verschwundene Pakete.

### Fremde Pakete (Debian)

- Listet Pakete aus fremden Paketquellen, geordnet nach Anbieter, und Pakete, die in keiner Quelle stehen.
- Durchsucht deren Installationsskripte nach Downloads und verdächtigen Befehlen.
- Meldet Paketquellen, bei denen die Prüfung der Unterschrift abgeschaltet ist.
- Meldet fremde Schlüssel, die für alle Paketquellen gelten.

### Autostart & Prozesse

- **Benutzer:** systemd-Dienste, Autostart-Einträge, auffällige Zeilen in Shell-Dateien, überdeckte Programme wie ein eigenes `sudo`, Cron und erlaubte SSH-Schlüssel.
- **System:** `/etc/ld.so.preload`, Dienste, Cron-Aufträge, Hooks von pacman oder Skripte von apt, dpkg und Kernel, Anmeldeskripte, Udev- und Sudo-Regeln ohne zugehöriges Paket, SUID/SGID-Programme, geladene Kernelmodule ohne Datei oder Paket, Prozesse aus flüchtigen Ordnern.

### Firewall

Wertet `ufw` und `firewalld` aus: Grundeinstellung, Start beim Hochfahren, IPv6, heikle Freigaben für alle Adressen, unbenutzte Freigaben und Ports, die Docker an der Firewall vorbei öffnet. Zu jedem Problem gibt es einen Vorschlag mit Befehl. Ausgeführt wird er nicht. Bei selbst geschriebenen nftables- oder iptables-Regeln erkennt das Programm nur, dass gefiltert wird.

### Netzwerk & Zugänge

Listet alle Programme, die von außen ansprechbar sind, und zeigt je Port, ob die Firewall ihn sperrt. Prüft außerdem erreichbare KI-Server, die SSH-Konfiguration, zusätzliche Konten mit Root-Rechten und Konten ohne Passwort.

### Updates & Lücken

Zeigt offene Updates mit den heiklen zuerst, bekannte Lücken und nicht abgeglichene Konfigurationsdateien.

| | Arch | Debian |
|---|---|---|
| Updates | `checkupdates` | `apt` mit eigenen Paketlisten in `~/.cache/waechter`, ohne Root und ohne Änderung am System |
| Lücken | `arch-audit` | `debsecan`, unter Ubuntu nur fehlende Sicherheitsupdates |
| Letztes Update | gelb ab 15 Tagen | gelb ab 31 Tagen, falls Updates warten |
| Zusätzlich | | eigener Befund für Sicherheitsupdates, Hinweis auf automatische Updates |

### CVE-Abgleich (KI), nur Arch

`arch-audit` meldet auch Lücken, die längst behoben sind. Diese Prüfung sortiert sie:

1. `arch-audit -c` liefert Pakete und CVE-Nummern. Nennt es selbst ein Update, gilt die Lücke als offen, das Modell wird nicht gefragt.
2. Der Datensatz jeder CVE kommt von cve.org. Versionsangaben von Red Hat, Siemens und ähnlichen Herstellern werden entfernt.
3. Das lokale Modell liest die korrigierte Version heraus.
4. Das Programm prüft, ob diese Version wirklich als Korrektur im Datensatz steht.
5. `vercmp` vergleicht sie mit der installierten Version. Das Ergebnis lautet offen, vermutlich behoben oder unklar.

Unter Debian gibt es diese Prüfung nicht. Debian baut Korrekturen in alte Versionen ein, der Vergleich mit den Nummern aus cve.org wäre dort irreführend. Der Sicherheitstracker, den `debsecan` abfragt, berücksichtigt das schon.

### IP-Verkehrsanalyse

Braucht OpenSnitch, eine Firewall für ausgehende Verbindungen. Der Knopf „OpenSnitch einrichten“ installiert es bei Bedarf, schaltet in `/etc/opensnitchd/default-config.json` das Protokoll ein und startet den Dienst. Die alte Einstellung bleibt als `default-config.json.vor-waechter` liegen. Die Oberfläche von OpenSnitch muss dafür nicht laufen. Nötig ist mindestens Version 1.6, ältere schreiben kein Protokoll. Debian 12 und Ubuntu 24.04 liefern noch 1.5.

**So wird bewertet:**

| Bewertung | Karte | Regel |
|---|---|---|
| Schädlich | rot, dick | Die Adresse steht auf der Sperrliste Feodo Tracker (Steuerserver von Schadsoftware) |
| Verdächtig | orange, gestrichelt | siehe unten |
| Unauffällig | grün | keine Regel trifft zu |

Als verdächtig gelten:

- Ziele in Netzen der Liste Spamhaus DROP
- Programme in `/tmp`, `/var/tmp`, `/dev/shm` oder `~/.cache` sowie Programme in Systemordnern ohne zugehöriges Paket
- ein fester Takt zu einer Adresse ohne Namen, wenn das Programm ein Skript ist oder zu keinem Paket gehört
- ein fester Takt bei Skripten und Kommandozeilenprogrammen
- Anschlüsse, die Hintertüren und Kryptoschürfer oft benutzen, bei Skripten und Programmen ohne Paket
- neue Ziele von Skripten und Programmen wie `curl`, sobald sieben Tage Daten vorliegen

Die Regeln sind fest. Was der Rechner sonst tut, kann einen Treffer nicht abschwächen. Das Land eines Ziels allein ist nie ein Verdacht. Verbindungen im Heimnetz sind ausgeblendet.

**Weltkarte:** Jede Verbindung ist eine eigene Linie bis zur Stadt. Dienste mit weltweit verteilten Servern (Cloudflare, Fastly, Akamai, Quad9 und andere) erhalten ein Fähnchen in der Mitte des Landes, in dem der Betreiber sitzt. Mausrad vergrößert, Ziehen verschiebt, ein Klick auf eine Linie wählt die Zeile in der Tabelle und umgekehrt. Dein eigener Standort stammt aus der Zeitzone.

Die Standortdaten von DB-IP lädt Wächter einmal auf Knopfdruck. Danach findet jede Zuordnung nur auf deinem Rechner statt.

### Härtung (Lynis)

Führt `lynis audit system` aus und zeigt im eigenen Tab den Härtungsindex mit früheren Werten sowie alle Vorschläge. Jeder Vorschlag ist für einen Desktop bewertet: unbedenklich, Vorsicht, nicht auf dem Desktop oder nicht bewertet. Lynis prüft nur, und das Ergebnis zählt nicht zum Gesamturteil. Manche Vorschläge schaden: `kernel.modules_disabled=1` kann den NVIDIA-Treiber, VirtualBox und USB-Geräte lahmlegen.

## KI-Anbindung

Wächter nutzt LM Studio oder Ollama. Beides wird im Tab „KI-Auswertung“ eingestellt.

### Server

1. Läuft schon einer der beiden Server mit einem Modell, nimmt Wächter ihn.
2. Sonst startet er zuerst den eingestellten, danach den anderen. Voreingestellt ist LM Studio.
3. Was Wächter selbst gestartet hat, beendet er danach wieder. Das lässt sich abschalten.

| Server | So wird er gestartet |
|---|---|
| LM Studio | `~/.lmstudio/bin/lms server start`, sonst über das eingetragene AppImage |
| Ollama | `systemctl start ollama` (mit Passwort), ohne Dienst `ollama serve` |

### Modell und Kontext

„Automatisch wählen“ versucht höchstens drei Modelle: zuerst bereits geladene, dann Gemma und gpt-oss, dann die übrigen. Ein fest gewähltes Modell wird nicht ersetzt. Die eingestellte Kontextlänge gilt, wenn Wächter das Modell selbst lädt. Empfohlen sind mindestens 16384 Token.

### Auswertung des Berichts

Der Bericht geht mit diesem Auftrag an das Modell:

> Bitte werte diesen Bericht aus und erstelle eine detaillierte Anleitung für das weitere Vorgehen.

- Die Antwort erscheint fortlaufend, in der eingestellten Sprache, und wird neben dem Bericht gespeichert.
- Der Bericht wird an den Kontext des Modells angepasst, Wichtiges zuerst. Kürzungen werden angezeigt.
- Feste Regeln verbieten dem Modell unter anderem erfundene Befunde, Teil-Upgrades und das Abschalten von Schutzfunktionen.
- Der Bericht ist für das Modell als reine Datenmenge markiert, weil darin fremde Dateinamen und Inhalte stehen.
- Bekannte riskante Befehle in der Antwort, etwa `rm -rf`, `pacman -Sy PAKET` oder `ufw disable`, erscheinen in einem Warnkasten.

Jeden vorgeschlagenen Befehl erst verstehen, dann ausführen.

### Umgebungsvariablen

| Variable | Vorgabe | Bedeutung |
|---|---|---|
| `WAECHTER_LM` | `http://127.0.0.1:1234` | Adresse von LM Studio |
| `WAECHTER_OLLAMA` | `http://127.0.0.1:11434` | Adresse von Ollama |

Zeigt eine Adresse auf einen anderen Rechner, verlässt der Bericht deinen Rechner.

## Technischer Aufbau

Drei Prozesse, ein Programm:

```
Oberfläche (Benutzer, PySide6 oder PyQt6)
 ├── Benutzer-Helfer   waechter.py --helfer-user
 └── Root-Helfer       pkexec … waechter.py --helfer-root
```

- Die Oberfläche hält alle Aufträge in einer Warteschlange und führt sie nacheinander aus.
- Beide Helfer nutzen denselben Code, kennen aber getrennte Auftragslisten (`USER_AUFTRAEGE`, `ROOT_AUFTRAEGE`).
- Der Root-Helfer bleibt nach dem letzten Auftrag noch fünf Minuten bereit, damit nicht jeder Start nach dem Passwort fragt.
- Die Helfer laufen mit niedriger Priorität (`nice 10`).

### Protokoll

Oberfläche und Helfer tauschen über Standardein- und -ausgabe je eine JSON-Zeile aus.

An den Helfer:

| Nachricht | Bedeutung |
|---|---|
| `{"cmd": "<auftrag>", …}` | Auftrag starten |
| `{"cmd": "abbruch"}` | laufenden Auftrag abbrechen |

Vom Helfer:

| Feld `e` | Inhalt |
|---|---|
| `bereit` | Helfer nimmt Aufträge an |
| `status` | Text für die Statuszeile |
| `log` | Zeile für das Protokoll |
| `fund` | Befund mit `stufe`, `titel`, `text`, `ident` |
| `daten` | gelesene Verbindungen, vom Root- an den Benutzer-Helfer |
| `lynis` | Index und Vorschläge |
| `ki`, `ki_info`, `ki_server` | Textstück der KI-Antwort, Angaben zum Modell, gestarteter Server |
| `ende` | `ergebnis`: `ok`, `fehler`, `abbruch` oder `root` (braucht vorher einen Root-Auftrag) |

Beim Abbruch beendet der Helfer die ganze Prozessgruppe des laufenden Programms, erst mit SIGTERM, dann mit SIGKILL. Schließt sich die Oberfläche, beenden sich auch die Helfer. Nur eine laufende Paketinstallation wird nie abgeschossen, der Helfer wartet ihr Ende ab.

### Sprache

Im Code steht die deutsche Fassung in `T("…")`, die englische in der Tabelle `EN` am Ende der Datei. Texte werden als Vorlage mit Werten übertragen und gespeichert. Deshalb wechseln auch alte Befunde die Sprache mit.

### Distribution

Beim Start liest Wächter `/etc/os-release`. Was nur für eine Distribution gilt, steht in den Klassen `Arch` und `Debian`: Paketnamen, Installation, Prüfsummen, Updates, Lücken, Versionsvergleich. Ableger erkennt Wächter an `ID` und `ID_LIKE`. Auf anderen Distributionen startet die Oberfläche, aber keine Prüfung. Eine weitere Distribution braucht eine Klasse mit denselben Funktionen und einen Eintrag in `SYSTEME`.

### Kennung von Befunden

Jeder Befund erhält einen SHA-256-Wert aus Prüfung, deutschem Titel ohne Zahlen und einem inhaltlichen Merkmal. Bei Dateien gehört die Prüfsumme des Inhalts dazu. Darauf beruht „Als bekannt markieren“, unabhängig von der eingestellten Sprache.

## Sicherheitskonzept

- **Getrennte Rechte:** Die Oberfläche verweigert den Start als Root. Dateien des Benutzers prüft ClamAV ohne Root-Rechte.
- **Kleine Angriffsfläche:** Der Root-Helfer nimmt nur feste Auftragsnamen an. Ordner und Pakete gibt es für ihn nur als Schlüssel aus eingebauten Listen, nie als freien Pfad oder Befehl.
- **Feste Umgebung:** Python startet mit `-I`, Programme nur aus `/usr/bin`, `/usr/sbin`, `/bin` und `/sbin`, immer ohne Shell.
- **Geschützte Installation:** Fest installiert gehört die Datei root. Liegt sie im Benutzerordner, könnte jedes Programm des Benutzers sie verändern. Darauf weist das Programm hin.
- **Kein Teil-Upgrade:** Unter Arch werden Pakete mit `pacman -S --needed` installiert, nie mit `-Sy`.
- **Keine ungefragten Dienste:** Unter Debian schaltet Wächter den Dienst `clamav-daemon` nach der Installation aus und verhindert die täglichen Mails von `debsecan`.
- **Private Dateien:** Berichte, Protokolle, Verbindungsdaten und die Quarantäne sind nur für den Benutzer lesbar.

Verändert wird das System nur in diesen Fällen: Installation fehlender Pakete und des Programms selbst, Einschalten von `apparmor.service`, Einrichten von OpenSnitch, Verschieben in die Quarantäne (jeweils nach einem Klick), das Aktualisieren der ClamAV-Signaturen sowie Starten und Beenden des KI-Servers. rkhunter und Lynis schreiben außerdem ihre eigenen Protokolle.

## Dateien und Netzwerkverbindungen

### Benutzerdaten in `~/.local/share/waechter/`

| Pfad | Inhalt |
|---|---|
| `berichte/` | Berichte und KI-Auswertungen |
| `protokolle/` | letztes Protokoll jeder Prüfung |
| `quarantaene/` | verschobene Dateien mit Angaben zum Ursprung |
| `geo/` | Standortdaten von DB-IP |
| `einstellungen.json` | alle Einstellungen |
| `befunde.json`, `lynis.json`, `ki_letzte.json` | letzte Ergebnisse |
| `bekannt.json` | als bekannt markierte Befunde |
| `verkehr.json`, `verkehr_ansicht.json` | Verbindungen der letzten 90 Tage |
| `sperrlisten.json` | Sperrlisten, höchstens alle sechs Stunden erneuert |
| `aur.json` | zuletzt gesehene AUR-Betreuer |
| `cve.json` | CVE-Datensätze (3 Tage) und Antworten des Modells (90 Tage) |

`verkehr.json` zeigt, mit welchen Seiten und Diensten dein Rechner gesprochen hat. Wer das nicht aufheben möchte, löscht beide Dateien. Das Journal von systemd enthält die Daten zusätzlich.

Unter Debian liegen die Paketlisten für die Suche nach Updates in `~/.cache/waechter/apt`. Der Ordner darf jederzeit gelöscht werden.

### Installierte Dateien

| Pfad | Inhalt |
|---|---|
| `/usr/local/lib/waechter/waechter.py` | Programm |
| `/usr/local/bin/waechter` | Startbefehl |
| `/usr/local/share/applications/waechter.desktop` | Menüeintrag |

### Verbindungen nach außen

| Ziel | Übertragen wird |
|---|---|
| `aur.archlinux.org` (nur Arch) | Namen der installierten AUR-Pakete |
| `cveawg.mitre.org` (nur Arch) | CVE-Nummern |
| `feodotracker.abuse.ch`, `www.spamhaus.org` | nichts, nur Abruf der Sperrlisten |
| `download.db-ip.com` | nichts, nur Abruf der Standortdaten auf Knopfdruck |
| ClamAV-Server, Paketquellen, Sicherheitsdatenbank von Arch oder Debian | Abrufe der jeweiligen Programme |

Berichte gehen nur an die eingestellte Adresse von LM Studio oder Ollama. Welche Verbindungen dein Rechner aufbaut, wird nirgends abgefragt.

### Datenquellen

- [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0
- [Feodo Tracker](https://feodotracker.abuse.ch) von abuse.ch, CC0
- [Spamhaus DROP](https://www.spamhaus.org/drop/), © The Spamhaus Project
- Kartendaten aus [Natural Earth](https://www.naturalearthdata.com), gemeinfrei

## Fehlerbehebung

| Problem | Lösung |
|---|---|
| Kein Passwortfenster | Polkit-Agent installieren und starten, zum Beispiel `xfce-polkit` oder `mate-polkit`. Unter Debian zusätzlich `pkexec` |
| Installation fehlender Pakete schlägt fehl | Erst das System aktualisieren: `sudo pacman -Syu`, `sudo apt update && sudo apt full-upgrade` oder unter Parrot `sudo parrot-upgrade` |
| Debian: `sudo` geht nicht | Bei der Installation wurde ein Root-Passwort vergeben. Mit `su -` anmelden und die Befehle ohne `sudo` ausführen |
| „Der Server … ist gerade gestört“ | Liegt am Anbieter der Sicherheitsdatenbank. Später wiederholen |
| „OpenSnitch ist zu alt“ | Erst ab Version 1.6 gibt es ein Protokoll. Neuere Pakete stehen auf der Projektseite von OpenSnitch |
| LM Studio startet nicht | Pfad zum AppImage prüfen, Datei ausführbar machen (`chmod +x`) oder den Server in LM Studio unter „Developer“ einschalten |
| Verkehrsanalyse bleibt leer | OpenSnitch schreibt ab Werk kein Protokoll ins Journal. Mit „OpenSnitch einrichten“ einschalten, ein paar Webseiten öffnen und erneut auswerten |
| Karte ohne Linien | Im Tab „IP-Verkehrsanalyse“ die Standortdaten laden |
| Modell stürzt beim Laden ab (SIGABRT) | „Keep Model in Memory“ ausschalten, Modell von Hand laden, Laufzeitumgebung wechseln oder ein kleineres Modell nehmen |
| KI-Auswertung sehr knapp | Kontext im Tab „KI-Auswertung“ auf 16384 oder mehr stellen und das Modell vorher entladen |
| Kernelmodule nicht zuordenbar | Nach einem Kernel-Update neu starten |
| Viele gelbe Befunde beim ersten Lauf | Selbst Angelegtes prüfen und als bekannt markieren |

Genaueres steht im Protokoll der Prüfung: auf ihren Namen klicken, dann auf „Protokoll“.

## Grenzen

- Kein Scanner findet alles. „Keine Auffälligkeiten gefunden“ ist ein gutes Zeichen, keine Garantie.
- Die Prüfung läuft auf dem System, das sie prüft. Ein Angreifer mit Root-Rechten kann Ergebnisse und Prüfsummen fälschen. Bei ernstem Verdacht von einem sauberen USB-Stick starten.
- rkhunter ist alt. Neuere Rootkits erkennt es oft nicht.
- Die Suche nach der AUR-Angriffswelle kennt nur die oben genannten Spuren.
- Die Aussagen eines Sprachmodells können falsch sein. Die Warnung vor riskanten Befehlen erkennt nur bekannte Muster.
- Sperrlisten kennen nur bekannte Adressen. „Unauffällig“ heißt, dass keine Regel zutraf, nicht, dass die Verbindung geprüft harmlos ist.
- Standorte von IP-Adressen sind Schätzungen und liegen manchmal weit daneben.
- OpenSnitch schreibt nur mit, was es sieht. Schadsoftware mit Root-Rechten kann daran vorbeikommen.
- `debsecan` meldet Lücken anhand der Versionsnummern von Debian. Parrot und andere Ableger mit eigenen Paketen können davon abweichen.
- Debian: Getestet mit den echten Paketen und Werkzeugen von Ubuntu 24.04. Auf Debian 13 und Parrot selbst lief Version 2.1 noch nicht.
- Nur mit nachgestellten Gegenstellen getestet: firewalld, das Protokoll von OpenSnitch 1.6.9 und 1.7.2, der Sicherheitstracker von Debian, das AppArmor-Profil von `clamd` sowie das Starten und Beenden von LM Studio und Ollama.

## Erweitern

Eine neue Prüfung braucht vier Schritte:

1. Funktion schreiben. `a` ist der Helfer, `d` der Auftrag:

   ```python
   def t_beispiel(a, d):
       a.status(T("Prüfe …"))
       rc, zeilen = a.lauf(["programm", "--option"])
       if rc:
           raise Fehler(T("Das Programm ist fehlgeschlagen."))
       a.fund("ok", T("Nichts gefunden"))
   ```

2. Funktion in `USER_AUFTRAEGE` oder `ROOT_AUFTRAEGE` eintragen.
3. Zeile in `PRUEFUNGEN` ergänzen, benötigte Pakete in `PAKETE` und `FUER` der Klassen `Arch` und `Debian`.
4. Englische Texte in `EN` eintragen. Fehlt einer, erscheint der deutsche.

| Hilfsmittel | Zweck |
|---|---|
| `a.lauf(argv)` | Programm starten und protokollieren |
| `a.still(…)` | Programm starten, ohne zu protokollieren |
| `a.fund(stufe, titel, text, ident)` | Befund melden: `rot`, `gelb`, `info` oder `ok` |
| `a.paket_von(pfad)` | Paket zu einer Datei finden |
| `a.warte(funktion)` | Netzwerkanfrage abbrechbar ausführen |
| `T("… {n}", n=…)` | übersetzbarer Text mit Werten |
| `raise Fehler(…)` | Prüfung als unvollständig melden |

Aufträge für den Root-Helfer dürfen keine freien Pfade oder Befehle aus `d` übernehmen.

## Versionen

| Version | Änderungen |
|---|---|
| 2.1 | Debian, Ubuntu, Mint, Parrot und Kali, Menüleiste, Fenster für fehlende Software, Suche, Anleitung im Programm, PyQt6 als Ausweichlösung, Lizenz GPL-3.0 |
| 2.0.3 | Virenscan mit mehreren Kernen, einzelne Ordner abwählbar, AppImages behalten in der Verkehrsanalyse ihren Eintrag, klare Meldung bei Störungen des Arch-Servers, kein Rat mehr zu `aa-enforce` |
| 2.0.2 | Verkehrsanalyse zeigt nach jedem Klick auf „Jetzt auswerten“ Stand, Uhrzeit und Fehler und bietet an, ein ausgeschaltetes Protokoll von OpenSnitch einzuschalten |
| 2.0.1 | Sprache lässt sich auch während einer Prüfung umschalten |
| 2.0 | Neue Oberfläche mit Warteschlange, gespeicherten Ergebnissen, heller und dunkler Ansicht, IP-Verkehrsanalyse mit Weltkarte, eigener Lynis-Tab, KI-Server startet automatisch, Ollama, Englisch |
| 1.7 | rkhunter wird nicht mehr fälschlich als fehlend gemeldet, README |
| 1.6 | Hinweise zu Lynis-Vorschlägen und NVIDIA-Treiber |
| 1.5 | Blinkender Punkt während der Prüfung, Ordnerauswahl für den Virenscan |
| 1.4 | Verweise auf Paketdateien erkannt, ruhigeres Protokoll, klarere Fehlermeldungen |
| 1.3 | Firewall-Prüfung, KI-Auswertung des Berichts |
| 1.2 | Fehlalarme behoben, Ausweichen auf andere Modelle |
| 1.1 | CVE-Abgleich mit lokalem Modell |
| 1.0 | Erste Version |

## Lizenz

Copyright © 2026 die Urheber von Wächter.

Wächter ist freie Software unter der [GNU General Public License, Version 3](https://www.gnu.org/licenses/gpl-3.0.html). Du darfst das Programm nutzen, weitergeben und verändern. Wer eine veränderte Fassung weitergibt, muss ihren Quelltext unter derselben Lizenz offenlegen. Es gibt keinerlei Garantie. Der vollständige Text steht in der Datei `LICENSE` und im Programm unter „Hilfe > Lizenz“.
