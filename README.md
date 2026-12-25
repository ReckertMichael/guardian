# Wächter

**Summary:** Wächter (German for "guardian") is a security checker with a graphical interface for Arch-based Linux systems such as CachyOS and Garuda. It combines proven tools (ClamAV, rkhunter, unhide, rk-expose, AppArmor, arch-audit, Lynis) with its own checks for AUR packages, autostart entries, the firewall and the network. It sorts the results by urgency, explains them in German and can have the report evaluated by a local language model in LM Studio. Nothing is deleted or reconfigured automatically.

**Requirement for the AI features:** LM Studio must be installed and running as a local server (default: `http://127.0.0.1:1234`), with at least one downloaded language model. All other checks work without LM Studio.

| | |
|---|---|
| Version | 1.7 |
| Program | a single file, `waechter.py` |
| Language | Python 3 with PySide6 (Qt 6) |
| System | Arch Linux and derivatives that use `pacman` |
| Interface language | German |

This README gives the German labels in quotation marks so you can find them in the program.

## Contents

1. [Quick start](#quick-start)
2. [Usage](#usage)
3. [The checks](#the-checks)
4. [AI integration](#ai-integration)
5. [Architecture](#architecture)
6. [Security design](#security-design)
7. [Files and network connections](#files-and-network-connections)
8. [Troubleshooting](#troubleshooting)
9. [Limitations](#limitations)
10. [Extending](#extending)
11. [Versions](#versions)

## Quick start

```bash
python3 waechter.py
```

Start it as a normal user, not with `sudo`. The program asks for your password when it needs it.

- If `pyside6` is missing, the program installs it through `pacman` on first start.
- If any of the checking tools are missing, it lists them before the check and offers to install them.

Then install it permanently, either with the "Fest installieren" button or in a terminal:

```bash
sudo python3 waechter.py --installieren
```

From then on, start it from the application menu or with `waechter`. Install a new version the same way; it replaces the old one.

### Commands

| Command | Effect |
|---|---|
| `waechter` | Start the interface |
| `waechter --version` | Show the version |
| `sudo waechter --entfernen` | Uninstall the program; reports and quarantine are kept |

### Requirements

| Package | Used for |
|---|---|
| `python`, `pyside6` | Program and interface |
| `polkit` and a polkit agent | Password prompt, for example `xfce-polkit` or `polkit-kde-agent` |
| `clamav` | Virus scan |
| `rkhunter`, `unhide`, `rk-expose` | Rootkits |
| `apparmor` | AppArmor |
| `pacutils` | Package files (`paccheck`) |
| `arch-audit`, `pacman-contrib` | Vulnerabilities and updates |
| `lynis` | Hardening |
| LM Studio with its local server running and a language model | CVE comparison and AI evaluation; not needed for anything else |

Wächter gets all checking tools from the configured package repositories and deliberately uses nothing from the AUR.

## Usage

1. Tick the checks you want on the left.
2. Choose the scope of the virus scan at the top, or put together your own under "Ordner …".
3. Click "Prüfung starten". The dot at the top blinks yellow while the check is running.

### Levels

| Color | Level | Meaning |
|---|---|---|
| Red | "Handeln" (act) | Serious finding |
| Yellow | "Ansehen" (review) | Unusual, may be harmless |
| Purple | "Unvollständig" (incomplete) | The check could not run, or not completely |
| Blue | "Hinweis" (note) | For your information |
| Green | "In Ordnung" (OK) | Nothing found |

After the check, the dot at the top shows the overall result. An incomplete check never counts as OK.

### Working with findings

- **"Als bekannt markieren" (mark as known):** The finding no longer counts. If its content changes, for example in a service file, it is reported again.
- **"In Quarantäne verschieben" (move to quarantine):** For virus findings from the user scan. The file loses all permissions and can be restored or deleted later. The program does not move files belonging to mail clients or browsers, because a mailbox file often holds all the mail in a folder.
- **"Einzelnen Ordner prüfen" (check a single folder):** Immediate virus scan, for example of a USB stick.
- **"Berichte öffnen" (open reports):** Every run is saved as a text file.

## The checks

| Check | Privileges | Preselected |
|---|---|---|
| "Virenscan" (virus scan) | User and root | yes |
| "Rootkits" | Root | yes |
| "AppArmor" | Root | yes |
| "Paketdateien" (package files) | Root | yes |
| "AUR-Pakete" (AUR packages) | User | yes |
| "Autostart & Prozesse" (autostart and processes) | User and root | yes |
| "Firewall" | Root | yes |
| "Netzwerk & Zugänge" (network and access) | Root | yes |
| "Updates & Lücken" (updates and vulnerabilities) | User | yes |
| "CVE-Abgleich (KI)" (CVE comparison with AI) | User | yes |
| "Härtung (Lynis)" (hardening) | Root | no |

### Virus scan

Updates the signatures with `freshclam`, then scans with `clamscan`. If the `clamav-freshclam` service is running, it is stopped briefly for the update and started again afterwards. Signatures older than seven days are reported.

| Scope | Folders |
|---|---|
| "Schnell" (quick) | Downloads, desktop, your own programs and autostart, AUR cache, `/tmp`, `/var/tmp`, `/dev/shm`, `/etc`, `/root`, cron, `/usr/local`, `/srv`, `/var/www` |
| "Empfohlen" (recommended, default) | Same as quick, plus documents, Thunderbird, browser profiles, Nextcloud and Syncthing, Wine, mounted external drives, `/opt` |
| "Gründlich" (thorough) | Entire home folder, cloud folders, external drives, all system folders from recommended, plus `/usr` and `/boot` |
| "Eigene Auswahl" (custom) | Your own combination, including folders you add |

- The scan skips files larger than 200 MB and evaluates at most 400 MB from any one file.
- `/proc`, `/sys`, snapshots (`.snapshots`), the ClamAV database and Wächter's own quarantine are excluded.
- Subfolders of a folder that is already selected are not scanned twice.

### Rootkits

- **rkhunter** runs without the test groups that cause false alarms after every update. The package files check compares program files more reliably.
- **unhide** and **rk-expose** look for hidden processes. A hit only counts if it appears in two consecutive runs.
- **eBPF traces:** Looks under `/sys/fs/bpf` for the maps `hidden_pids`, `hidden_names` and `hidden_inodes`, which the rootkit from the June 2026 AUR attack creates.

### AppArmor

Checks kernel support, active security modules, the service, the loaded profiles and network services without a profile. If AppArmor is off, the program shows the right `lsm=` parameter and instructions for the boot loader it finds (Limine, systemd-boot, GRUB, rEFInd). It does not change the boot loader. A button can enable the `apparmor.service` service.

### Package files

Uses `paccheck` to compare the checksums of all installed files. Modified programs, libraries and kernel modules are red; modified scripts and other files are yellow. Links to files from other packages and known system-generated files are only a note. Configuration files are not compared.

### AUR packages

- Searches the npm, Bun, yay and paru caches for the malicious packages `atomic-lockfile`, `js-digest` and `lockfile-js`.
- Lists foreign packages (`pacman -Qm`) and installed packages from Chaotic-AUR.
- Searches their install scripts for downloads and suspicious commands.
- Reports AUR packages that were installed or updated between 9 and 20 June 2026.
- Asks the AUR for the maintainers and reports changes since the last run, as well as orphaned and vanished packages.

### Autostart and processes

- **User:** systemd services, autostart entries, unusual lines in shell files, shadowed programs such as a private `sudo`, cron and authorized SSH keys.
- **System:** `/etc/ld.so.preload`; services, cron jobs, pacman hooks, login scripts, udev rules and sudo rules that belong to no package; SUID/SGID programs; loaded kernel modules without a file or package; processes running from temporary folders.

### Firewall

Evaluates `ufw` and `firewalld`: default policy, start at boot, IPv6, sensitive ports open to all addresses, unused rules, and ports that Docker opens past the firewall. Each problem comes with a suggested command, which is not run. For hand-written nftables or iptables rules, the program only detects that filtering takes place.

### Network and access

Lists all programs that can be reached from outside and shows for each port whether the firewall blocks it. Also checks reachable AI servers, the SSH configuration, additional accounts with root privileges and accounts without a password.

### Updates and vulnerabilities

Shows pending updates (`checkupdates`) with the sensitive ones first, the age of the last full update (yellow from 15 days), reports from `arch-audit`, and `.pacnew` files that have not been merged.

### CVE comparison (AI)

`arch-audit` also reports vulnerabilities that were fixed long ago. This check sorts them out:

1. `arch-audit -c` supplies packages and CVE numbers. If it names an update itself, the vulnerability counts as open and the model is not asked.
2. The record for each CVE comes from cve.org. Version details from Red Hat, Siemens and similar vendors are removed.
3. The local model reads the fixed version from the record.
4. The program checks that this version really appears in the record as a fix.
5. `vercmp` compares it with the installed version. The result is open, probably fixed or unclear.

### Hardening (Lynis)

Runs `lynis audit system` and takes over its warnings, suggestions and hardening index. Lynis only checks. Its suggestions are aimed mainly at servers, and some cause harm on a desktop: `kernel.modules_disabled=1` can disable the NVIDIA driver, VirtualBox and USB devices. The program points this out when you tick the check and in the result.

## AI integration

The AI features use LM Studio's local server (OpenAI-compatible API). Without LM Studio, all other checks run normally.

### Choosing a model

"Automatisch" (automatic) tries at most three models: those already loaded first, then gpt-oss, then the rest. A model you have selected yourself is not replaced.

### Evaluating the report

If "Bericht danach von KI auswerten" is ticked, the report goes to the model after every check. The instruction is sent in German; in English it reads:

> Please evaluate this report and create detailed instructions for how to proceed.

- The answer appears as it is written in the "KI-Auswertung" tab and is saved next to the report. It is in German.
- The report is fitted to the model's context, most important items first. The program tells you if anything was shortened.
- Fixed rules forbid the model, among other things, to invent findings, suggest partial upgrades or turn off protection.
- The report is marked as pure data for the model, because it contains file names and content from other sources.
- Known risky commands in the answer, such as `rm -rf`, `pacman -Sy PACKAGE` or `ufw disable`, are shown in a warning box.

A context of at least 16384 tokens is recommended. Understand every suggested command before you run it.

### Settings

| Environment variable | Default | Meaning |
|---|---|---|
| `WAECHTER_LM` | `http://127.0.0.1:1234` | Address of LM Studio |

If the address points to another computer, the report leaves your machine.

## Architecture

Three processes, one program:

```
Interface (user, PySide6)
 ├── User helper   waechter.py --helfer-user
 └── Root helper   pkexec … waechter.py --helfer-root
```

- The interface schedules the jobs and runs them one after another.
- Both helpers use the same code but have separate job lists (`USER_AUFTRAEGE`, `ROOT_AUFTRAEGE`).
- The root helper starts once per check and is ended afterwards, so you enter the password only once.
- The helpers run at low priority (`nice 10`).

### Protocol

The interface and the helpers exchange one JSON object per line over standard input and output.

To the helper:

| Message | Meaning |
|---|---|
| `{"cmd": "<job>", …}` | Start a job |
| `{"cmd": "abbruch"}` | Cancel the running job |

From the helper:

| Field `e` | Content |
|---|---|
| `bereit` | Helper is ready for jobs |
| `status` | Text for the status line |
| `log` | Line for the log |
| `fund` | Finding with `stufe` (level), `titel` (title), `text`, `ident` |
| `ki`, `ki_info` | Piece of the AI answer, details about the model |
| `ende` | `ergebnis` (result): `ok`, `fehler` (error) or `abbruch` (canceled) |

On cancel, the helper ends the whole process group of the running program, first with SIGTERM, then with SIGKILL. If the interface closes, the helpers end too.

### Identifying findings

Each finding gets a SHA-256 value made from the check, the title without numbers and a feature of its content. For files, this includes a checksum of the content. "Als bekannt markieren" is based on this value.

## Security design

- **Separate privileges:** The interface refuses to start as root. ClamAV scans the user's files without root privileges.
- **Small attack surface:** The root helper only accepts fixed job names. It receives folders and packages only as keys from built-in lists, never as a free path or command.
- **Fixed environment:** Python starts with `-I`; programs are run only from `/usr/bin`, `/usr/sbin`, `/bin` and `/sbin`, and always without a shell.
- **Protected installation:** Once installed, the file belongs to root. In your home folder, any of your programs could change it, and Wächter points this out.
- **No partial upgrades:** Packages are installed with `pacman -S --needed`, never with `-Sy`.
- **Private files:** Reports, AI evaluations and the quarantine can only be read by the user.

The system is changed only in these cases: installing missing packages and the program itself, enabling `apparmor.service`, moving files to quarantine (each after a click), and updating the ClamAV signatures. rkhunter and Lynis also write their own logs.

## Files and network connections

### User data in `~/.local/share/waechter/`

| Path | Content |
|---|---|
| `berichte/` | Reports and AI evaluations |
| `quarantaene/` | Quarantined files with details of their origin |
| `einstellungen.json` | Model, virus scan scope, folder selection |
| `bekannt.json` | Findings marked as known |
| `aur.json` | AUR maintainers seen last |
| `cve.json` | CVE records (3 days) and model answers (90 days) |

### Installed files

| Path | Content |
|---|---|
| `/usr/local/lib/waechter/waechter.py` | Program |
| `/usr/local/bin/waechter` | Start command |
| `/usr/local/share/applications/waechter.desktop` | Menu entry |

### Outgoing connections

| Destination | What is sent |
|---|---|
| `aur.archlinux.org` | Names of the installed AUR packages |
| `cveawg.mitre.org` | CVE numbers |
| ClamAV servers, package repositories, Arch security database | Requests made by the respective tools |

Reports only go to the configured LM Studio address.

## Troubleshooting

| Problem | Solution |
|---|---|
| No password window | Install and start a polkit agent, for example `xfce-polkit` |
| Installing missing packages fails | Update the system first: `sudo pacman -Syu` |
| LM Studio cannot be reached | Start its local server |
| Model crashes while loading (SIGABRT) | Turn off "Keep Model in Memory", load the model by hand, switch the runtime or use a smaller model |
| AI evaluation is very short | Set the context length in LM Studio to 16384 or more |
| Kernel modules cannot be matched | Restart after a kernel update |
| Many yellow findings on the first run | Review what you created yourself and mark it as known |

The "Protokoll" tab has more detail.

## Limitations

- No scanner finds everything. "Keine Auffälligkeiten gefunden" (nothing unusual found) is a good sign, not a guarantee.
- The check runs on the system it is checking. An attacker with root privileges can forge results and checksums. If you have a serious suspicion, boot from a clean USB stick.
- rkhunter is old and often misses newer rootkits.
- The search for the AUR attack only knows the traces listed above.
- A language model can be wrong. The warning about risky commands only recognizes known patterns.
- The firewalld evaluation has only been tested with simulated queries.

## Extending

A new check takes three steps:

1. Write a function. `a` is the helper, `d` the job:

   ```python
   def t_beispiel(a, d):
       a.status("Prüfe …")
       rc, zeilen = a.lauf(["program", "--option"])
       if rc:
           raise Fehler("Das Programm ist fehlgeschlagen.")
       a.fund("ok", "Nichts gefunden")
   ```

2. Add the function to `USER_AUFTRAEGE` or `ROOT_AUFTRAEGE`.
3. Add a line to `PRUEFUNGEN`, and any packages it needs to `PAKETE`.

| Helper | Purpose |
|---|---|
| `a.lauf(argv)` | Run a program and log it |
| `a.still(…)` | Run a program without logging |
| `a.fund(stufe, titel, text, ident)` | Report a finding: `rot` (red), `gelb` (yellow), `info` or `ok` |
| `a.paket_von(pfad)` | Find the package a file belongs to |
| `a.warte(funktion)` | Run a network request that can be canceled |
| `raise Fehler(…)` | Report the check as incomplete |

Jobs for the root helper must not take free paths or commands from `d`.

## Versions

| Version | Changes |
|---|---|
| 1.7 | rkhunter is no longer wrongly reported as missing, README |
| 1.6 | Notes on Lynis suggestions and the NVIDIA driver |
| 1.5 | Blinking dot during the check, folder selection for the virus scan |
| 1.4 | Links to package files recognized, quieter log, clearer error messages |
| 1.3 | Firewall check, AI evaluation of the report |
| 1.2 | False alarms fixed, fallback to other models |
| 1.1 | CVE comparison with a local model |
| 1.0 | First version |

## License

Not yet decided.
