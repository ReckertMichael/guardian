# Wächter

**Summary:** Wächter (German for "guardian") is a security checker with a graphical interface for Linux systems based on Arch (CachyOS, Garuda, EndeavourOS) and Debian (Ubuntu, Mint, Parrot). It combines proven tools (ClamAV, rkhunter, unhide, AppArmor, arch-audit or debsecan, Lynis) with its own checks for third-party packages, autostart entries, the firewall and the network. It uses the OpenSnitch log to work out which program talks to whom, and shows the connections on a world map. Results are sorted by urgency and explained in English or German. If you like, a local language model in LM Studio or Ollama evaluates the report. Nothing is deleted or reconfigured automatically.

**Requirement for the AI features:** LM Studio or Ollama must be installed, with at least one downloaded language model. If the local server is not running, Wächter starts it. All other checks work without AI.

| | |
|---|---|
| Version | 2.8 |
| Program | folder `waechter28`, start file `waechter28.py` |
| Programming language | Python 3 with PySide6 or PyQt6 (Qt 6) |
| Interface | English and German, light and dark |
| System | Arch and Debian with their derivatives |
| License | GPL-3.0 |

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
12. [License](#license)

## Quick start

Unpack the archive and start it in the folder `waechter28`:

```bash
python3 waechter28.py
```

Start it as a normal user, not with `sudo`. The program asks for your password when it needs it.

- If the Qt library for Python is missing, the program installs it through the package manager on first start.
- If any of the checking tools are missing, it lists them before the check and offers to install them.

Then install it permanently, either with the "Install permanently" button or in a terminal:

```bash
sudo python3 waechter28.py --install
```

From then on, start it from the application menu or with `waechter`. Install a new version the same way; it replaces the old one, including 2.1 and earlier. Settings, results and marks are kept.

### Commands

| Command | Effect |
|---|---|
| `waechter` | Start the interface |
| `waechter --version` | Show the version |
| `sudo waechter --remove` | Uninstall the program; reports and quarantine are kept |

### Requirements

| Used for | Arch | Debian |
|---|---|---|
| Interface | `pyside6` | `python3-pyside6.qtwidgets` from Debian 13, otherwise `python3-pyqt6` |
| Password prompt | `polkit` | `pkexec` |
| Polkit agent of the desktop | for example `xfce-polkit` | usually present, otherwise `mate-polkit` |
| Virus scan | `clamav` | `clamav`, `clamav-daemon` |
| Rootkits | `rkhunter`, `unhide`, `rk-expose` | `rkhunter`, `unhide` |
| AppArmor | `apparmor` | `apparmor` |
| Package files | `pacutils` (`paccheck`) | `dpkg`, already present |
| Vulnerabilities and updates | `arch-audit`, `pacman-contrib` | `debsecan`, `apt` |
| Hardening | `lynis` | `lynis` |
| IP traffic analysis, optional | `opensnitch` | `opensnitch` version 1.6 or later (Debian 13) |

For the CVE check and the AI evaluation you also need the following; nothing else depends on it:

| | |
|---|---|
| LM Studio or Ollama | with at least one language model |

Wächter gets all checking tools from the configured package repositories and deliberately uses nothing from the AUR. On Debian it leaves out recommended extra packages, otherwise rkhunter would bring along a mail server.

## Usage

- **"Check everything"** at the bottom right runs all checks one after another, followed by the AI evaluation. Lynis is not included.
- **"Critical only"** is the short run: virus scan, rootkits, firewall, network and updates.

Use the sidebar to switch between pages:

| Page | Content |
|---|---|
| Dashboard | security score, four counters, trend, recent checks and threat overview |
| Checks | start every check on its own, scope of the virus scan, all findings and logs |
| Network | traffic analysis with a world map, next to it firewall and open ports |
| Hardening | Lynis with a rating of its suggestions |
| AI evaluation | local AI server and the latest evaluation |
| Settings | view and language, scan a single folder, quarantine, reports, missing software, OpenSnitch, permanent installation |

- **Under "Checks", every check has two buttons:** its name shows its findings, "Start" runs only that check. Several starts are queued.
- **Right-click a check** to exclude it from "Check everything" or to show its log.
- **At the bottom left** every page shows the overall result. Click it to open all findings.
- **The bell at the top right** lists the most important open items; next to it is a menu with language, view, reports and help.
- **Click a counter** to see only what it counts: urgent findings, findings to review, open checks or checks with nothing suspicious.

The dot at the bottom left blinks yellow while a check is running. Afterwards it shows the overall result.

### Menu

| Menu | Content |
|---|---|
| File | save the report, open reports and logs, quarantine, quit |
| Edit | copy findings or the report, search, manage known findings, folders for the virus scan |
| Check | start all, critical or single checks, scan a single folder, skip checks, stop the running check |
| AI | start or stop LM Studio and Ollama, evaluate the report, choose the AppImage |
| Extras | install missing software, set up OpenSnitch, download location data, install Wächter permanently |
| View | pages, light or dark view, language |
| Help | guide, troubleshooting, license, about |

| Key | Effect |
|---|---|
| F5 | check everything |
| Shift+F5 | check critical areas only |
| Esc | clear the search, otherwise stop the running check, asks first |
| Ctrl+F | search findings or the log |
| Ctrl+Shift+C | copy the findings shown |
| Ctrl+S | save the report |
| Ctrl+1 to Ctrl+6 | switch pages |
| F1 | guide |
| Ctrl+Q | quit |

### Security score

The ring on the dashboard sums up the checks in one number. Every check counts the same, the score is the average:

| Result of the check | Points |
|---|---|
| Nothing suspicious | 100 |
| At least one "Review" finding | 60 |
| Incomplete or older than a week | 50 at most |
| At least one "Urgent" finding | 0 |

With an urgent finding, the score stays below 50 and the ring is red. After every run with a complete set of results, Wächter stores the score; the "Trend" card is based on this. If results are missing, outdated or incomplete, the ring stays gray, because the score then only covers what is available. Known findings, skipped checks, Lynis and the AI evaluation do not count. Even 100 points are no guarantee.

### Stored results

After starting, Wächter shows the latest results together with their age. They stay until the check has run again. If a run is canceled or the password is missing, the old data remains valid. If results are older than a week or missing, the overall result never reads "Nothing suspicious found".

### Levels

| Color | Level | Meaning |
|---|---|---|
| Red | Urgent | Serious finding |
| Yellow | Review | Conspicuous, may be harmless |
| Purple | Incomplete | The check could not run, or not completely |
| Blue | Note | For your information |
| Green | OK | Nothing found |

### Working with findings

- **Mark as known:** The finding no longer counts. If the content changes, for example in a service file, it is reported again. Marks from older versions remain valid. They are all listed under "Edit".
- **Quarantine:** For virus findings from the user scan. The file loses all permissions and can be restored or deleted later. Files that belong to mail programs and browsers are not moved, because a mailbox file often contains all mails of a folder.
- **Scan a single folder:** Immediate virus scan, for example of a USB stick.
- **Open reports:** Every run is saved as a text file.

## The checks

| Check | Privileges | Part of "Check everything" |
|---|---|---|
| Virus scan | User and root | yes |
| Rootkits | Root | yes |
| AppArmor | Root | yes |
| Package files | Root | yes |
| AUR packages (Arch) or third-party packages (Debian) | User | yes |
| Autostart and processes | User and root | yes |
| Firewall | Root | yes |
| Network and access | Root | yes |
| Updates and vulnerabilities | User | yes |
| CVE check (AI), Arch only | User | yes |
| IP traffic analysis | Root and user | yes |
| Hardening (Lynis) | Root | no, separate page |

### Virus scan

Updates the signatures with `freshclam`, then scans with its own `clamd`, which only runs for this scan. It uses 80 % of the cores at low priority and leaves the system service `clamav-daemon` alone. If it does not start, `clamscan` takes over with one core. On Debian an AppArmor profile confines `clamd`, so there Wächter passes it the files through a socket. If the `clamav-freshclam` service is running, it is stopped briefly for the update and started again afterwards. Signatures older than seven days are reported.

| Scope | Folders |
|---|---|
| Quick | Downloads, desktop, your own programs and autostart, AUR cache, `/tmp`, `/var/tmp`, `/dev/shm`, `/etc`, `/root`, cron, `/usr/local`, `/srv`, `/var/www` |
| Recommended (default) | Same as quick, plus documents, Thunderbird, browser profiles, Nextcloud and Syncthing, Wine, mounted external drives, `/opt` |
| Thorough | Entire home folder, cloud folders, external drives, all system folders from recommended, plus `/usr` and `/boot` |
| Custom selection | Your own combination, including folders you add |

- The scan skips files larger than 200 MB and evaluates at most 400 MB from any one file.
- `/proc`, `/sys`, snapshots (`.snapshots`), the ClamAV database and Wächter's own quarantine are excluded.
- Subfolders of a folder that is already selected are not scanned twice.
- **Excluding folders:** Under "Folders …", expand "Entire home folder" and remove check marks, for example at "Pictures". This applies to every scope, only the check of a single folder always covers everything. New folders are scanned automatically. The result states what was left out.

### Rootkits

- **rkhunter** runs without the test groups that cause false alarms after every update. The package files check compares program files more reliably.
- **unhide** and, on Arch, **rk-expose** look for hidden processes. A hit only counts if it appears in two consecutive runs.
- **eBPF traces:** Looks under `/sys/fs/bpf` for the maps `hidden_pids`, `hidden_names` and `hidden_inodes`, which the rootkit from the June 2026 AUR attack creates.

### AppArmor

Checks kernel support, active security modules, the service, the loaded profiles and network services without a profile. If AppArmor is off, the program shows the right `lsm=` parameter and instructions for the boot loader it finds (Limine, systemd-boot, GRUB, rEFInd). It does not change the boot loader. A button can enable the `apparmor.service` service.

### Package files

Uses `paccheck` (Arch) or `dpkg --verify` (Debian) to compare the checksums of all installed files. Modified programs, libraries and kernel modules are red; modified scripts and other files are yellow. Links to files from other packages and known system-generated files are only a note. Configuration files are not compared.

### AUR packages

- Searches the npm, Bun, yay and paru caches for the malicious packages `atomic-lockfile`, `js-digest` and `lockfile-js`.
- Lists foreign packages (`pacman -Qm`) and installed packages from Chaotic-AUR.
- Searches their install scripts for downloads and suspicious commands.
- Reports AUR packages that were installed or updated between 9 and 20 June 2026.
- Asks the AUR for the maintainers and reports changes since the last run, as well as orphaned and vanished packages.

### Third-party packages (Debian)

- Lists packages from third-party sources, grouped by provider, and packages that are in no source.
- Searches their install scripts for downloads and suspicious commands.
- Reports package sources for which signature checks are switched off.
- Reports third-party keys that apply to all package sources.

### Autostart and processes

- **User:** systemd services, autostart entries, unusual lines in shell files, shadowed programs such as a private `sudo`, cron and authorized SSH keys.
- **System:** `/etc/ld.so.preload`; services, cron jobs, pacman hooks or scripts of apt, dpkg and the kernel, login scripts, udev rules and sudo rules that belong to no package; SUID/SGID programs; loaded kernel modules without a file or package; processes running from temporary folders.

### Firewall

Evaluates `ufw` and `firewalld`: default policy, start at boot, IPv6, sensitive ports open to all addresses, unused rules, and ports that Docker opens past the firewall. Each problem comes with a suggested command, which is not run. For hand-written nftables or iptables rules, the program only detects that filtering takes place.

### Network and access

Lists all programs that can be reached from outside and shows for each port whether the firewall blocks it. Also checks reachable AI servers, the SSH configuration, additional accounts with root privileges and accounts without a password.

### Updates and vulnerabilities

Shows pending updates with the sensitive ones first, known vulnerabilities, and configuration files that have not been merged.

| | Arch | Debian |
|---|---|---|
| Updates | `checkupdates` | `apt` with its own package lists in `~/.cache/waechter`, without root and without changing the system |
| Vulnerabilities | `arch-audit` | `debsecan`; on Ubuntu only missing security updates |
| Last update | yellow from 15 days | yellow from 31 days if updates are waiting |
| In addition | | separate finding for security updates, note about automatic updates |

### CVE check (AI), Arch only

`arch-audit` also reports vulnerabilities that were fixed long ago. This check sorts them out:

1. `arch-audit -c` supplies packages and CVE numbers. If it names an update itself, the vulnerability counts as open and the model is not asked.
2. The record for each CVE comes from cve.org. Version details from Red Hat, Siemens and similar vendors are removed.
3. The local model reads the fixed version from the record.
4. The program checks that this version really appears in the record as a fix.
5. `vercmp` compares it with the installed version. The result is open, probably fixed or unclear.

This check does not exist on Debian. Debian builds fixes into old versions, so comparing them with the numbers from cve.org would be misleading. The security tracker queried by `debsecan` already takes this into account.

### IP traffic analysis

Requires OpenSnitch, a firewall for outgoing connections. The "Set up OpenSnitch" button installs it if necessary, switches on the log in `/etc/opensnitchd/default-config.json` and starts the service. The old configuration is kept as `default-config.json.vor-waechter`. The OpenSnitch interface does not have to be running. Version 1.6 or later is required; older ones do not write a log. Debian 12 and Ubuntu 24.04 still ship 1.5.

**How connections are rated:**

| Rating | Map | Rule |
|---|---|---|
| Malicious | red, thick | The address is on the Feodo Tracker blocklist (control servers of malware) |
| Suspicious | orange, dashed | see below |
| Inconspicuous | green | no rule matches |

The following count as suspicious:

- destinations in networks on the Spamhaus DROP list
- programs in `/tmp`, `/var/tmp`, `/dev/shm` or `~/.cache`, and programs in system folders that belong to no package
- a fixed interval to an address without a name, if the program is a script or belongs to no package
- a fixed interval of scripts and command line programs
- ports often used by backdoors and crypto miners, for scripts and programs without a package
- new destinations of scripts and programs such as `curl`, once seven days of data are available

The rules are fixed. Whatever the computer usually does cannot weaken a match. The country of a destination alone is never a reason for suspicion. Connections in the home network are hidden.

**World map:** Every connection is a separate line to the city. Services with servers spread around the world (Cloudflare, Fastly, Akamai, Quad9 and others) get a flag in the center of the country where the operator is based. The mouse wheel zooms, dragging moves the map, and clicking a line selects the row in the table and vice versa. Your own location is derived from the time zone.

Wächter downloads the DB-IP location data once, when you click the button. After that, every lookup happens only on your computer.

### Hardening (Lynis)

Runs `lynis audit system` and shows the hardening index with earlier values and all suggestions on the "Hardening" page. Every suggestion is rated for a desktop: harmless, caution, not on a desktop, or not rated. Lynis only checks, and its result does not count towards the overall result. Some suggestions cause harm: `kernel.modules_disabled=1` can disable the NVIDIA driver, VirtualBox and USB devices.

## AI integration

Wächter uses LM Studio or Ollama. Both are configured on the "AI evaluation" page.

### Server

1. If one of the two servers is already running with a model, Wächter uses it.
2. Otherwise it starts the preferred one first, then the other. LM Studio is the default.
3. Wächter stops whatever it started itself afterwards. You can switch this off.

| Server | How it is started |
|---|---|
| LM Studio | `~/.lmstudio/bin/lms server start`, otherwise through the AppImage you entered |
| Ollama | `systemctl start ollama` (with password), or `ollama serve` if there is no service |

### Model and context

"Choose automatically" tries at most three models: those already loaded first, then Gemma and gpt-oss, then the rest. A model you have selected yourself is not replaced. The context length you set applies when Wächter loads the model itself. At least 16384 tokens are recommended.

### Evaluating the report

The report goes to the model with this instruction:

> Please evaluate this report and write detailed instructions on how to proceed.

- The answer appears as it is written, in the selected language, and is saved next to the report.
- The report is fitted to the model's context, most important items first. The program tells you if anything was shortened.
- Fixed rules forbid the model, among other things, to invent findings, suggest partial upgrades or turn off protection.
- The report is marked as pure data for the model, because it contains file names and content from other sources.
- Known risky commands in the answer, such as `rm -rf`, `pacman -Sy PACKAGE` or `ufw disable`, are shown in a warning box.

Understand every suggested command before you run it.

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `WAECHTER_LM` | `http://127.0.0.1:1234` | Address of LM Studio |
| `WAECHTER_OLLAMA` | `http://127.0.0.1:11434` | Address of Ollama |

If an address points to another computer, the report leaves your machine.

## Architecture

Three processes, one program:

```
Interface (user, PySide6 or PyQt6)
 ├── User helper   waechter28.py --helfer-user
 └── Root helper   pkexec … waechter28.py --helfer-root
```

- The interface keeps all jobs in a queue and runs them one after another.
- Both helpers use the same code but have separate job lists (`USER_AUFTRAEGE`, `ROOT_AUFTRAEGE`).
- The root helper stays available for five minutes after the last job, so not every start asks for the password.
- The helpers run at low priority (`nice 10`).

### Folder structure

```
waechter28.py          start file
waechter/
├── main.py            evaluates the command line
├── version.py
├── core/              worker, jobs, list of checks, installation, map and locations
├── distro/            base.py (common interface), arch.py, debian.py
├── checks/            all checks, one file per topic
├── ki/                LM Studio and Ollama, evaluation of the report
├── gui/
│   ├── fenster.py     main window, connects the parts
│   ├── ablauf.py      queue
│   ├── zustand.py     findings, overall result, security score, report
│   ├── theme.py       colors and style sheet
│   ├── widgets/       sidebar, header, ring, counters, chart, world map
│   └── pages/         dashboard, checks, network, hardening, AI, settings
├── i18n/              texts: translation, singular forms, guide
└── data/              world map, license text
```

The root helper only loads `core`, `distro`, `checks`, `ki` and `i18n`, nothing of the interface.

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
| `daten` | Connections read, passed from the root helper to the user helper |
| `lynis` | Index and suggestions |
| `ki`, `ki_info`, `ki_server` | Piece of the AI answer, details about the model, server that was started |
| `ende` | `ergebnis` (result): `ok`, `fehler` (error), `abbruch` (canceled) or `root` (needs a root job first) |

On cancel, the helper ends the whole process group of the running program, first with SIGTERM, then with SIGKILL. If the interface closes, the helpers end too. Only a running package installation is never killed; the helper waits for it to finish.

### Language

The code contains the German text in `T("…")`; the English text is in `i18n/en.py`. Separate wording for exactly one hit is in `i18n/einzahl.py`. Texts are transferred and stored as a template with values, so old findings change language as well.

### Distribution

At startup Wächter reads `/etc/os-release`. Whatever is specific to one distribution is in `distro/arch.py` and `distro/debian.py`: package names, installation, checksums, updates, vulnerabilities, version comparison. Derivatives are recognized by `ID` and `ID_LIKE`. On other distributions the interface starts, but no check does. Another distribution needs a class based on `distro/base.py` and an entry in `SYSTEME`.

### Identifying findings

Each finding gets a SHA-256 value made from the check, the German title without numbers and a feature of its content. For files, this includes a checksum of the content. "Mark as known" is based on this value, regardless of the selected language.

## Security design

- **Separate privileges:** The interface refuses to start as root. ClamAV scans the user's files without root privileges.
- **Small attack surface:** The root helper only accepts fixed job names. It receives folders and packages only as keys from built-in lists, never as a free path or command.
- **Fixed environment:** Python starts with `-I`; programs are run only from `/usr/bin`, `/usr/sbin`, `/bin` and `/sbin`, and always without a shell.
- **Protected installation:** Once installed, all program files belong to root. In your home folder, any of your programs could change them, and Wächter points this out.
- **No partial upgrades:** On Arch, packages are installed with `pacman -S --needed`, never with `-Sy`.
- **No unrequested services:** On Debian, Wächter switches off the `clamav-daemon` service after installation and prevents the daily mails from `debsecan`.
- **Private files:** Reports, logs, connection data and the quarantine can only be read by the user.

The system is changed only in these cases: installing missing packages and the program itself, enabling `apparmor.service`, setting up OpenSnitch, moving files to quarantine (each after a click), updating the ClamAV signatures, and starting and stopping the AI server. rkhunter and Lynis also write their own logs.

## Files and network connections

### User data in `~/.local/share/waechter/`

| Path | Content |
|---|---|
| `berichte/` | Reports and AI evaluations |
| `protokolle/` | Latest log of every check |
| `quarantaene/` | Quarantined files with details of their origin |
| `geo/` | Location data from DB-IP |
| `einstellungen.json` | All settings |
| `befunde.json`, `lynis.json`, `ki_letzte.json` | Latest results |
| `verlauf.json` | Security score of the last 400 runs |
| `bekannt.json` | Findings marked as known |
| `verkehr.json`, `verkehr_ansicht.json` | Connections of the last 90 days |
| `sperrlisten.json` | Blocklists, renewed at most every six hours |
| `aur.json` | AUR maintainers seen last |
| `cve.json` | CVE records (3 days) and model answers (90 days) |

`verkehr.json` shows which sites and services your computer has talked to. If you do not want to keep this, delete both files. The systemd journal contains the data as well.

On Debian, the package lists used to search for updates are in `~/.cache/waechter/apt`. You can delete this folder at any time.

### Installed files

| Path | Content |
|---|---|
| `/usr/local/lib/waechter/` | Program |
| `/usr/local/bin/waechter` | Start command |
| `/usr/local/share/applications/waechter.desktop` | Menu entry |

### Outgoing connections

| Destination | What is sent |
|---|---|
| `aur.archlinux.org` (Arch only) | Names of the installed AUR packages |
| `cveawg.mitre.org` (Arch only) | CVE numbers |
| `feodotracker.abuse.ch`, `www.spamhaus.org` | Nothing, only downloads the blocklists |
| `download.db-ip.com` | Nothing, only downloads the location data when you click the button |
| ClamAV servers, package repositories, security database of Arch or Debian | Requests made by the respective tools |

Reports only go to the configured address of LM Studio or Ollama. The connections your computer makes are never looked up online.

### Data sources

- [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0
- [Feodo Tracker](https://feodotracker.abuse.ch) by abuse.ch, CC0
- [Spamhaus DROP](https://www.spamhaus.org/drop/), © The Spamhaus Project
- Map data from [Natural Earth](https://www.naturalearthdata.com), public domain

## Troubleshooting

| Problem | Solution |
|---|---|
| No password window | Install and start a polkit agent, for example `xfce-polkit` or `mate-polkit`. On Debian also `pkexec` |
| Installing missing packages fails | Update the system first: `sudo pacman -Syu`, `sudo apt update && sudo apt full-upgrade` or, on Parrot, `sudo parrot-upgrade` |
| Debian: `sudo` does not work | A root password was set during installation. Log in with `su -` and run the commands without `sudo` |
| "The … server has a problem right now" | This is on the side of the security database. Try again later |
| "OpenSnitch is too old" | It only writes a log from version 1.6 onwards. Newer packages are on the OpenSnitch project page |
| LM Studio does not start | Check the path to the AppImage, make the file executable (`chmod +x`) or switch on the server in LM Studio under "Developer" |
| Traffic analysis stays empty | By default OpenSnitch does not write a log to the journal. Switch it on with "Set up OpenSnitch", open a few websites and evaluate again |
| Map without lines | Download the location data under "Network" |
| Model crashes while loading (SIGABRT) | Turn off "Keep Model in Memory", load the model by hand, switch the runtime or use a smaller model |
| AI evaluation is very short | Set the context under "AI evaluation" to 16384 or more and unload the model first |
| Kernel modules cannot be matched | Restart after a kernel update |
| Many yellow findings on the first run | Review what you created yourself and mark it as known |

The log of the check has more detail: click its name, then "Log".

## Limitations

- No scanner finds everything. "Nothing suspicious found" is a good sign, not a guarantee.
- The check runs on the system it is checking. An attacker with root privileges can forge results and checksums. If you have a serious suspicion, boot from a clean USB stick.
- rkhunter is old and often misses newer rootkits.
- The search for the AUR attack only knows the traces listed above.
- A language model can be wrong. The warning about risky commands only recognizes known patterns.
- Blocklists only know known addresses. "Inconspicuous" means that no rule matched, not that the connection was verified as harmless.
- Locations of IP addresses are estimates and are sometimes far off.
- OpenSnitch only logs what it sees. Malware with root privileges can get past it.
- `debsecan` reports vulnerabilities based on Debian's version numbers. Parrot and other derivatives with their own packages may differ.
- Debian: tested with the real packages and tools of Ubuntu 24.04. Version 2.8 has not yet run on Debian 13 or Parrot itself.
- Only tested with simulated counterparts: firewalld, the log of OpenSnitch 1.6.9 and 1.7.2, the Debian security tracker, the AppArmor profile of `clamd`, and starting and stopping LM Studio and Ollama.

## Extending

A new check takes four steps:

1. Create a new file in `checks/` with the function. `a` is the helper, `d` the job:

   ```python
   from ..core.exceptions import Fehler
   from ..i18n.t import T


   def t_beispiel(a, d):
       a.status(T("Prüfe …"))
       rc, zeilen = a.lauf(["program", "--option"])
       if rc:
           raise Fehler(T("Das Programm ist fehlgeschlagen."))
       a.fund("ok", T("Nichts gefunden"))
   ```

2. In `core/auftraege.py`, add the function to `USER_AUFTRAEGE` or `ROOT_AUFTRAEGE`.
3. Add a line to `core/pruefungen.py`, and any packages it needs to `PAKETE` and `FUER` in the classes `Arch` and `Debian`.
4. Add the English texts to `i18n/en.py`. If one is missing, the German text is shown.

| Helper | Purpose |
|---|---|
| `a.lauf(argv)` | Run a program and log it |
| `a.still(…)` | Run a program without logging |
| `a.fund(stufe, titel, text, ident)` | Report a finding: `rot` (red), `gelb` (yellow), `info` or `ok` |
| `a.paket_von(pfad)` | Find the package a file belongs to |
| `a.warte(funktion)` | Run a network request that can be canceled |
| `T("… {n}", n=…)` | Translatable text with values |
| `raise Fehler(…)` | Report the check as incomplete |

Jobs for the root helper must not take free paths or commands from `d`.

## Versions

| Version | Changes |
|---|---|
| 2.8 | New interface in dark blue and neon green: header with clock and open items, counters, history of the security score, recent checks, threat overview, settings, view that follows the system |
| 2.7 | Split into modules, new look in cyan, sidebar, dashboard with security score, tiles and recommendations, "Critical only", firewall and ports on the "Network" page, search in the window header |
| 2.1 | Debian, Ubuntu, Mint, Parrot and Kali, menu bar, window for missing software, search, built-in guide, PyQt6 as a fallback, GPL-3.0 license |
| 2.0.3 | Virus scan with several cores, single folders can be excluded, AppImages keep their entry in the traffic analysis, clear message when the Arch server is down, no more advice to use `aa-enforce` |
| 2.0.2 | The traffic analysis shows its state, time and errors after every click on "Evaluate now" and offers to switch on the OpenSnitch log if it is off |
| 2.0.1 | The language can also be switched while a check is running |
| 2.0 | New interface with a queue, stored results, light and dark view, IP traffic analysis with a world map, separate Lynis tab, AI server starts automatically, Ollama, English |
| 1.7 | rkhunter is no longer wrongly reported as missing, README |
| 1.6 | Notes on Lynis suggestions and the NVIDIA driver |
| 1.5 | Blinking dot during the check, folder selection for the virus scan |
| 1.4 | Links to package files recognized, quieter log, clearer error messages |
| 1.3 | Firewall check, AI evaluation of the report |
| 1.2 | False alarms fixed, fallback to other models |
| 1.1 | CVE comparison with a local model |
| 1.0 | First version |

## License

Copyright © 2026 the authors of Wächter.

Wächter is free software under the [GNU General Public License, version 3](https://www.gnu.org/licenses/gpl-3.0.html). You may use, share and change it. Anyone who distributes a modified version must publish its source code under the same license. There is no warranty whatsoever. The full text is in the file `LICENSE` and in the program under "Help > Licence".
