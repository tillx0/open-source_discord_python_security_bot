# 🛡️ Discord Security Bot (README.md ab Zeile 133 auf deutsch)

A self-hosted Discord security bot built with [discord.py](https://github.com/Rapptz/discord.py). It scans messages in real time, handles anti-raid protection, manages server backups, and provides an interactive dashboard — all configurable via slash commands and environment variables.

---

## Features

- **Message scanning** — invite links, phishing domains, banned words, zalgo text, homoglyph bypasses, caps lock, character spam, rate limiting
- **Anti-raid** — automatic join rate detection with configurable thresholds
- **New account protection** — auto-timeout on join, message length limits for young accounts
- **Interactive dashboard** — live stats and toggle buttons for every module, posted to a dedicated channel
- **Server lockdown** — strips write/read permissions from configurable roles with one command, fully reversible
- **Automatic backups** — scheduled at up to 4 times a day, saves roles, channels, members, emojis, stickers and soundboard sounds as JSON + ZIP archive
- **Status updates** — posts a live latency/uptime embed every 15 minutes
- **Whitelist** — exempt specific users from all security checks
- **Fully configurable** — no hardcoded IDs, everything goes in `.env`

---

## Setup

### 1. Clone the repo

```bash
git clone https://github.com/your-username/your-repo.git
cd your-repo
```

### 2. Install dependencies

```bash
pip install discord.py aiohttp python-dotenv
```

Python 3.10+ is required.

### 3. Create your `.env` file

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

| Variable | Description |
|---|---|
| `DISCORD_TOKEN` | Your bot token from the [Discord Developer Portal](https://discord.com/developers/applications) |
| `GUILD_ID` | Your server (guild) ID |
| `LOG_CHANNEL_ID` | Channel where security events get logged |
| `BOT_STATUS_CHANNEL_ID` | Channel for the 15-minute status embed |
| `SECURITY_DASHBOARD_CHANNEL` | Channel for the interactive security dashboard |
| `BACKUP_LOG_CHANNEL_ID` | Channel for backup result embeds |
| `FULL_ACCESS_ROLE_ID` | Role with full access to all bot commands |
| `AD_PERMISSION_ROLE_ID` | Role allowed to post invite links |
| `AD_PERMISSION_TEAM_ROLE_ID` | Team role also allowed to post invite links |
| `HEAD_DEV_ROLE_ID` | Head developer role (can run `/backup`) |
| `DEV_ROLE_ID` | Developer role (can run `/backup`) |
| `LOCKDOWN_ROLE_IDS` | Comma-separated role IDs affected by `/lockdown` |
| `ARCHIVE_DIR` | Local path for ZIP backup archives (default: `backups/archive`) |

### 4. Run the bot

```bash
python security_bot.py
```

---

## Commands

| Command | Description | Required permission |
|---|---|---|
| `/inviteblock` | Toggle invite link blocking | Full access role |
| `/raidmode` | Toggle raid mode (tightens all limits) | Full access role |
| `/whitelist-add` | Exempt a user from all checks | Full access role |
| `/whitelist-remove` | Remove a user from the whitelist | Full access role |
| `/domain-add` | Add a domain substring to the blacklist | Full access role |
| `/domain-remove` | Remove a domain from the blacklist | Full access role |
| `/bannedword-add` | Add a word to the banned words list | Full access role |
| `/bannedword-remove` | Remove a word from the banned words list | Full access role |
| `/lockdown` | Strip write/read from all lockdown roles | Full access role + Admin |
| `/lockdown-stop` | Restore all permissions after a lockdown | Full access role + Admin |
| `/backup` | Trigger a manual server backup | Dev team |
| `/download-backup` | Download the latest backup ZIP | Dev team |

---

## Security modules

| Module | What it does |
|---|---|
| Invite block | Removes Discord invite links from users without the advertising role |
| Link check | Blocks messages containing known phishing / IP-grabber domains |
| Banned words | Detects slurs and custom banned words, including homoglyph bypasses |
| Spam check | Rate-limits users to N messages per W seconds |
| Mass mention | Blocks @everyone, @here and mass user/role mentions |
| New accounts | Auto-timeouts accounts younger than 7 days on join; limits message length |
| Raid mode check | Blocks messages from accounts < 3 days old when raid mode is active |
| Zalgo check | Detects and removes text with excessive combining diacritics |
| Homoglyph check | Normalises Cyrillic/Greek look-alikes before running all text checks |

All modules can be toggled individually from the dashboard or via slash commands.

---

## Backup schedule

By default backups run at **03:00, 10:00, 16:30 and 21:30** (Europe/Berlin). You can change this by editing `BACKUP_HOURS` in the source. Each backup saves:

- All roles and their permission values
- All text and voice channels with permission overwrites
- Member list
- All emojis, stickers and soundboard sounds (downloaded as files)

The previous backup folder is automatically zipped and moved to `ARCHIVE_DIR` before each new backup.

---

## License

MIT — do whatever you want, just don't hold me liable.

---
---



# ==================================================================================================================================================



# 🛡️ Discord Security Bot — Deutsch

Ein selbst gehosteter Discord-Sicherheitsbot auf Basis von [discord.py](https://github.com/Rapptz/discord.py). Er scannt Nachrichten in Echtzeit, schützt gegen Raids, erstellt automatische Server-Backups und bietet ein interaktives Dashboard — vollständig konfigurierbar über Slash-Commands und Umgebungsvariablen.

---

## Funktionen

- **Nachrichten-Scan** — Einladungslinks, Phishing-Domains, verbotene Wörter, Zalgo-Text, Homoglyph-Umgehungen, Capslock, Zeichenwiederholung, Rate-Limiting
- **Anti-Raid** — automatische Erkennung von schnellen Beitritten mit konfigurierbaren Schwellenwerten
- **Neue-Konten-Schutz** — Auto-Timeout beim Beitritt, Nachrichtenlängen-Limit für junge Accounts
- **Interaktives Dashboard** — Live-Statistiken und Toggle-Buttons für jedes Modul, gepostet in einem dedizierten Kanal
- **Server-Lockdown** — entzieht konfigurierbaren Rollen mit einem Command Schreib-/Leserechte, vollständig rückgängig machbar
- **Automatische Backups** — bis zu 4-mal täglich geplant, speichert Rollen, Kanäle, Mitglieder, Emojis, Sticker und Soundboard-Sounds als JSON + ZIP-Archiv
- **Status-Updates** — postet alle 15 Minuten ein Live-Embed mit Latenz und Uptime
- **Whitelist** — bestimmte Nutzer von allen Sicherheitschecks ausschließen
- **Vollständig konfigurierbar** — keine hardcodierten IDs, alles über `.env`

---

## Setup

### 1. Repo klonen

```bash
git clone https://github.com/dein-nutzername/dein-repo.git
cd dein-repo
```

### 2. Abhängigkeiten installieren

```bash
pip install discord.py aiohttp python-dotenv
```

Python 3.10+ wird benötigt.

### 3. `.env`-Datei erstellen

`.env.example` zu `.env` kopieren und die Werte eintragen:

```bash
cp .env.example .env
```

| Variable | Beschreibung |
|---|---|
| `DISCORD_TOKEN` | Bot-Token aus dem [Discord Developer Portal](https://discord.com/developers/applications) |
| `GUILD_ID` | Die ID deines Servers |
| `LOG_CHANNEL_ID` | Kanal für Security-Log-Embeds |
| `BOT_STATUS_CHANNEL_ID` | Kanal für das 15-Minuten-Status-Embed |
| `SECURITY_DASHBOARD_CHANNEL` | Kanal für das interaktive Security-Dashboard |
| `BACKUP_LOG_CHANNEL_ID` | Kanal für Backup-Ergebnis-Embeds |
| `FULL_ACCESS_ROLE_ID` | Rolle mit vollem Zugriff auf alle Bot-Commands |
| `AD_PERMISSION_ROLE_ID` | Rolle, die Einladungslinks posten darf |
| `AD_PERMISSION_TEAM_ROLE_ID` | Team-Rolle, die Einladungslinks posten darf |
| `HEAD_DEV_ROLE_ID` | Head-Entwickler-Rolle (darf `/backup` ausführen) |
| `DEV_ROLE_ID` | Entwickler-Rolle (darf `/backup` ausführen) |
| `LOCKDOWN_ROLE_IDS` | Kommagetrennte Rollen-IDs, die vom `/lockdown` betroffen sind |
| `ARCHIVE_DIR` | Lokaler Pfad für ZIP-Backup-Archive (Standard: `backups/archive`) |

### 4. Bot starten

```bash
python security_bot.py
```

---

## Commands

| Command | Beschreibung | Benötigte Berechtigung |
|---|---|---|
| `/inviteblock` | Invite-Link-Blockierung ein-/ausschalten | Full-Access-Rolle |
| `/raidmode` | Raidmode ein-/ausschalten | Full-Access-Rolle |
| `/whitelist-add` | Nutzer von allen Checks ausschließen | Full-Access-Rolle |
| `/whitelist-remove` | Nutzer von der Whitelist entfernen | Full-Access-Rolle |
| `/domain-add` | Domain-Teilstring zur Blacklist hinzufügen | Full-Access-Rolle |
| `/domain-remove` | Domain von der Blacklist entfernen | Full-Access-Rolle |
| `/bannedword-add` | Wort zur Banned-Words-Liste hinzufügen | Full-Access-Rolle |
| `/bannedword-remove` | Wort von der Banned-Words-Liste entfernen | Full-Access-Rolle |
| `/lockdown` | Schreib-/Leserechte von Lockdown-Rollen entziehen | Full-Access + Admin |
| `/lockdown-stop` | Alle Rechte nach einem Lockdown wiederherstellen | Full-Access + Admin |
| `/backup` | Manuelles Server-Backup auslösen | Dev-Team |
| `/download-backup` | Letztes Backup als ZIP herunterladen | Dev-Team |

---

## Sicherheitsmodule

| Modul | Funktion |
|---|---|
| Invite-Block | Entfernt Discord-Einladungslinks von Nutzern ohne Werbungserlaubnis |
| Link-Check | Blockiert Nachrichten mit bekannten Phishing- / IP-Grabber-Domains |
| Banned Words | Erkennt Slurs und eigene verbotene Wörter inkl. Homoglyph-Umgehungen |
| Spam-Check | Begrenzt Nutzer auf N Nachrichten pro W Sekunden |
| Mass-Mention | Blockiert @everyone, @here und Massen-Mentions |
| Neue Konten | Auto-Timeout für Accounts unter 7 Tagen beim Beitritt; Nachrichtenlängen-Limit |
| Raidmode-Check | Blockiert Nachrichten von Accounts unter 3 Tagen, wenn Raidmode aktiv ist |
| Zalgo-Check | Erkennt und entfernt Text mit übermäßigen Combining Diacritics |
| Homoglyph-Check | Normalisiert kyrillische/griechische Look-alikes vor allen Textchecks |

Alle Module lassen sich einzeln über das Dashboard oder Slash-Commands ein-/ausschalten.

---

## Backup-Zeitplan

Standardmäßig laufen Backups um **03:00, 10:00, 16:30 und 21:30 Uhr** (Europe/Berlin). Anpassen lässt sich das in `BACKUP_HOURS` im Quellcode. Jedes Backup speichert:

- Alle Rollen und deren Berechtigungswerte
- Alle Text- und Sprachkanäle inkl. Berechtigungs-Overwrites
- Mitgliederliste
- Alle Emojis, Sticker und Soundboard-Sounds (als heruntergeladene Dateien)

Der vorherige Backup-Ordner wird vor jedem neuen Backup automatisch gezippt und nach `ARCHIVE_DIR` verschoben.

---

## Lizenz

MIT — mach damit was du willst, aber ich hafte für nichts.