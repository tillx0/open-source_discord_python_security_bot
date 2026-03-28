from __future__ import annotations

import os, io, re, json, time, math, ast, asyncio, zipfile, shutil, unicodedata
from collections import deque, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Dict, List, Tuple, Deque, Any
import zoneinfo, logging

import aiohttp
from dotenv import load_dotenv
from zoneinfo import ZoneInfo

import discord
from discord import app_commands, Embed
from discord.ext import commands, tasks
from discord.ui import View, Button

load_dotenv()

# ═══════════════════════════════════════════════════════════════
#  CONFIG  —  fill these in before running
# ═══════════════════════════════════════════════════════════════

GUILD_ID                    = int(os.getenv("GUILD_ID", 0))                      # your server ID
LOG_CHANNEL_ID              = int(os.getenv("LOG_CHANNEL_ID", 0))                 # security log channel
BOT_STATUS_CHANNEL_ID       = int(os.getenv("BOT_STATUS_CHANNEL_ID", 0))          # bot status updates channel
FULL_ACCESS_ROLE_ID         = int(os.getenv("FULL_ACCESS_ROLE_ID", 0))            # role with full bot access
SECURITY_DASHBOARD_CHANNEL  = int(os.getenv("SECURITY_DASHBOARD_CHANNEL", 0))    # channel for the security dashboard
AD_PERMISSION_ROLE_ID       = int(os.getenv("AD_PERMISSION_ROLE_ID", 0))          # role allowed to post invites
AD_PERMISSION_TEAM_ROLE_ID  = int(os.getenv("AD_PERMISSION_TEAM_ROLE_ID", 0))     # team role allowed to post invites
HEAD_DEV_ROLE_ID            = int(os.getenv("HEAD_DEV_ROLE_ID", 0))               # head developer role
DEV_ROLE_ID                 = int(os.getenv("DEV_ROLE_ID", 0))                    # developer role
BACKUP_LOG_CHANNEL_ID       = int(os.getenv("BACKUP_LOG_CHANNEL_ID", 0))          # channel for backup logs

# Lockdown — roles that lose write/read permissions during a lockdown
LOCKDOWN_ROLE_IDS = [
    int(x) for x in os.getenv("LOCKDOWN_ROLE_IDS", "").split(",") if x.strip()
]

GUILD_OBJ = discord.Object(id=GUILD_ID)

# ── Backup ────────────────────────────────────────────────────
BACKUP_DIR      = "backups"
BACKUP_FILE     = os.path.join(BACKUP_DIR, "latest_backup.json")
LAST_ZIP_BACKUP = os.path.join(BACKUP_DIR, "last_backup.zip")
ARCHIVE_DIR     = os.getenv("ARCHIVE_DIR", "backups/archive")
BACKUP_HOURS: List[Tuple[int, int]] = [(3, 0), (10, 0), (16, 30), (21, 30)]

ENABLE_TEST_BACKUP = False
TEST_BACKUP_TIMES  = [(0, 47)]

# ── Timezone & formats ────────────────────────────────────────
TZ          = ZoneInfo("Europe/Berlin")
TIME_FMT    = "%d.%m.%Y - %H:%M"
TIME_FMT_S  = "%d.%m.%Y - %H:%M:%S"
TIME_FMT_FULL = "%d.%m.%Y • %H:%M:%S"

# ── Security thresholds ───────────────────────────────────────
MESSAGE_RATE_LIMIT: Tuple[int, int] = (5, 8)   # max N messages in W seconds
MENTION_LIMIT       = 5
ROLE_MENTION_LIMIT  = 3
ALLCAPS_RATIO       = 0.80
REPEAT_CHAR_LIMIT   = 16
MAX_MSG_LEN_NEW     = 1200
MIN_ACCOUNT_AGE     = timedelta(days=7)
AUTO_TIMEOUT_MINS   = 15
JOIN_WINDOW_SECS    = 120
JOIN_THRESHOLD      = 10

# ── Feature toggles (startup defaults) ───────────────────────
ENABLE_INVITE_BLOCK     = True
ENABLE_LINK_CHECK       = True
ENABLE_BANNED_WORDS     = True
ENABLE_SPAM_CHECK       = True
ENABLE_MASS_MENTION     = True
ENABLE_NEW_ACCOUNT      = True
ENABLE_RAIDMODE_CHECK   = True
ENABLE_ZALGO_CHECK      = True
ENABLE_HOMOGLYPH_CHECK  = True

# ── Persistence ───────────────────────────────────────────────
STATE_FILE   = "security_state.json"
STATUS_JSON  = "bot_status_message.json"
LOCKDOWN_FILE = "lockdown_backup.json"

# ── Default lists ─────────────────────────────────────────────
DEFAULT_BANNED_WORDS = {"slur1", "slur2"}   # replace with your actual word list
DEFAULT_SUSPICIOUS_DOMAINS = {
    "grabify.", "iplogger.", "blasze.", "shorte.st", "ouo.io", "adf.ly",
    "tinyurl.com", "linkvertise.", "cutt.ly", "bit.ly",
    "discorcl", "dlscord", "dlsocrd", "discοrd",
}
DEFAULT_WHITELIST_USER_IDS: List[int] = []

# ── Regex ─────────────────────────────────────────────────────
INVITE_REGEX      = re.compile(r"(?:discord\.gg|discord\.com/invite)/[A-Za-z0-9\-]+", re.I)
URL_REGEX         = re.compile(r"https?://[\w.\-]+(?:/[\w\-./?%&=+#]*)?", re.I)
REPEAT_CHAR_REGEX = re.compile(r"(.)\1{15,}")
ZALGO_REGEX       = re.compile(r"[\u0300-\u036f\u0489\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]{4,}")

# ═══════════════════════════════════════════════════════════════
#  SEVERITY / COLORS
# ═══════════════════════════════════════════════════════════════

class Severity:
    CRITICAL = 0xFF1744
    HIGH     = 0xFF6D00
    MEDIUM   = 0xFFD600
    LOW      = 0x00C853
    INFO     = 0x4D4D4D

SEVERITY_LABEL = {
    Severity.CRITICAL: "🔴 Critical",
    Severity.HIGH:     "🟠 High",
    Severity.MEDIUM:   "🟡 Medium",
    Severity.LOW:      "🟢 Info",
    Severity.INFO:     "⚪ System",
}

EMBED_FOOTER = "Security Bot 🔍"

# ═══════════════════════════════════════════════════════════════
#  STATS
# ═══════════════════════════════════════════════════════════════

@dataclass
class SecurityStats:
    messages_scanned:  int = 0
    threats_blocked:   int = 0
    invites_blocked:   int = 0
    domains_blocked:   int = 0
    banned_words_hit:  int = 0
    spam_blocked:      int = 0
    mentions_blocked:  int = 0
    zalgo_blocked:     int = 0
    timeouts_issued:   int = 0
    joins_tracked:     int = 0
    raid_alerts:       int = 0
    start_time: datetime = field(default_factory=lambda: datetime.now(TZ))

stats = SecurityStats()

# ═══════════════════════════════════════════════════════════════
#  STATE
# ═══════════════════════════════════════════════════════════════

state: Dict[str, Any] = {
    "banned_words":       sorted(DEFAULT_BANNED_WORDS),
    "suspicious_domains": sorted(DEFAULT_SUSPICIOUS_DOMAINS),
    "whitelist_users":    list(DEFAULT_WHITELIST_USER_IDS),
    "embed_message_id":   0,
}

def load_state() -> None:
    global state
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                disk = json.load(f)
            for key in ("banned_words", "suspicious_domains", "whitelist_users", "embed_message_id"):
                if key in disk:
                    state[key] = disk[key]
        except Exception as e:
            print(f"⚠️  Could not load {STATE_FILE}: {e}")
    save_state()

def save_state() -> None:
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"⚠️  Could not save {STATE_FILE}: {e}")

# ═══════════════════════════════════════════════════════════════
#  BOT SETUP
# ═══════════════════════════════════════════════════════════════

intents = discord.Intents.default()
intents.message_content = True
intents.voice_states    = True
intents.guilds          = True
intents.members         = True
intents.messages        = True
intents.guild_messages  = True
intents.moderation      = True
intents.presences       = True
intents.guild_reactions = True

bot  = commands.Bot(command_prefix="!", intents=intents)
tree = bot.tree

user_message_times: Dict[int, Deque[float]] = defaultdict(lambda: deque(maxlen=50))
recent_joins: Deque[float] = deque(maxlen=200)
raidmode_enabled: bool     = False
last_auto_backup_hour: Optional[int] = None

# ═══════════════════════════════════════════════════════════════
#  LOGGING
# ═══════════════════════════════════════════════════════════════

def now_str() -> str:
    return datetime.now(TZ).strftime(TIME_FMT_FULL)

def _truncate(text: str, limit: int = 800) -> str:
    return text[:limit] + " …" if len(text) > limit else text

async def get_log_channel(guild: discord.Guild) -> Optional[discord.TextChannel]:
    ch = guild.get_channel(LOG_CHANNEL_ID)
    if isinstance(ch, discord.TextChannel):
        return ch
    try:
        ch = await bot.fetch_channel(LOG_CHANNEL_ID)
        return ch if isinstance(ch, discord.TextChannel) else None
    except Exception:
        return None

async def log_security_event(
    guild:         discord.Guild,
    title:         str,
    description:   str,
    severity:      int,
    *,
    user:          Optional[discord.Member | discord.User] = None,
    channel:       Optional[discord.abc.GuildChannel]     = None,
    message:       Optional[discord.Message]              = None,
    extra_fields:  Optional[List[Tuple[str, str, bool]]]  = None,
    action_taken:  Optional[str]                          = None,
    pattern_found: Optional[str]                          = None,
):
    log_ch = await get_log_channel(guild)
    if log_ch is None:
        return

    label = SEVERITY_LABEL.get(severity, "⚪")
    embed = discord.Embed(
        title=f"{label} — {title}",
        description=description,
        color=severity,
    )

    timestamp = datetime.now(TZ).strftime(TIME_FMT_S)

    if user:
        embed.add_field(
            name="ℹ️ __User:__",
            value=(
                f"**Name:** {user.mention} (`{user.name}`)\n"
                f"**ID:** `{user.id}`\n"
                f"**Time:** `{timestamp}`\n"
            ),
            inline=True,
        )

    if channel:
        embed.add_field(name="📰 __Channel:__", value=channel.mention, inline=True)

    if pattern_found:
        embed.add_field(
            name="📋 __Pattern detected:__",
            value=f"```{_truncate(pattern_found, 200)}```",
            inline=False,
        )

    if message and message.content:
        embed.add_field(
            name="💬 __Message:__",
            value=f"```\n{_truncate(message.content, 700)}\n```",
            inline=False,
        )

    if message:
        embed.add_field(
            name="🔗 __Jump link:__",
            value=f"[Go to message]({message.jump_url})",
            inline=True,
        )

    if action_taken:
        embed.add_field(name="⚙️ __Action:__", value=f"`{action_taken}`", inline=True)

    if extra_fields:
        for name, value, inline in extra_fields:
            embed.add_field(name=name, value=value, inline=inline)

    embed.set_footer(text=EMBED_FOOTER)

    try:
        await log_ch.send(embed=embed)
    except Exception as e:
        print(f"⚠️  Logging failed: {e}")

# ═══════════════════════════════════════════════════════════════
#  DETECTION ENGINE
# ═══════════════════════════════════════════════════════════════

HOMOGLYPH_MAP = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",   # Cyrillic
    "ο": "o", "α": "a", "ε": "e", "ρ": "p",                        # Greek
    "𝐚": "a", "𝐛": "b", "𝐜": "c", "𝐝": "d", "𝐞": "e",            # Math Bold
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e",            # Small Caps
    "０": "0", "１": "1", "２": "2",                                 # Fullwidth
})

def normalize_text(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    ascii_approx = nfkd.encode("ascii", errors="ignore").decode("ascii")
    translated = text.translate(HOMOGLYPH_MAP)
    return (ascii_approx + " " + translated).lower()

def is_zalgo(text: str) -> bool:
    return bool(ZALGO_REGEX.search(text))

def count_mentions(msg: discord.Message) -> Tuple[int, int, bool]:
    return len(msg.mentions), len(msg.role_mentions), msg.mention_everyone

def is_allcaps_heavy(text: str) -> bool:
    letters = [c for c in text if c.isalpha()]
    if len(letters) < 12:
        return False
    return (sum(1 for c in letters if c.isupper()) / len(letters)) >= ALLCAPS_RATIO

def contains_invite(text: str) -> bool:
    return bool(INVITE_REGEX.search(text))

def extract_domains(text: str) -> List[str]:
    domains = []
    for m in URL_REGEX.finditer(text):
        try:
            host = m.group(0).split("//", 1)[1].split("/", 1)[0]
            domains.append(host.lower())
        except Exception:
            pass
    return domains

def has_suspicious_domain(text: str) -> Optional[str]:
    all_text   = text + " " + normalize_text(text)
    domains    = extract_domains(all_text)
    suspicious = set(state["suspicious_domains"])
    for d in domains:
        for needle in suspicious:
            if needle in d:
                return d
    return None

def contains_banned_word(text: str) -> Optional[str]:
    normalized = normalize_text(text)
    for w in state["banned_words"]:
        pattern = rf"\b{re.escape(w)}\b"
        if re.search(pattern, text.lower()) or re.search(pattern, normalized):
            return w
    return None

def has_heavy_repeats(text: str) -> bool:
    return bool(REPEAT_CHAR_REGEX.search(text))

def is_rate_limited(user_id: int) -> bool:
    max_msgs, window = MESSAGE_RATE_LIMIT
    now = asyncio.get_event_loop().time()
    dq  = user_message_times[user_id]
    dq.append(now)
    cutoff = now - window
    while dq and dq[0] < cutoff:
        dq.popleft()
    return len(dq) > max_msgs

# ═══════════════════════════════════════════════════════════════
#  PUNITIVE ACTIONS
# ═══════════════════════════════════════════════════════════════

async def punish(
    message:         discord.Message,
    reason:          str,
    severity:        int,
    *,
    delete:          bool = True,
    timeout_minutes: int  = 10,
    pattern_found:   Optional[str] = None,
):
    stats.threats_blocked += 1

    deleted = False
    if delete:
        try:
            await message.delete()
            deleted = True
        except (discord.Forbidden, discord.NotFound):
            pass

    timed_out = False
    if timeout_minutes > 0 and isinstance(message.author, discord.Member):
        try:
            until = datetime.now(TZ) + timedelta(minutes=timeout_minutes)
            await message.author.timeout(until, reason=f"Security: {reason}")
            timed_out = True
            stats.timeouts_issued += 1
        except (discord.Forbidden, discord.HTTPException):
            pass

    try:
        embed_dm = discord.Embed(
            title="⚠️ Moderation Notice",
            description=(
                f"One of your messages was removed.\n\n"
                f"**Reason:** `{reason}`\n\n"
                "Please follow the server rules. Repeated violations may result in a kick or ban."
            ),
            color=severity,
            timestamp=datetime.now(timezone.utc),
        )
        embed_dm.set_footer(text=EMBED_FOOTER)
        await message.author.send(embed=embed_dm)
    except Exception:
        pass

    action_parts = []
    if deleted:          action_parts.append("Message deleted")
    if timed_out:        action_parts.append(f"Timeout {timeout_minutes} min")
    if not action_parts: action_parts.append("Warned (insufficient permissions for timeout)")

    await log_security_event(
        message.guild,
        title=reason,
        description="Automated action triggered.",
        severity=severity,
        user=message.author,
        channel=message.channel,
        message=message,
        pattern_found=pattern_found,
        action_taken=" + ".join(action_parts),
    )

async def punish_invite(message: discord.Message):
    stats.invites_blocked += 1
    stats.threats_blocked += 1

    deleted = False
    try:
        await message.delete()
        deleted = True
    except (discord.Forbidden, discord.NotFound):
        pass

    try:
        embed_dm = discord.Embed(
            title="⚠️ Invite link removed",
            description=(
                "Your Discord invite link was removed because you don't have the advertising permission role.\n\n"
                "Repeated violations will result in stricter consequences."
            ),
            color=Severity.MEDIUM,
            timestamp=datetime.now(timezone.utc),
        )
        embed_dm.set_footer(text=EMBED_FOOTER)
        await message.author.send(embed=embed_dm)
    except Exception:
        pass

    await log_security_event(
        message.guild,
        title="Discord invite link blocked",
        description="User does not have the advertising permission role.",
        severity=Severity.MEDIUM,
        user=message.author,
        channel=message.channel,
        message=message,
        pattern_found=INVITE_REGEX.search(message.content).group(0) if INVITE_REGEX.search(message.content) else None,
        action_taken="Message deleted" if deleted else "Could not delete (missing permissions)",
    )

# ═══════════════════════════════════════════════════════════════
#  SCAN PIPELINE
# ═══════════════════════════════════════════════════════════════

async def scan_message(message: discord.Message) -> None:
    if message.guild is None or message.guild.id != GUILD_ID:
        return
    if message.author.bot:
        return
    if message.author.id in state["whitelist_users"]:
        return

    stats.messages_scanned += 1
    content = message.content or ""

    # 1. Mass mentions
    if ENABLE_MASS_MENTION:
        u_m, r_m, ev = count_mentions(message)
        if ev or u_m > MENTION_LIMIT or r_m > ROLE_MENTION_LIMIT:
            stats.mentions_blocked += 1
            detail = []
            if ev:                        detail.append("@everyone/@here")
            if u_m > MENTION_LIMIT:       detail.append(f"{u_m} user mentions")
            if r_m > ROLE_MENTION_LIMIT:  detail.append(f"{r_m} role mentions")
            await punish(
                message, "Mass mentions / mention spam",
                Severity.HIGH, timeout_minutes=10,
                pattern_found=", ".join(detail),
            )
            return

    # 2. Invite links
    if ENABLE_INVITE_BLOCK and contains_invite(content):
        allowed = {AD_PERMISSION_TEAM_ROLE_ID, AD_PERMISSION_ROLE_ID, FULL_ACCESS_ROLE_ID}
        if not any(r.id in allowed for r in message.author.roles):
            await punish_invite(message)
            return

    # 3. Suspicious domains / phishing links
    if ENABLE_LINK_CHECK:
        bad_domain = has_suspicious_domain(content)
        if bad_domain:
            stats.domains_blocked += 1
            await punish(
                message, "Suspicious / phishing link",
                Severity.CRITICAL, timeout_minutes=30,
                pattern_found=bad_domain,
            )
            return

    # 4. Banned words (incl. homoglyph bypass)
    if ENABLE_BANNED_WORDS:
        bad_word = contains_banned_word(content)
        if bad_word:
            stats.banned_words_hit += 1
            await punish(
                message, "Banned word detected",
                Severity.CRITICAL, timeout_minutes=60,
                pattern_found=f'"{bad_word}"',
            )
            return

    # 5. Zalgo text
    if ENABLE_ZALGO_CHECK and is_zalgo(content):
        stats.zalgo_blocked += 1
        await punish(
            message, "Zalgo text / character abuse",
            Severity.MEDIUM, timeout_minutes=5,
            pattern_found="Excessive combining diacritics detected",
        )
        return

    # 6. Caps lock / character repetition
    if is_allcaps_heavy(content) or has_heavy_repeats(content):
        reason = "Excessive caps lock" if is_allcaps_heavy(content) else "Character repetition (spam)"
        await punish(message, reason, Severity.MEDIUM, timeout_minutes=5)
        return

    # 7. Rate limiting / spam
    if ENABLE_SPAM_CHECK and is_rate_limited(message.author.id):
        stats.spam_blocked += 1
        await punish(
            message, "Message spam (rate limit exceeded)",
            Severity.HIGH, timeout_minutes=15,
            pattern_found=f"More than {MESSAGE_RATE_LIMIT[0]} messages in {MESSAGE_RATE_LIMIT[1]}s",
        )
        return

    # 8. New accounts: message length limit
    if ENABLE_NEW_ACCOUNT and isinstance(message.author, discord.Member):
        age = datetime.now(TZ) - message.author.created_at.astimezone(TZ)
        if age < MIN_ACCOUNT_AGE and len(content) > MAX_MSG_LEN_NEW:
            await punish(
                message, "New account + extremely long message",
                Severity.MEDIUM, timeout_minutes=15,
                pattern_found=f"Account age: {age.days}d — Message length: {len(content)} chars",
            )
            return

    # 9. Raid mode: block new accounts
    if ENABLE_RAIDMODE_CHECK and raidmode_enabled and isinstance(message.author, discord.Member):
        age = datetime.now(TZ) - message.author.created_at.astimezone(TZ)
        if age < timedelta(days=3):
            await punish(
                message, "Raid mode active — new account blocked",
                Severity.HIGH, timeout_minutes=60,
                pattern_found=f"Account age: {age.days}d < 3 day threshold",
            )
            return

# ═══════════════════════════════════════════════════════════════
#  SECURITY DASHBOARD
# ═══════════════════════════════════════════════════════════════

def _flag(enabled: bool) -> str:
    return "✅ `On`" if enabled else "❌ `Off`"

async def build_dashboard_embed() -> discord.Embed:
    def fmt_list(items: List[str]) -> str:
        if not items:
            return "*(empty)*"
        parts  = [f"`{x}`" for x in items]
        result = " ".join(parts)
        return result[:1000] + " …" if len(result) > 1000 else result

    wl = ", ".join(f"<@{uid}>" for uid in state["whitelist_users"]) or "*(empty)*"
    ts = datetime.now(TZ).strftime(TIME_FMT_FULL)

    uptime_d  = datetime.now(TZ) - stats.start_time
    days      = uptime_d.days
    h, rem    = divmod(uptime_d.seconds, 3600)
    m, _      = divmod(rem, 60)
    uptime_str = f"{days}d {h}h {m}m"

    embed = discord.Embed(
        title="🛡️ __Security Dashboard__",
        description=f"-# Updated: {ts} • Uptime: {uptime_str}",
        color=Severity.INFO,
    )

    embed.add_field(name="\u200b", value="**ℹ️ __Module status:__**", inline=False)
    embed.add_field(name="🔗 Invite block",      value=_flag(ENABLE_INVITE_BLOCK),    inline=True)
    embed.add_field(name="🌐 Link check",         value=_flag(ENABLE_LINK_CHECK),      inline=True)
    embed.add_field(name="💬 Banned words",       value=_flag(ENABLE_BANNED_WORDS),    inline=True)
    embed.add_field(name="🚀 Spam check",         value=_flag(ENABLE_SPAM_CHECK),      inline=True)
    embed.add_field(name="🔍 Mass mention",        value=_flag(ENABLE_MASS_MENTION),    inline=True)
    embed.add_field(name="👤 New accounts",       value=_flag(ENABLE_NEW_ACCOUNT),     inline=True)
    embed.add_field(name="👥 Raid mode check",    value=_flag(ENABLE_RAIDMODE_CHECK),  inline=True)
    embed.add_field(name="🔔 Zalgo check",        value=_flag(ENABLE_ZALGO_CHECK),     inline=True)
    embed.add_field(name="🔒 Homoglyph check",    value=_flag(ENABLE_HOMOGLYPH_CHECK), inline=True)

    embed.add_field(name="\u200b", value="**📊 __Session stats:__**", inline=False)
    embed.add_field(name="💬 Messages scanned",   value=f"`{stats.messages_scanned}`",  inline=True)
    embed.add_field(name="⚠️ Threats blocked",    value=f"`{stats.threats_blocked}`",   inline=True)
    embed.add_field(name="🕐 Timeouts issued",    value=f"`{stats.timeouts_issued}`",   inline=True)
    embed.add_field(name="🔗 Invites blocked",    value=f"`{stats.invites_blocked}`",   inline=True)
    embed.add_field(name="🌐 Domains blocked",    value=f"`{stats.domains_blocked}`",   inline=True)
    embed.add_field(name="🗑️ Spam bursts",        value=f"`{stats.spam_blocked}`",      inline=True)
    embed.add_field(name="👥 Mentions blocked",   value=f"`{stats.mentions_blocked}`",  inline=True)
    embed.add_field(name="🔔 Zalgo blocked",      value=f"`{stats.zalgo_blocked}`",     inline=True)
    embed.add_field(name="❌ Raid alerts",         value=f"`{stats.raid_alerts}`",       inline=True)

    embed.add_field(name="\u200b", value="**⚙️ __Configuration:__**", inline=False)
    embed.add_field(name="💬 Banned words",    value=fmt_list(state["banned_words"]),       inline=False)
    embed.add_field(name="🌐 Suspect domains", value=fmt_list(state["suspicious_domains"]), inline=False)
    embed.add_field(name="✅ Whitelist",       value=wl,                                    inline=False)

    embed.set_footer(text=EMBED_FOOTER)
    return embed

class DashboardView(View):
    def __init__(self):
        super().__init__(timeout=None)
        self._build()

    def _build(self):
        self.clear_items()
        self.add_item(Button(
            label="⟳ Refresh",
            custom_id="db_refresh",
            style=discord.ButtonStyle.secondary,
            row=0,
        ))
        self._toggle_btn("Invite block",     "db_inviteblock",  ENABLE_INVITE_BLOCK,    1)
        self._toggle_btn("Link check",        "db_linkcheck",    ENABLE_LINK_CHECK,      1)
        self._toggle_btn("Banned words",      "db_bannedwords",  ENABLE_BANNED_WORDS,    2)
        self._toggle_btn("Spam check",        "db_spamcheck",    ENABLE_SPAM_CHECK,      2)
        self._toggle_btn("Mass mention",       "db_massmention",  ENABLE_MASS_MENTION,    3)
        self._toggle_btn("New accounts",      "db_newaccount",   ENABLE_NEW_ACCOUNT,     3)
        self._toggle_btn("Raid mode check",   "db_raidmode",     ENABLE_RAIDMODE_CHECK,  4)
        self._toggle_btn("Zalgo check",       "db_zalgo",        ENABLE_ZALGO_CHECK,     4)
        self._toggle_btn("Homoglyph check",   "db_homoglyph",    ENABLE_HOMOGLYPH_CHECK, 4)

    def _toggle_btn(self, base_label: str, cid: str, enabled: bool, row: int):
        label = f"{base_label}: {'disable' if enabled else 'enable'}"
        emoji = "❌" if enabled else "✅"
        self.add_item(Button(label=label, emoji=emoji, custom_id=cid, style=discord.ButtonStyle.secondary, row=row))

async def ensure_dashboard(guild: discord.Guild):
    channel = guild.get_channel(SECURITY_DASHBOARD_CHANNEL)
    if not isinstance(channel, discord.TextChannel):
        return

    msg_id  = state.get("embed_message_id")
    message = None
    if msg_id:
        try:
            message = await channel.fetch_message(msg_id)
        except discord.NotFound:
            message = None

    embed = await build_dashboard_embed()
    view  = DashboardView()

    if message:
        await message.edit(embed=embed, view=view)
    else:
        sent = await channel.send(embed=embed, view=view)
        state["embed_message_id"] = sent.id
        save_state()

async def update_dashboard(guild: discord.Guild):
    channel = guild.get_channel(SECURITY_DASHBOARD_CHANNEL)
    if not isinstance(channel, discord.TextChannel):
        return
    msg_id = state.get("embed_message_id")
    if not msg_id:
        return
    try:
        message = await channel.fetch_message(msg_id)
        embed   = await build_dashboard_embed()
        view    = DashboardView()
        await message.edit(embed=embed, view=view)
    except discord.NotFound:
        await ensure_dashboard(guild)

# ═══════════════════════════════════════════════════════════════
#  DASHBOARD BUTTON HANDLER
# ═══════════════════════════════════════════════════════════════

TOGGLE_MAP: Dict[str, str] = {
    "db_inviteblock":  "ENABLE_INVITE_BLOCK",
    "db_linkcheck":    "ENABLE_LINK_CHECK",
    "db_bannedwords":  "ENABLE_BANNED_WORDS",
    "db_spamcheck":    "ENABLE_SPAM_CHECK",
    "db_massmention":  "ENABLE_MASS_MENTION",
    "db_newaccount":   "ENABLE_NEW_ACCOUNT",
    "db_raidmode":     "ENABLE_RAIDMODE_CHECK",
    "db_zalgo":        "ENABLE_ZALGO_CHECK",
    "db_homoglyph":    "ENABLE_HOMOGLYPH_CHECK",
}

TOGGLE_LABELS: Dict[str, str] = {
    "db_inviteblock":  "Invite block",
    "db_linkcheck":    "Link check",
    "db_bannedwords":  "Banned words",
    "db_spamcheck":    "Spam check",
    "db_massmention":  "Mass mention",
    "db_newaccount":   "New accounts",
    "db_raidmode":     "Raid mode check",
    "db_zalgo":        "Zalgo check",
    "db_homoglyph":    "Homoglyph check",
}

@bot.event
async def on_interaction(interaction: discord.Interaction):
    if interaction.type != discord.InteractionType.component:
        return

    cid = interaction.data.get("custom_id", "")

    global ENABLE_INVITE_BLOCK, ENABLE_LINK_CHECK, ENABLE_BANNED_WORDS
    global ENABLE_SPAM_CHECK, ENABLE_MASS_MENTION, ENABLE_NEW_ACCOUNT
    global ENABLE_RAIDMODE_CHECK, ENABLE_ZALGO_CHECK, ENABLE_HOMOGLYPH_CHECK

    changed = False

    if cid in TOGGLE_MAP:
        varname = TOGGLE_MAP[cid]
        new_val = not globals()[varname]
        globals()[varname] = new_val
        changed = True

        if interaction.guild:
            state_str = "enabled ✅" if new_val else "disabled ❌"
            await log_security_event(
                interaction.guild,
                title=f"Setting changed: [{TOGGLE_LABELS[cid]}]",
                description=f"{interaction.user.mention} has {state_str} `{TOGGLE_LABELS[cid]}`.",
                severity=Severity.INFO,
                user=interaction.user,
            )

    embed = await build_dashboard_embed()
    view  = DashboardView()
    await interaction.response.edit_message(embed=embed, view=view)

    if changed:
        save_state()

# ═══════════════════════════════════════════════════════════════
#  PRESENCE ROTATION
# ═══════════════════════════════════════════════════════════════

_presence_index = 0

@tasks.loop(seconds=40)
async def presence_swap():
    global _presence_index
    guild = bot.get_guild(GUILD_ID)
    if guild is None:
        return
    usercount = sum(1 for m in guild.members if not m.bot)
    presences = [
        f"{guild.name} – Security 🔒",
        f"Protecting {guild.name}… 🛠️",
        f"Watching over {guild.name}… 🌌",
        f"Monitoring {usercount} members… 👥",
        f"🛑 {stats.threats_blocked} threats blocked",
    ]
    await bot.change_presence(
        status=discord.Status.online,
        activity=discord.CustomActivity(name=presences[_presence_index]),
    )
    _presence_index = (_presence_index + 1) % len(presences)

# ═══════════════════════════════════════════════════════════════
#  STATUS UPDATE
# ═══════════════════════════════════════════════════════════════

_status_update_count = 0

@tasks.loop(minutes=15)
async def update_status():
    global _status_update_count
    guild = bot.get_guild(GUILD_ID)
    if guild is None:
        return
    channel = guild.get_channel(BOT_STATUS_CHANNEL_ID)
    if not isinstance(channel, discord.TextChannel):
        return

    _status_update_count += 1

    latency    = round(bot.latency * 1000)
    uptime_d   = datetime.now(TZ) - stats.start_time
    days       = uptime_d.days
    h, rem     = divmod(uptime_d.seconds, 3600)
    m, _       = divmod(rem, 60)
    uptime_str = f"{days}d {h}h {m}m"

    embed = discord.Embed(
        title="🛡️ __Security Bot:__ [`online`]",
        color=Severity.INFO,
    )
    embed.add_field(name="✅ **Last update**",      value=f"<t:{int(datetime.now(TZ).timestamp())}:R>", inline=True)
    embed.add_field(name="\u200b",                  value="\u200b",                                    inline=True)
    embed.add_field(name="🕐 **Uptime**",           value=f"```{uptime_str}```",                       inline=True)
    embed.add_field(name="🚀 **Latency**",          value=f"```{latency}ms```",                        inline=True)
    embed.add_field(name="\u200b",                  value="\u200b",                                    inline=True)
    embed.add_field(name="🖥️ **Updates since start**", value=f"```{_status_update_count}x```",        inline=True)
    embed.set_footer(text=EMBED_FOOTER)

    if os.path.exists(STATUS_JSON):
        try:
            with open(STATUS_JSON) as f:
                data = json.load(f)
            old_ch = bot.get_channel(data["channel_id"])
            if old_ch:
                msg = await old_ch.fetch_message(data["message_id"])
                await msg.edit(embed=embed)
                return
        except Exception:
            pass

    msg = await channel.send(embed=embed)
    with open(STATUS_JSON, "w") as f:
        json.dump({"message_id": msg.id, "channel_id": channel.id}, f)

# ═══════════════════════════════════════════════════════════════
#  EVENTS
# ═══════════════════════════════════════════════════════════════

@bot.event
async def on_ready():
    load_state()
    guild = bot.get_guild(GUILD_ID)
    if guild is None:
        print("❌  Guild not found.")
        return

    await ensure_dashboard(guild)

    for loop in (presence_swap, update_status, scheduled_backup):
        if not loop.is_running():
            loop.start()

    try:
        synced = await tree.sync(guild=GUILD_OBJ)
        print(f"✅  Synced {len(synced)} slash commands.")
    except Exception as e:
        print(f"❌  Sync failed: {e}")

    print(f"✅  Logged in as {bot.user} (ID: {bot.user.id})")

@bot.event
async def on_message(message: discord.Message):
    await scan_message(message)
    await bot.process_commands(message)

@bot.event
async def on_message_edit(before: discord.Message, after: discord.Message):
    if before.content != after.content:
        await scan_message(after)

@bot.event
async def on_member_join(member: discord.Member):
    if member.guild.id != GUILD_ID:
        return

    stats.joins_tracked += 1
    now   = datetime.now(TZ)
    age   = now - member.created_at.astimezone(TZ)
    is_new  = age < MIN_ACCOUNT_AGE
    is_bot  = member.bot
    default_avatar = member.display_avatar.is_default()

    sev    = Severity.INFO
    flags: List[str] = []
    if is_new:          flags.append(f"Young account ({age.days}d)")
    if is_bot:          flags.append("Bot account")
    if default_avatar:  flags.append("Default avatar")
    if is_new and default_avatar:
        sev = Severity.MEDIUM
    if is_new and default_avatar and not is_bot:
        sev = Severity.HIGH

    await log_security_event(
        member.guild,
        title="New member joined",
        description=f"{member.mention} joined the server.",
        severity=sev,
        user=member,
        extra_fields=[
            ("🚩 Flags",         ", ".join(flags) if flags else "None",          False),
            ("📅 Account created", f"<t:{int(member.created_at.timestamp())}:F>", True),
            ("⏳ Account age",    f"`{age.days}d {age.seconds // 3600}h`",        True),
        ],
        action_taken=f"Auto-timeout {AUTO_TIMEOUT_MINS}min scheduled" if is_new and AUTO_TIMEOUT_MINS > 0 else None,
    )

    if is_new and AUTO_TIMEOUT_MINS > 0 and not is_bot:
        try:
            until = now + timedelta(minutes=AUTO_TIMEOUT_MINS)
            await member.timeout(until, reason="Automatic precaution: young account")
            stats.timeouts_issued += 1
        except (discord.Forbidden, discord.HTTPException):
            pass

    # Anti-raid join rate detection
    now_ts = asyncio.get_event_loop().time()
    recent_joins.append(now_ts)
    cutoff = now_ts - JOIN_WINDOW_SECS
    while recent_joins and recent_joins[0] < cutoff:
        recent_joins.popleft()

    if len(recent_joins) > JOIN_THRESHOLD and not raidmode_enabled:
        stats.raid_alerts += 1
        await log_security_event(
            member.guild,
            title="⚠️ Possible raid detected!",
            description=(
                f"**{len(recent_joins)} joins** registered in the last **{JOIN_WINDOW_SECS}s**.\n"
                f"Recommendation: enable `/raidmode on`."
            ),
            severity=Severity.CRITICAL,
            extra_fields=[
                ("Join rate", f"`{len(recent_joins)} in {JOIN_WINDOW_SECS}s`", True),
                ("Threshold", f"`>{JOIN_THRESHOLD} = raid alert`",             True),
            ],
        )

# ═══════════════════════════════════════════════════════════════
#  PERMISSION CHECKS
# ═══════════════════════════════════════════════════════════════

def is_full_access(interaction: discord.Interaction) -> bool:
    if not isinstance(interaction.user, discord.Member):
        return False
    return any(r.id == FULL_ACCESS_ROLE_ID for r in interaction.user.roles)

def is_dev_team(interaction: discord.Interaction) -> bool:
    if not isinstance(interaction.user, discord.Member):
        return False
    return any(r.id in (DEV_ROLE_ID, HEAD_DEV_ROLE_ID, FULL_ACCESS_ROLE_ID) for r in interaction.user.roles)

def _has_mod_perms(interaction: discord.Interaction) -> bool:
    u = interaction.user
    if isinstance(u, discord.Member):
        return u.guild_permissions.manage_guild or u.guild_permissions.moderate_members
    return False

def _require_full_access(interaction: discord.Interaction) -> bool:
    return is_full_access(interaction) and _has_mod_perms(interaction)

# ═══════════════════════════════════════════════════════════════
#  SLASH COMMANDS
# ═══════════════════════════════════════════════════════════════

async def _denied(interaction: discord.Interaction):
    await interaction.response.send_message(
        embed=discord.Embed(description="🚫 Insufficient permissions.", color=Severity.CRITICAL),
        ephemeral=True,
    )

@tree.command(name="inviteblock", description="Toggle the invite block on/off", guild=GUILD_OBJ)
@app_commands.describe(active="on / off")
async def cmd_inviteblock(interaction: discord.Interaction, active: str):
    global ENABLE_INVITE_BLOCK
    if not _require_full_access(interaction):
        return await _denied(interaction)
    ENABLE_INVITE_BLOCK = active.lower() in {"on", "true", "1", "enable"}
    state_str = "enabled ✅" if ENABLE_INVITE_BLOCK else "disabled ❌"
    await interaction.response.send_message(
        embed=discord.Embed(description=f"Invite block {state_str}.", color=Severity.INFO),
        ephemeral=True,
    )
    await update_dashboard(interaction.guild)
    await log_security_event(
        interaction.guild,
        title=f"Invite block {state_str}",
        description=f"{interaction.user.mention} has {state_str} the invite block.",
        severity=Severity.INFO, user=interaction.user,
    )

@tree.command(name="raidmode", description="Toggle raid mode (tightens all limits)", guild=GUILD_OBJ)
@app_commands.describe(active="on / off")
async def cmd_raidmode(interaction: discord.Interaction, active: str):
    global raidmode_enabled, MESSAGE_RATE_LIMIT, MENTION_LIMIT, ROLE_MENTION_LIMIT
    if not _require_full_access(interaction):
        return await _denied(interaction)

    raidmode_enabled = active.lower() in {"on", "true", "1", "enable"}
    if raidmode_enabled:
        MESSAGE_RATE_LIMIT = (3, 10)
        MENTION_LIMIT      = 2
        ROLE_MENTION_LIMIT = 1
    else:
        MESSAGE_RATE_LIMIT = (5, 8)
        MENTION_LIMIT      = 5
        ROLE_MENTION_LIMIT = 3

    state_str = "❌ ACTIVE" if raidmode_enabled else "✅ INACTIVE"
    await interaction.response.send_message(
        embed=discord.Embed(
            title="🛡️ Raid mode",
            description=f"Raid mode is now **{state_str}**.",
            color=Severity.CRITICAL if raidmode_enabled else Severity.LOW,
        ),
        ephemeral=True,
    )
    await update_dashboard(interaction.guild)
    await log_security_event(
        interaction.guild,
        title=f"Raid mode {state_str}",
        description=f"{interaction.user.mention} set raid mode to **{state_str}**.",
        severity=Severity.CRITICAL if raidmode_enabled else Severity.INFO,
        user=interaction.user,
    )

@tree.command(name="whitelist-add", description="Add a user to the security whitelist", guild=GUILD_OBJ)
@app_commands.describe(user="User to exempt from all security checks")
async def cmd_whitelist_add(interaction: discord.Interaction, user: discord.User):
    if not _require_full_access(interaction):
        return await _denied(interaction)
    if user.id not in state["whitelist_users"]:
        state["whitelist_users"].append(user.id)
        save_state()
    await interaction.response.send_message(
        embed=discord.Embed(description=f"✅ {user.mention} is now whitelisted.", color=Severity.LOW),
        ephemeral=True,
    )
    await update_dashboard(interaction.guild)
    await log_security_event(
        interaction.guild,
        title="Whitelist: [user added]",
        description=f"{interaction.user.mention} whitelisted {user.mention} (`{user}`).",
        severity=Severity.INFO, user=interaction.user,
    )

@tree.command(name="whitelist-remove", description="Remove a user from the security whitelist", guild=GUILD_OBJ)
@app_commands.describe(user="User to re-enable checks for")
async def cmd_whitelist_remove(interaction: discord.Interaction, user: discord.User):
    if not _require_full_access(interaction):
        return await _denied(interaction)
    if user.id in state["whitelist_users"]:
        state["whitelist_users"].remove(user.id)
        save_state()
    await interaction.response.send_message(
        embed=discord.Embed(description=f"✅ {user.mention} removed from whitelist.", color=Severity.LOW),
        ephemeral=True,
    )
    await update_dashboard(interaction.guild)
    await log_security_event(
        interaction.guild,
        title="Whitelist: [user removed]",
        description=f"{interaction.user.mention} removed {user.mention} (`{user}`) from the whitelist.",
        severity=Severity.INFO, user=interaction.user,
    )

@tree.command(name="domain-add", description="Add a suspicious domain substring to the blacklist", guild=GUILD_OBJ)
@app_commands.describe(domain="e.g. grabify. or linkvertise.")
async def cmd_domain_add(interaction: discord.Interaction, domain: str):
    if not _require_full_access(interaction):
        return await _denied(interaction)
    d = domain.lower().strip()
    if d and d not in state["suspicious_domains"]:
        state["suspicious_domains"].append(d)
        save_state()
    await interaction.response.send_message(
        embed=discord.Embed(description=f"✅ Domain `{d}` added to blacklist.", color=Severity.LOW),
        ephemeral=True,
    )
    await update_dashboard(interaction.guild)
    await log_security_event(
        interaction.guild,
        title="Domain blacklist: [added]",
        description=f"{interaction.user.mention} added `{d}` to the domain blacklist.",
        severity=Severity.INFO, user=interaction.user,
    )

@tree.command(name="domain-remove", description="Remove a domain substring from the blacklist", guild=GUILD_OBJ)
@app_commands.describe(domain="Domain part to remove")
async def cmd_domain_remove(interaction: discord.Interaction, domain: str):
    if not _require_full_access(interaction):
        return await _denied(interaction)
    d = domain.lower().strip()
    if d in state["suspicious_domains"]:
        state["suspicious_domains"].remove(d)
        save_state()
    await interaction.response.send_message(
        embed=discord.Embed(description=f"✅ Domain `{d}` removed from blacklist.", color=Severity.LOW),
        ephemeral=True,
    )
    await update_dashboard(interaction.guild)
    await log_security_event(
        interaction.guild,
        title="Domain blacklist: [removed]",
        description=f"{interaction.user.mention} removed `{d}` from the domain blacklist.",
        severity=Severity.INFO, user=interaction.user,
    )

@tree.command(name="bannedword-add", description="Add a word to the banned words list", guild=GUILD_OBJ)
@app_commands.describe(word="Word to ban (case-insensitive)")
async def cmd_bannedword_add(interaction: discord.Interaction, word: str):
    if not _require_full_access(interaction):
        return await _denied(interaction)
    w = word.strip().lower()
    if w and w not in state["banned_words"]:
        state["banned_words"].append(w)
        save_state()
    await interaction.response.send_message(
        embed=discord.Embed(description=f"✅ Word `{w}` added to blacklist.", color=Severity.LOW),
        ephemeral=True,
    )
    await update_dashboard(interaction.guild)
    await log_security_event(
        interaction.guild,
        title="Word blacklist: [added]",
        description=f"{interaction.user.mention} added `{w}` to the word blacklist.",
        severity=Severity.INFO, user=interaction.user,
    )

@tree.command(name="bannedword-remove", description="Remove a word from the banned words list", guild=GUILD_OBJ)
@app_commands.describe(word="Word to remove")
async def cmd_bannedword_remove(interaction: discord.Interaction, word: str):
    if not _require_full_access(interaction):
        return await _denied(interaction)
    w = word.strip().lower()
    if w in state["banned_words"]:
        state["banned_words"].remove(w)
        save_state()
    await interaction.response.send_message(
        embed=discord.Embed(description=f"✅ Word `{w}` removed from blacklist.", color=Severity.LOW),
        ephemeral=True,
    )
    await update_dashboard(interaction.guild)
    await log_security_event(
        interaction.guild,
        title="Word blacklist: [removed]",
        description=f"{interaction.user.mention} removed `{w}` from the word blacklist.",
        severity=Severity.INFO, user=interaction.user,
    )

@tree.error
async def on_app_command_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    msg = f"⚠️ Error: {error}"
    try:
        await interaction.response.send_message(msg, ephemeral=True)
    except discord.InteractionResponded:
        await interaction.followup.send(msg, ephemeral=True)
    if interaction.guild and interaction.guild.id == GUILD_ID:
        await log_security_event(
            interaction.guild,
            title="Slash command error",
            description=f"```{error}```",
            severity=Severity.MEDIUM,
            user=interaction.user,
        )

# ═══════════════════════════════════════════════════════════════
#  BACKUP SYSTEM
# ═══════════════════════════════════════════════════════════════

def zip_last_backup():
    if not os.path.exists(BACKUP_DIR):
        return
    backups = sorted(
        [d for d in os.listdir(BACKUP_DIR) if d.startswith("backup_")],
        reverse=True,
    )
    if not backups:
        return
    src = os.path.join(BACKUP_DIR, backups[0])
    os.makedirs(ARCHIVE_DIR, exist_ok=True)
    zip_name = os.path.join(ARCHIVE_DIR, f"{backups[0]}.zip")
    if os.path.exists(zip_name):
        os.remove(zip_name)
    with zipfile.ZipFile(zip_name, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(src):
            for fn in files:
                full = os.path.join(root, fn)
                zf.write(full, os.path.relpath(full, src))
    shutil.rmtree(src)

def build_backup_embed(
    status: str, backup_type: str, start: float,
    file_path: Optional[str], backup_stats: Optional[dict],
    error: Optional[str] = None,
) -> discord.Embed:
    duration  = time.time() - start
    mins, sec = divmod(int(duration), 60)
    millis    = int((duration - int(duration)) * 1000)
    dur_str   = f"{mins}m {str(sec).zfill(2)}s {str(millis).zfill(3)}ms"
    timestamp = datetime.now(TZ).strftime(TIME_FMT_S)
    size_str  = f"{os.path.getsize(file_path) / (1024**2):.2f} MB" if file_path and os.path.exists(file_path) else "–"

    color = Severity.LOW if status == "OK" else Severity.CRITICAL
    embed = discord.Embed(
        title=f"🛡️ __Backup:__ [`{status}`]",
        description=(
            f"> **Type:** `{backup_type}`\n"
            f"> **Time:** `{timestamp}`\n"
            f"> **Size:** `{size_str}`\n"
            f"> **Duration:** `{dur_str}`\n"
            f"> **Folder:** `{os.path.dirname(file_path) if file_path else '–'}`\n\n"
            f"**ℹ️ Backup info:**"
        ),
        color=color,
    )
    if backup_stats:
        for k, v in backup_stats.items():
            embed.add_field(name=k.capitalize(), value=f"`{v}`", inline=True)
    if error:
        embed.add_field(name="❌ Error", value=f"```{error[:1000]}```", inline=False)
    embed.set_footer(text=EMBED_FOOTER)
    return embed

async def create_server_backup(guild: discord.Guild) -> Tuple[str, dict]:
    zip_last_backup()
    timestamp     = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")
    backup_folder = os.path.join(BACKUP_DIR, f"backup_{guild.id}_{timestamp}")
    emoji_dir     = os.path.join(backup_folder, "emojis")
    sticker_dir   = os.path.join(backup_folder, "stickers")
    sound_dir     = os.path.join(backup_folder, "soundboard")

    for d in (emoji_dir, sticker_dir, sound_dir):
        os.makedirs(d, exist_ok=True)

    async with aiohttp.ClientSession() as session:
        async def download(url: str, path: str):
            async with session.get(url) as r:
                if r.status == 200:
                    with open(path, "wb") as f:
                        f.write(await r.read())

        emoji_data = []
        for e in guild.emojis:
            ext  = "gif" if e.animated else "png"
            path = os.path.join(emoji_dir, f"{e.name}.{ext}")
            await download(str(e.url), path)
            emoji_data.append({"id": e.id, "name": e.name, "animated": e.animated, "file": path})

        sticker_data = []
        for s in guild.stickers:
            ext  = s.format.name.lower()
            path = os.path.join(sticker_dir, f"{s.name}.{ext}")
            await download(str(s.url), path)
            sticker_data.append({"id": s.id, "name": s.name, "file": path})

        sound_data = []
        for s in guild.soundboard_sounds:
            path = os.path.join(sound_dir, f"{s.name}.mp3")
            await download(s.url, path)
            sound_data.append({"id": s.id, "name": s.name, "file": path})

    channels_data = []
    for c in guild.channels:
        if isinstance(c, (discord.TextChannel, discord.VoiceChannel)):
            overwrites = [
                {
                    "id":   t.id,
                    "type": "role" if isinstance(t, discord.Role) else "member",
                    "permissions": {
                        k: getattr(p, k, None)
                        for k in ("read_messages", "send_messages", "connect", "speak")
                    },
                }
                for t, p in c.overwrites.items()
            ]
            channels_data.append({
                "id": c.id, "name": c.name,
                "type": "text" if isinstance(c, discord.TextChannel) else "voice",
                "category": c.category.name if c.category else None,
                "overwrites": overwrites,
            })

    roles   = [{"id": r.id, "name": r.name, "permissions": str(r.permissions.value)} for r in guild.roles]
    members = [{"id": m.id, "name": str(m)} for m in guild.members]

    data = {
        "guild_id": guild.id, "guild_name": guild.name, "timestamp": timestamp,
        "roles": roles, "channels": channels_data, "members": members,
        "emojis": emoji_data, "stickers": sticker_data, "soundboard": sound_data,
    }

    json_path = os.path.join(backup_folder, "data.json")
    for path in (json_path, BACKUP_FILE):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)

    backup_stats = {
        "Roles":      len(roles),
        "Channels":   len(channels_data),
        "Members":    len(members),
        "Emojis":     len(emoji_data),
        "Stickers":   len(sticker_data),
        "Soundboard": len(sound_data),
    }
    return json_path, backup_stats

@tasks.loop(minutes=1)
async def scheduled_backup():
    global last_auto_backup_hour
    now    = datetime.now(TZ)
    hour, minute = now.hour, now.minute

    if ENABLE_TEST_BACKUP:
        if (hour, minute) not in TEST_BACKUP_TIMES:
            return
        last = getattr(scheduled_backup, "last_test_run", None)
        if last == (hour, minute):
            return
        scheduled_backup.last_test_run = (hour, minute)
    else:
        if (hour, minute) not in BACKUP_HOURS:
            return
        if last_auto_backup_hour == hour:
            return
        last_auto_backup_hour = hour

    for guild in bot.guilds:
        start   = time.time()
        channel = guild.get_channel(BACKUP_LOG_CHANNEL_ID)
        try:
            file_path, bk_stats = await create_server_backup(guild)
            embed = build_backup_embed("OK", "automatic", start, file_path, bk_stats)
        except Exception as e:
            embed = build_backup_embed("ERROR", "automatic", start, None, None, str(e))
        if isinstance(channel, discord.TextChannel):
            await channel.send(embed=embed)

@tree.command(name="backup", description="Create a manual server backup", guild=GUILD_OBJ)
async def cmd_backup(interaction: discord.Interaction):
    if not is_dev_team(interaction):
        return await _denied(interaction)
    await interaction.response.defer(ephemeral=True, thinking=True)
    start = time.time()
    try:
        file_path, bk_stats = await create_server_backup(interaction.guild)
        embed = build_backup_embed("OK", "manual", start, file_path, bk_stats)
    except Exception as e:
        embed = build_backup_embed("ERROR", "manual", start, None, None, str(e))
    channel = interaction.guild.get_channel(BACKUP_LOG_CHANNEL_ID)
    if isinstance(channel, discord.TextChannel):
        await channel.send(embed=embed)
    await interaction.followup.send(
        embed=discord.Embed(description="✅ Backup triggered.", color=Severity.LOW),
        ephemeral=True,
    )

@tree.command(name="download-backup", description="Download the latest backup as a ZIP", guild=GUILD_OBJ)
async def cmd_download_backup(interaction: discord.Interaction):
    if not is_dev_team(interaction):
        return await _denied(interaction)
    if not os.path.exists(LAST_ZIP_BACKUP):
        return await interaction.response.send_message(
            embed=discord.Embed(description="⚠️ No ZIP backup found.", color=Severity.CRITICAL),
            ephemeral=True,
        )
    await interaction.response.send_message(
        embed=discord.Embed(description=f"✅ Latest backup: `{LAST_ZIP_BACKUP}`", color=Severity.LOW),
        file=discord.File(LAST_ZIP_BACKUP),
        ephemeral=True,
    )

# ═══════════════════════════════════════════════════════════════
#  LOCKDOWN SYSTEM
# ═══════════════════════════════════════════════════════════════

LOCKDOWN_STRIP_PERMS = discord.Permissions(
    view_channel=True,
    send_messages=True,
    send_messages_in_threads=True,
    create_public_threads=True,
    create_private_threads=True,
)

def _save_lockdown(perms: Dict[int, int]):
    with open(LOCKDOWN_FILE, "w") as f:
        json.dump({str(k): v for k, v in perms.items()}, f)

def _load_lockdown() -> Dict[int, int]:
    if not os.path.exists(LOCKDOWN_FILE):
        return {}
    with open(LOCKDOWN_FILE) as f:
        return {int(k): v for k, v in json.load(f).items()}

async def _lockdown_activate(guild: discord.Guild):
    roles  = [r for r in (guild.get_role(rid) for rid in LOCKDOWN_ROLE_IDS) if r]
    backup = {}
    for role in roles:
        backup[role.id] = role.permissions.value
        new_perms = discord.Permissions(role.permissions.value & ~LOCKDOWN_STRIP_PERMS.value)
        await role.edit(permissions=new_perms, reason="Security: lockdown activated")
    _save_lockdown(backup)

async def _lockdown_deactivate(guild: discord.Guild):
    backup = _load_lockdown()
    roles  = [r for r in (guild.get_role(rid) for rid in LOCKDOWN_ROLE_IDS) if r]
    for role in roles:
        if role.id in backup:
            await role.edit(permissions=discord.Permissions(backup[role.id]), reason="Security: lockdown lifted")
    if os.path.exists(LOCKDOWN_FILE):
        os.remove(LOCKDOWN_FILE)

@tree.command(name="lockdown", description="Activate server lockdown (removes write/read from regular roles)", guild=GUILD_OBJ)
@app_commands.checks.has_permissions(administrator=True)
async def cmd_lockdown(interaction: discord.Interaction):
    if not is_full_access(interaction):
        return await _denied(interaction)
    await interaction.response.defer(ephemeral=True)
    if os.path.exists(LOCKDOWN_FILE):
        return await interaction.followup.send(
            embed=discord.Embed(description="⚠️ Lockdown is already active! Use `/lockdown-stop`.", color=Severity.HIGH),
            ephemeral=True,
        )
    await _lockdown_activate(interaction.guild)
    role_mentions = "\n".join(f"• <@&{rid}>" for rid in LOCKDOWN_ROLE_IDS) or "*(none configured)*"
    embed = discord.Embed(
        title="🚨 LOCKDOWN ACTIVATED",
        description=(
            f"The following roles have lost write/read permissions:\n{role_mentions}\n\n"
            f"Triggered by {interaction.user.mention}.\n"
            "To lift: `/lockdown-stop`"
        ),
        color=Severity.CRITICAL,
        timestamp=datetime.now(timezone.utc),
    )
    embed.set_footer(text=EMBED_FOOTER)
    await interaction.followup.send(embed=embed, ephemeral=True)
    await log_security_event(
        interaction.guild,
        title="🚨 SERVER LOCKDOWN ACTIVATED",
        description=f"{interaction.user.mention} activated the server lockdown.",
        severity=Severity.CRITICAL,
        user=interaction.user,
    )

@tree.command(name="lockdown-stop", description="Lift the server lockdown and restore permissions", guild=GUILD_OBJ)
@app_commands.checks.has_permissions(administrator=True)
async def cmd_lockdown_stop(interaction: discord.Interaction):
    if not is_full_access(interaction):
        return await _denied(interaction)
    await interaction.response.defer(ephemeral=True)
    if not os.path.exists(LOCKDOWN_FILE):
        return await interaction.followup.send(
            embed=discord.Embed(description="ℹ️ No active lockdown.", color=Severity.INFO),
            ephemeral=True,
        )
    await _lockdown_deactivate(interaction.guild)
    embed = discord.Embed(
        title="✅ LOCKDOWN LIFTED",
        description=f"All role permissions have been restored.\n\nLifted by {interaction.user.mention}.",
        color=Severity.LOW,
        timestamp=datetime.now(timezone.utc),
    )
    embed.set_footer(text=EMBED_FOOTER)
    await interaction.followup.send(embed=embed, ephemeral=True)
    await log_security_event(
        interaction.guild,
        title="✅ Server lockdown lifted",
        description=f"{interaction.user.mention} ended the lockdown and restored all permissions.",
        severity=Severity.LOW,
        user=interaction.user,
    )

@cmd_lockdown.error
@cmd_lockdown_stop.error
async def lockdown_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    if isinstance(error, app_commands.MissingPermissions):
        await interaction.response.send_message(
            embed=discord.Embed(description="❌ You need **Administrator** permissions.", color=Severity.CRITICAL),
            ephemeral=True,
        )

# ═══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    token = os.getenv("DISCORD_TOKEN")
    if not token:
        raise SystemExit("❌  Set DISCORD_TOKEN as an environment variable first!")
    bot.run(token)
