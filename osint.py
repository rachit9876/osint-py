#!/usr/bin/env python3
"""
masterosint.py - Professional OSINT Aggregation Platform v3.0.0
A comprehensive local tool for auditing your own online presence.
Python 3.11+ required.
"""

# =============================================================================
# STANDARD LIBRARY IMPORTS
# =============================================================================
import asyncio
import concurrent.futures
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
import html as html_module
import threading
import queue
import itertools

# =============================================================================
# VERSION & DYNAMIC DIRECTORIES
# =============================================================================
VERSION = "3.0.0"

def get_run_directory() -> Path:
    """Creates a unique directory for each run to prevent overwriting."""
    base_name = "osint-result"
    i = 1
    while Path(f"{base_name}-{i}").exists():
        i += 1
    return Path(f"{base_name}-{i}")

RESULTS_DIR = get_run_directory()
LOG_FILE = RESULTS_DIR / "log.txt"
REPORT_JSON = RESULTS_DIR / "report.json"
REPORT_HTML = RESULTS_DIR / "report.html"
AI_SUMMARY_MD = RESULTS_DIR / "ai_summary.md"
AVATARS_DIR = RESULTS_DIR / "avatars"

# Cache at root directory — benefits consecutive runs
CACHE_FILE = Path("osint_cache.json")

TOOL_INSTALL_MAP = {
    "holehe":     "pipx install holehe",
    "maigret":    "pipx install maigret",
    "sherlock":   "pipx install sherlock-project",
    "socialscan": "pipx install socialscan",
}

CONFIDENCE_THRESHOLDS = {
    "HIGH":   80,
    "MEDIUM": 50,
    "LOW":    20,
}

# Known avatar URL patterns per platform
PLATFORM_AVATAR_PATTERNS: dict[str, str] = {
    "github":     "https://github.com/{username}.png?size=128",
    "gravatar":   "",   # handled separately via hash
    "gitlab":     "https://gitlab.com/{username}.png",
    "keybase":    "https://keybase.io/{username}/picture",
}

# =============================================================================
# DATA STRUCTURES
# =============================================================================

@dataclass
class AccountRecord:
    platform: str
    url: str
    username: str = ""
    email: str = ""
    source_tool: str = ""
    confidence: int = 0
    status: str = "found"   # found | claimed | not_found | error | breached
    metadata: dict = field(default_factory=dict)
    discovered_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict:
        return asdict(self)

    def get_avatar_url(self) -> str:
        """Return best known avatar URL for this account."""
        # Priority 1: explicitly stored avatar_url in metadata
        if self.metadata.get("avatar_url"):
            return self.metadata["avatar_url"]

        # Priority 2: platform pattern
        uname = self.username or ""
        plat = self.platform.lower()
        if plat in PLATFORM_AVATAR_PATTERNS and uname:
            pattern = PLATFORM_AVATAR_PATTERNS[plat]
            if pattern:
                return pattern.format(username=uname)

        # Priority 3: GitHub fallback via profile URL
        if "github.com/" in self.url:
            slug = self.url.rstrip("/").split("github.com/")[-1].split("/")[0]
            if slug:
                return f"https://github.com/{slug}.png?size=128"

        return ""


@dataclass
class ScanInfo:
    scan_id: str
    start_time: str
    end_time: str = ""
    duration_seconds: float = 0.0
    mode: str = ""
    tool_versions: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SystemInfo:
    cpu_model: str
    cores: int
    ram_gb: float
    os_name: str
    python_version: str

    def to_dict(self) -> dict:
        return asdict(self)


# =============================================================================
# LOGGING SETUP
# =============================================================================

def setup_logging() -> logging.Logger:
    RESULTS_DIR.mkdir(exist_ok=True, parents=True)
    logger = logging.getLogger("masterosint")
    logger.setLevel(logging.DEBUG)

    fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
    fh.setLevel(logging.DEBUG)

    ch = logging.StreamHandler()
    ch.setLevel(logging.WARNING)

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s", "%Y-%m-%d %H:%M:%S"
    )
    fh.setFormatter(fmt)
    ch.setFormatter(fmt)

    logger.addHandler(fh)
    logger.addHandler(ch)
    return logger


logger = setup_logging()

# =============================================================================
# TERMINAL COLORS & UI
# =============================================================================

class Colors:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"

    @staticmethod
    def supports_color() -> bool:
        return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


C = Colors()
USE_COLOR = C.supports_color()


def colorize(text: str, color: str) -> str:
    if USE_COLOR:
        return f"{color}{text}{Colors.RESET}"
    return text


def banner() -> None:
    logo = r"""
  __  __           _            ___  ____ ___ _   _ _____
 |  \/  | __ _ ___| |_ ___ _ _/ _ \/ ___|_ _| \ | |_   _|
 | |\/| |/ _` / __| __/ _ \ '__| | | \___ \| ||  \| | | |
 | |  | | (_| \__ \ ||  __/ |  | |_| |___) | || |\  | | |
 |_|  |_|\__,_|___/\__\___|_|   \___/|____/___|_| \_| |_|
"""
    print(colorize(logo, Colors.CYAN))
    print(colorize(f"  Professional OSINT Aggregation Platform  v{VERSION}", Colors.BOLD))
    print(colorize(f"  Output Directory: {RESULTS_DIR}", Colors.GRAY))
    print()


def section_header(title: str) -> None:
    width = 64
    print()
    print(colorize("=" * width, Colors.BLUE))
    print(colorize(f"  {title}", Colors.BOLD + Colors.WHITE))
    print(colorize("=" * width, Colors.BLUE))


def status_line(label: str, value: str, ok: bool = True) -> None:
    color = Colors.GREEN if ok else Colors.RED
    print(f"  {colorize(label.ljust(20), Colors.GRAY)} {colorize(value, color)}")


def info(msg: str) -> None:
    print(colorize(f"  [*] {msg}", Colors.CYAN))


def success(msg: str) -> None:
    print(colorize(f"  [+] {msg}", Colors.GREEN))


def warn(msg: str) -> None:
    print(colorize(f"  [!] {msg}", Colors.YELLOW))


def error_msg(msg: str) -> None:
    print(colorize(f"  [-] {msg}", Colors.RED))


def prompt(msg: str) -> str:
    return input(colorize(f"  >>> {msg}: ", Colors.MAGENTA)).strip()


# =============================================================================
# SPINNER / PROGRESS
# =============================================================================

class Spinner:
    FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

    def __init__(self, message: str):
        self.message = message
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _spin(self) -> None:
        for frame in itertools.cycle(self.FRAMES):
            if self._stop_event.is_set():
                break
            sys.stdout.write(f"\r  {colorize(frame, Colors.CYAN)} {self.message}  ")
            sys.stdout.flush()
            time.sleep(0.1)
        sys.stdout.write("\r" + " " * (len(self.message) + 10) + "\r")
        sys.stdout.flush()

    def __enter__(self):
        if USE_COLOR:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        else:
            print(f"  ... {self.message}")
        return self

    def __exit__(self, *_):
        self._stop_event.set()
        if self._thread:
            self._thread.join()


class ProgressBar:
    def __init__(self, total: int, label: str = "Progress"):
        self.total = max(total, 1)
        self.label = label
        self.current = 0
        self._lock = threading.Lock()

    def update(self, amount: int = 1) -> None:
        with self._lock:
            self.current = min(self.current + amount, self.total)
            self._render()

    def _render(self) -> None:
        pct = self.current / self.total
        bar_width = 40
        filled = int(bar_width * pct)
        bar = "█" * filled + "░" * (bar_width - filled)
        color = Colors.GREEN if pct == 1.0 else Colors.CYAN
        sys.stdout.write(
            f"\r  {colorize(self.label.ljust(15), Colors.GRAY)} "
            f"[{colorize(bar, color)}] "
            f"{colorize(f'{self.current}/{self.total}', Colors.WHITE)}"
        )
        sys.stdout.flush()
        if self.current >= self.total:
            print()


# =============================================================================
# HARDWARE DETECTION
# =============================================================================

class HardwareDetector:
    @staticmethod
    def get_cpu_model() -> str:
        system = platform.system()
        try:
            if system == "Linux":
                with open("/proc/cpuinfo") as f:
                    for line in f:
                        if "model name" in line:
                            return line.split(":")[1].strip()
            elif system == "Darwin":
                result = subprocess.run(
                    ["sysctl", "-n", "machdep.cpu.brand_string"],
                    capture_output=True, text=True, timeout=5,
                )
                return result.stdout.strip()
            elif system == "Windows":
                result = subprocess.run(
                    ["wmic", "cpu", "get", "name"],
                    capture_output=True, text=True, timeout=5,
                )
                lines = [
                    ln.strip()
                    for ln in result.stdout.splitlines()
                    if ln.strip() and ln.strip() != "Name"
                ]
                return lines[0] if lines else "Unknown"
        except Exception:
            pass
        return platform.processor() or "Unknown CPU"

    @staticmethod
    def get_core_count() -> int:
        try:
            return os.cpu_count() or 1
        except Exception:
            return 1

    @staticmethod
    def get_ram_gb() -> float:
        system = platform.system()
        try:
            if system == "Linux":
                with open("/proc/meminfo") as f:
                    for line in f:
                        if "MemTotal" in line:
                            kb = int(line.split()[1])
                            return round(kb / 1024 / 1024, 1)
            elif system == "Darwin":
                result = subprocess.run(
                    ["sysctl", "-n", "hw.memsize"],
                    capture_output=True, text=True, timeout=5,
                )
                return round(int(result.stdout.strip()) / 1024 ** 3, 1)
            elif system == "Windows":
                result = subprocess.run(
                    ["wmic", "computersystem", "get", "TotalPhysicalMemory"],
                    capture_output=True, text=True, timeout=5,
                )
                lines = [
                    ln.strip()
                    for ln in result.stdout.splitlines()
                    if ln.strip() and not ln.startswith("Total")
                ]
                return round(int(lines[0]) / 1024 ** 3, 1)
        except Exception:
            pass
        return 0.0

    @classmethod
    def detect(cls) -> SystemInfo:
        return SystemInfo(
            cpu_model=cls.get_cpu_model(),
            cores=cls.get_core_count(),
            ram_gb=cls.get_ram_gb(),
            os_name=f"{platform.system()} {platform.release()}",
            python_version=platform.python_version(),
        )


# =============================================================================
# DEPENDENCY MANAGEMENT
# =============================================================================

class DependencyManager:
    @staticmethod
    def check_command(cmd: str) -> bool:
        return shutil.which(cmd) is not None

    @staticmethod
    def get_tool_version(cmd: str) -> str:
        try:
            result = subprocess.run(
                [cmd, "--version"],
                capture_output=True, text=True, timeout=10,
            )
            out = (result.stdout + result.stderr).strip()
            lines = out.splitlines()
            return lines[0] if lines else "unknown"
        except Exception:
            return "unknown"

    @staticmethod
    def install_tool(tool: str, install_cmd: str) -> bool:
        parts = install_cmd.split()
        try:
            info(f"Installing {tool} with: {install_cmd}")
            result = subprocess.run(parts, timeout=120)
            return result.returncode == 0
        except subprocess.TimeoutExpired:
            error_msg(f"Installation of {tool} timed out.")
            return False
        except Exception as e:
            error_msg(f"Failed to install {tool}: {e}")
            return False

    @classmethod
    def check_and_install(cls, tools: dict[str, str]) -> dict[str, bool]:
        results: dict[str, bool] = {}
        for tool, install_cmd in tools.items():
            present = cls.check_command(tool)
            if present:
                results[tool] = True
                logger.info(f"Tool found: {tool}")
            else:
                warn(f"Missing tool: {tool}")
                ans = prompt(f"Install {tool} now? [Y/N]").upper()
                if ans == "Y" and install_cmd:
                    ok = cls.install_tool(tool, install_cmd)
                    results[tool] = ok
                    if ok:
                        success(f"{tool} installed successfully.")
                    else:
                        error_msg(f"Could not install {tool}. Skipping.")
                else:
                    results[tool] = False
                    warn(f"Skipping {tool}.")
        return results

    @classmethod
    def check_python_deps(cls) -> None:
        optional_libs = {
            "requests": "pip install requests",
            "bs4":      "pip install beautifulsoup4",
        }
        for lib, install in optional_libs.items():
            try:
                __import__(lib)
            except ImportError:
                warn(f"Optional library '{lib}' not found. Some features limited.")
                logger.warning(f"Optional library missing: {lib}")


# =============================================================================
# SCAN MODE CONFIGURATION
# =============================================================================

@dataclass
class ScanModeConfig:
    name: str
    workers: int
    timeout_multiplier: float
    description: str
    tool_timeout: int


SCAN_MODES: dict[str, ScanModeConfig] = {
    "Potato": ScanModeConfig(
        name="Potato",
        workers=2,
        timeout_multiplier=2.0,
        description="Minimal parallelism, low resource usage",
        tool_timeout=120,
    ),
    "Balanced": ScanModeConfig(
        name="Balanced",
        workers=4,
        timeout_multiplier=1.5,
        description="Moderate parallelism, stable performance",
        tool_timeout=180,
    ),
    "Beast": ScanModeConfig(
        name="Beast",
        workers=8,
        timeout_multiplier=1.0,
        description="Maximum safe concurrency, full power",
        tool_timeout=300,
    ),
}


def select_scan_mode(cores: int) -> ScanModeConfig:
    section_header("SCAN MODE SELECTION")
    for key, cfg in SCAN_MODES.items():
        print(f"  {colorize(key.ljust(10), Colors.YELLOW)} - {cfg.description}")
    print()

    while True:
        choice = prompt("Select Mode (Potato / Balanced / Beast)").strip().capitalize()
        if choice in SCAN_MODES:
            cfg = SCAN_MODES[choice]
            cfg.workers = min(cfg.workers, max(cores, 1))
            success(f"Mode selected: {cfg.name} ({cfg.workers} workers)")
            logger.info(f"Scan mode: {cfg.name}, workers: {cfg.workers}")
            return cfg
        warn("Invalid selection. Please type Potato, Balanced, or Beast.")


# =============================================================================
# USER INPUT COLLECTION
# =============================================================================

def collect_targets() -> tuple[list[str], list[str]]:
    section_header("TARGET INPUT")
    info("Enter emails separated by spaces (or press Enter to skip):")
    raw_emails = prompt("Emails").strip()
    emails = [e.strip() for e in raw_emails.split() if e.strip() and "@" in e]

    info("Enter usernames separated by spaces (or press Enter to skip):")
    raw_users = prompt("Usernames").strip()
    usernames = [u.strip() for u in raw_users.split() if u.strip()]

    if not emails and not usernames:
        warn("No targets provided. Exiting.")
        sys.exit(0)

    success(f"Collected {len(emails)} email(s) and {len(usernames)} username(s).")
    logger.info(f"Targets: emails={emails}, usernames={usernames}")
    return emails, usernames


# =============================================================================
# CACHE MANAGER
# =============================================================================

class CacheManager:
    def __init__(self, cache_path: Path = CACHE_FILE):
        self.cache_path = cache_path
        self._data: dict = {}
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        if self.cache_path.exists():
            try:
                with open(self.cache_path, encoding="utf-8") as f:
                    self._data = json.load(f)
            except Exception:
                self._data = {}

    def _save(self) -> None:
        try:
            with open(self.cache_path, "w", encoding="utf-8") as f:
                json.dump(self._data, f, indent=2)
        except Exception as e:
            logger.warning(f"Cache save failed: {e}")

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            entry = self._data.get(key)
            if entry:
                if time.time() - entry.get("timestamp", 0) < 86400:
                    return entry.get("value")
        return None

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._data[key] = {"value": value, "timestamp": time.time()}
            self._save()

    @staticmethod
    def make_key(*parts: str) -> str:
        return hashlib.md5("|".join(parts).encode()).hexdigest()


cache = CacheManager()


# =============================================================================
# AVATAR DOWNLOADER
# =============================================================================

class AvatarDownloader:
    """Downloads and caches profile pictures locally."""

    @staticmethod
    def download(url: str, filename: str) -> Optional[str]:
        """Download avatar to AVATARS_DIR. Returns local relative path or None."""
        if not url:
            return None
        AVATARS_DIR.mkdir(exist_ok=True, parents=True)
        # Sanitize filename
        safe_name = re.sub(r"[^\w\-.]", "_", filename) + ".jpg"
        dest = AVATARS_DIR / safe_name
        if dest.exists():
            return f"avatars/{safe_name}"
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (compatible; OSINT-Audit/3.0)"},
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                if response.status == 200:
                    content_type = response.headers.get("Content-Type", "")
                    if "image" in content_type or url.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp")):
                        with open(dest, "wb") as f:
                            f.write(response.read())
                        logger.info(f"Avatar downloaded: {safe_name}")
                        return f"avatars/{safe_name}"
        except Exception as e:
            logger.debug(f"Avatar download failed for {url}: {e}")
        return None

    @classmethod
    def download_for_account(cls, acc: AccountRecord) -> Optional[str]:
        """Download avatar for an AccountRecord, return local path."""
        url = acc.get_avatar_url()
        if not url:
            return None
        identifier = f"{acc.platform}_{acc.username or acc.email}"
        return cls.download(url, identifier)


# =============================================================================
# TOOL RESULT
# =============================================================================

class ToolResult:
    def __init__(self, tool: str, target: str, target_type: str):
        self.tool = tool
        self.target = target
        self.target_type = target_type   # "email" | "username"
        self.raw_output: str = ""
        self.accounts: list[AccountRecord] = []
        self.success: bool = False
        self.error: str = ""
        self.duration: float = 0.0

    def to_dict(self) -> dict:
        return {
            "tool":                self.tool,
            "target":              self.target,
            "target_type":         self.target_type,
            "success":             self.success,
            "error":               self.error,
            "duration":            round(self.duration, 2),
            "accounts_found":      len(self.accounts),
            "raw_output_snippet":  self.raw_output[:500] if self.raw_output else "",
        }


# =============================================================================
# SUBPROCESS HELPER
# =============================================================================

def run_subprocess_tool(
    cmd: list[str],
    timeout: int = 300,
    cwd: Optional[Path] = None,
) -> tuple[str, str, int]:
    """Run a subprocess and return (stdout, stderr, returncode)."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        logger.warning(f"Command timed out: {' '.join(cmd)}")
        return "", "TIMEOUT", -1
    except FileNotFoundError:
        return "", f"COMMAND_NOT_FOUND: {cmd[0]}", -2
    except Exception as e:
        logger.error(f"Subprocess error for {cmd}: {e}")
        return "", str(e), -3


# =============================================================================
# URL UTILITIES
# =============================================================================

def clean_url(raw: str) -> str:
    """Ensure URL is well-formed and stripped of trailing junk."""
    if not raw:
        return ""
    raw = raw.strip().rstrip(".,;)")
    if not raw.startswith("http"):
        raw = "https://" + raw
    return raw


def platform_to_url(platform_name: str, username: str = "", email: str = "") -> str:
    """Build a best-effort profile URL from platform name + identifier."""
    slug = platform_name.lower().strip()
    uname = username.strip() or email.strip()

    known: dict[str, str] = {
        "twitter":      f"https://twitter.com/{uname}",
        "x":            f"https://x.com/{uname}",
        "instagram":    f"https://www.instagram.com/{uname}/",
        "facebook":     f"https://www.facebook.com/{uname}",
        "linkedin":     f"https://www.linkedin.com/in/{uname}",
        "github":       f"https://github.com/{uname}",
        "gitlab":       f"https://gitlab.com/{uname}",
        "tiktok":       f"https://www.tiktok.com/@{uname}",
        "youtube":      f"https://www.youtube.com/@{uname}",
        "reddit":       f"https://www.reddit.com/user/{uname}",
        "pinterest":    f"https://www.pinterest.com/{uname}/",
        "tumblr":       f"https://{uname}.tumblr.com/",
        "medium":       f"https://medium.com/@{uname}",
        "twitch":       f"https://www.twitch.tv/{uname}",
        "soundcloud":   f"https://soundcloud.com/{uname}",
        "deviantart":   f"https://www.deviantart.com/{uname}",
        "patreon":      f"https://www.patreon.com/{uname}",
        "keybase":      f"https://keybase.io/{uname}",
        "steam":        f"https://steamcommunity.com/id/{uname}",
        "flickr":       f"https://www.flickr.com/people/{uname}/",
        "vimeo":        f"https://vimeo.com/{uname}",
        "behance":      f"https://www.behance.net/{uname}",
        "dribbble":     f"https://dribbble.com/{uname}",
        "codepen":      f"https://codepen.io/{uname}",
        "replit":       f"https://replit.com/@{uname}",
        "dockerhub":    f"https://hub.docker.com/u/{uname}",
        "pypi":         f"https://pypi.org/user/{uname}/",
        "npm":          f"https://www.npmjs.com/~{uname}",
        "hackernews":   f"https://news.ycombinator.com/user?id={uname}",
        "producthunt":  f"https://www.producthunt.com/@{uname}",
        "aboutme":      f"https://about.me/{uname}",
    }

    if slug in known and uname:
        return known[slug]

    # Generic fallback
    if uname:
        if "." in slug:
            return f"https://{slug}"
        return f"https://{slug}.com/{uname}"

    return ""


# =============================================================================
# TOOL RUNNERS
# =============================================================================

class HolehRunner:
    """Runs holehe — checks email against hundreds of sites."""

    @staticmethod
    def parse_output(raw: str, email: str) -> list[AccountRecord]:
        accounts: list[AccountRecord] = []
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            # holehe marks found accounts with [+] / ✔ / ✓
            if re.search(r"\[\+\]|✔|✓", stripped):
                # Remove markers to get platform name
                clean = re.sub(r"[\[\]+✔✓\[\-\]✗✘\s]+", " ", stripped).strip()
                words = clean.split()
                platform_name = words[0] if words else "Unknown"

                url_match = re.search(r"https?://\S+", stripped)
                if url_match:
                    url = clean_url(url_match.group(0))
                else:
                    url = platform_to_url(platform_name, email=email)

                if platform_name and platform_name.lower() not in ("email", "unknown", ""):
                    accounts.append(AccountRecord(
                        platform=platform_name,
                        url=url,
                        email=email,
                        source_tool="holehe",
                        confidence=85,
                        status="found",
                    ))
        return accounts

    @classmethod
    def run(cls, email: str, timeout: int = 180) -> ToolResult:
        result = ToolResult("holehe", email, "email")
        start = time.time()
        logger.info(f"holehe: scanning {email}")

        ck = cache.make_key("holehe", email)
        cached = cache.get(ck)
        if cached:
            result.accounts = [AccountRecord(**a) for a in cached]
            result.success = True
            return result

        stdout, stderr, rc = run_subprocess_tool(
            ["holehe", "--only-used", email], timeout=timeout
        )
        result.duration = time.time() - start
        result.raw_output = stdout + stderr

        if rc == -2:
            result.error = "holehe not installed"
        elif rc == -1:
            result.error = "holehe timed out"
        else:
            result.success = True
            result.accounts = cls.parse_output(stdout, email)
            cache.set(ck, [a.to_dict() for a in result.accounts])

        logger.info(f"holehe: {email} → {len(result.accounts)} accounts (rc={rc})")
        return result


class MaigretRunner:
    """Runs maigret for deep username/email OSINT."""

    @staticmethod
    def parse_json_output(
        json_path: Path, target: str, target_type: str
    ) -> list[AccountRecord]:
        accounts: list[AccountRecord] = []
        if not json_path.exists():
            return accounts
        try:
            with open(json_path, encoding="utf-8") as f:
                data = json.load(f)

            for site_name, site_data in data.items():
                if not isinstance(site_data, dict):
                    continue
                status = site_data.get("status", {})
                status_id = (
                    status.get("id", "") if isinstance(status, dict) else str(status)
                )
                if status_id.upper() in ("CLAIMED", "FOUND"):
                    raw_url = site_data.get("url_user") or site_data.get("url") or ""
                    url = clean_url(raw_url) if raw_url else platform_to_url(
                        site_name,
                        username=target if target_type == "username" else "",
                    )
                    avatar = site_data.get("picture", "")
                    accounts.append(AccountRecord(
                        platform=site_name,
                        url=url,
                        username=target if target_type == "username" else "",
                        email=target if target_type == "email" else "",
                        source_tool="maigret",
                        confidence=88,
                        status="found",
                        metadata={
                            "tags":       site_data.get("tags", []),
                            "country":    site_data.get("country", ""),
                            "avatar_url": avatar,
                        },
                    ))
        except Exception as e:
            logger.warning(f"maigret JSON parse error: {e}")
        return accounts

    @classmethod
    def run(cls, target: str, target_type: str, timeout: int = 300) -> ToolResult:
        result = ToolResult("maigret", target, target_type)
        start = time.time()
        logger.info(f"maigret: scanning {target}")

        ck = cache.make_key("maigret", target)
        cached = cache.get(ck)
        if cached:
            result.accounts = [AccountRecord(**a) for a in cached]
            result.success = True
            return result

        RESULTS_DIR.mkdir(exist_ok=True, parents=True)
        safe_target = re.sub(r"[^\w\-@.]", "_", target)
        json_output = RESULTS_DIR / f"maigret_{safe_target}.json"

        cmd = [
            "maigret", target,
            "--json", str(json_output),
            "--no-progressbar",
        ]
        stdout, stderr, rc = run_subprocess_tool(cmd, timeout=timeout)
        result.duration = time.time() - start
        result.raw_output = stdout + stderr

        if rc == -2:
            result.error = "maigret not installed"
        elif rc == -1:
            result.error = "maigret timed out"
        else:
            result.success = True
            result.accounts = cls.parse_json_output(json_output, target, target_type)
            cache.set(ck, [a.to_dict() for a in result.accounts])

        logger.info(f"maigret: {target} → {len(result.accounts)} accounts (rc={rc})")
        return result


class SherlockRunner:
    """Runs sherlock for username lookups."""

    @staticmethod
    def parse_output(raw: str, username: str) -> list[AccountRecord]:
        accounts: list[AccountRecord] = []
        for line in raw.splitlines():
            line = line.strip()
            url_match = re.search(r"https?://\S+", line)
            if url_match and ("[+]" in line or "✔" in line or "found" in line.lower()):
                url = clean_url(url_match.group(0))
                try:
                    parsed = urllib.parse.urlparse(url)
                    domain_parts = parsed.netloc.replace("www.", "").split(".")
                    platform_name = domain_parts[0].capitalize() if domain_parts else "Unknown"
                except Exception:
                    platform_name = "Unknown"

                # Attempt avatar
                avatar = PLATFORM_AVATAR_PATTERNS.get(platform_name.lower(), "")
                if avatar:
                    avatar = avatar.format(username=username)

                accounts.append(AccountRecord(
                    platform=platform_name,
                    url=url,
                    username=username,
                    source_tool="sherlock",
                    confidence=80,
                    status="found",
                    metadata={"avatar_url": avatar} if avatar else {},
                ))
        return accounts

    @classmethod
    def run(cls, username: str, timeout: int = 240) -> ToolResult:
        result = ToolResult("sherlock", username, "username")
        start = time.time()
        logger.info(f"sherlock: scanning {username}")

        ck = cache.make_key("sherlock", username)
        cached = cache.get(ck)
        if cached:
            result.accounts = [AccountRecord(**a) for a in cached]
            result.success = True
            return result

        cmd = ["sherlock", username, "--print-found", "--no-color"]
        stdout, stderr, rc = run_subprocess_tool(cmd, timeout=timeout)
        result.duration = time.time() - start
        result.raw_output = stdout + stderr

        if rc == -2:
            result.error = "sherlock not installed"
        elif rc == -1:
            result.error = "sherlock timed out"
        else:
            result.success = True
            result.accounts = cls.parse_output(stdout, username)
            cache.set(ck, [a.to_dict() for a in result.accounts])

        logger.info(f"sherlock: {username} → {len(result.accounts)} accounts (rc={rc})")
        return result


class SocialscanRunner:
    """Runs socialscan to check email/username availability."""

    @staticmethod
    def _parse_json(
        raw_json: str, target: str, target_type: str
    ) -> list[AccountRecord]:
        """Parse JSON output from socialscan."""
        accounts: list[AccountRecord] = []
        try:
            data = json.loads(raw_json)
            items = data if isinstance(data, list) else data.get("results", [])
            for item in items:
                if not isinstance(item, dict):
                    continue
                if item.get("available") is False or item.get("claimed") is True:
                    raw_url = item.get("url", "")
                    svc = item.get("service", "Unknown")
                    url = clean_url(raw_url) if raw_url else platform_to_url(
                        svc,
                        username=target if target_type == "username" else "",
                        email=target if target_type == "email" else "",
                    )
                    accounts.append(AccountRecord(
                        platform=svc,
                        url=url,
                        username=target if target_type == "username" else "",
                        email=target if target_type == "email" else "",
                        source_tool="socialscan",
                        confidence=78,
                        status="claimed",
                    ))
        except (json.JSONDecodeError, TypeError, KeyError):
            pass
        return accounts

    @staticmethod
    def _parse_text(
        raw: str, target: str, target_type: str
    ) -> list[AccountRecord]:
        """Fallback text parser for socialscan output."""
        accounts: list[AccountRecord] = []
        for line in raw.splitlines():
            line = line.strip()
            if re.search(r"claimed|taken|exists", line, re.IGNORECASE):
                parts = line.split()
                platform_name = parts[0] if parts else "Unknown"
                url = platform_to_url(
                    platform_name,
                    username=target if target_type == "username" else "",
                    email=target if target_type == "email" else "",
                )
                accounts.append(AccountRecord(
                    platform=platform_name,
                    url=url,
                    username=target if target_type == "username" else "",
                    email=target if target_type == "email" else "",
                    source_tool="socialscan",
                    confidence=75,
                    status="claimed",
                ))
        return accounts

    @classmethod
    def run(cls, target: str, target_type: str, timeout: int = 120) -> ToolResult:
        result = ToolResult("socialscan", target, target_type)
        start = time.time()
        logger.info(f"socialscan: scanning {target}")

        ck = cache.make_key("socialscan", target)
        cached = cache.get(ck)
        if cached:
            result.accounts = [AccountRecord(**a) for a in cached]
            result.success = True
            return result

        cmd = ["socialscan", target, "--json"]
        stdout, stderr, rc = run_subprocess_tool(cmd, timeout=timeout)
        result.duration = time.time() - start
        result.raw_output = stdout + stderr

        if rc == -2:
            result.error = "socialscan not installed"
        elif rc == -1:
            result.error = "socialscan timed out"
        else:
            result.success = True
            # Try JSON first, fall back to text
            parsed = cls._parse_json(stdout, target, target_type)
            if not parsed:
                parsed = cls._parse_text(stdout, target, target_type)
            result.accounts = parsed
            cache.set(ck, [a.to_dict() for a in result.accounts])

        logger.info(f"socialscan: {target} → {len(result.accounts)} accounts (rc={rc})")
        return result


# =============================================================================
# BUILT-IN LIGHTWEIGHT COLLECTORS
# =============================================================================

class HTTPChecker:
    """Lightweight HTTP-based username checker using common URL patterns."""

    PLATFORMS: dict[str, str] = {
        "GitHub":      "https://github.com/{username}",
        "GitLab":      "https://gitlab.com/{username}",
        "Twitter":     "https://twitter.com/{username}",
        "Instagram":   "https://www.instagram.com/{username}/",
        "Reddit":      "https://www.reddit.com/user/{username}",
        "Pinterest":   "https://www.pinterest.com/{username}/",
        "Tumblr":      "https://{username}.tumblr.com/",
        "Medium":      "https://medium.com/@{username}",
        "Twitch":      "https://www.twitch.tv/{username}",
        "YouTube":     "https://www.youtube.com/@{username}",
        "LinkedIn":    "https://www.linkedin.com/in/{username}",
        "TikTok":      "https://www.tiktok.com/@{username}",
        "SoundCloud":  "https://soundcloud.com/{username}",
        "DeviantArt":  "https://www.deviantart.com/{username}",
        "Patreon":     "https://www.patreon.com/{username}",
        "Keybase":     "https://keybase.io/{username}",
        "HackerNews":  "https://news.ycombinator.com/user?id={username}",
        "Steam":       "https://steamcommunity.com/id/{username}",
        "Flickr":      "https://www.flickr.com/people/{username}/",
        "Vimeo":       "https://vimeo.com/{username}",
        "Behance":     "https://www.behance.net/{username}",
        "Dribbble":    "https://dribbble.com/{username}",
        "ProductHunt": "https://www.producthunt.com/@{username}",
        "AboutMe":     "https://about.me/{username}",
        "DockerHub":   "https://hub.docker.com/u/{username}",
        "PyPI":        "https://pypi.org/user/{username}/",
        "NPM":         "https://www.npmjs.com/~{username}",
        "Codepen":     "https://codepen.io/{username}",
        "Replit":      "https://replit.com/@{username}",
        "Mastodon":    "https://mastodon.social/@{username}",
        "Bluesky":     "https://bsky.app/profile/{username}.bsky.social",
        "Substack":    "https://{username}.substack.com",
        "Hashnode":    "https://hashnode.com/@{username}",
        "DEV.to":      "https://dev.to/{username}",
        "Lobsters":    "https://lobste.rs/u/{username}",
        "Wattpad":     "https://www.wattpad.com/user/{username}",
        "Hackerone":   "https://hackerone.com/{username}",
        "Bugcrowd":    "https://bugcrowd.com/{username}",
        "Fiverr":      "https://www.fiverr.com/{username}",
        "Upwork":      "https://www.upwork.com/freelancers/~{username}",
    }

    NOT_FOUND_INDICATORS = [
        "404", "not found", "page not found", "user not found",
        "doesn't exist", "does not exist", "no user", "account suspended",
        "isn't available", "no longer available", "this page isn't available",
    ]

    FOUND_INDICATORS = [
        "og:url", "og:title", "profile", "followers", "following",
        "joined", "member since", "posts", "repositories",
    ]

    @classmethod
    def check_url(
        cls, url: str, platform: str, username: str
    ) -> Optional[AccountRecord]:
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/122.0 Safari/537.36"
                    ),
                    "Accept": "text/html,application/xhtml+xml",
                },
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                if response.status != 200:
                    return None
                body = response.read(8192).decode("utf-8", errors="ignore").lower()
                for indicator in cls.NOT_FOUND_INDICATORS:
                    if indicator in body:
                        return None
                confidence = 60
                for indicator in cls.FOUND_INDICATORS:
                    if indicator in body:
                        confidence += 5
                confidence = min(confidence, 85)

                # Try to pick up avatar from og:image
                avatar = ""
                og_img = re.search(
                    r'property=["\']og:image["\'][^>]*content=["\']([^"\']+)["\']', body
                )
                if not og_img:
                    og_img = re.search(
                        r'content=["\']([^"\']+)["\'][^>]*property=["\']og:image["\']', body
                    )
                if og_img:
                    avatar = og_img.group(1)

                # Platform-specific avatar patterns
                if not avatar and platform.lower() in PLATFORM_AVATAR_PATTERNS:
                    avatar = PLATFORM_AVATAR_PATTERNS[platform.lower()].format(username=username)

                return AccountRecord(
                    platform=platform,
                    url=url,
                    username=username,
                    source_tool="http_checker",
                    confidence=confidence,
                    status="found",
                    metadata={"avatar_url": avatar} if avatar else {},
                )
        except urllib.error.HTTPError:
            return None
        except Exception:
            return None

    @classmethod
    def run(cls, username: str, workers: int = 4) -> ToolResult:
        result = ToolResult("http_checker", username, "username")
        start = time.time()

        ck = cache.make_key("http_checker", username)
        cached = cache.get(ck)
        if cached:
            result.accounts = [AccountRecord(**a) for a in cached]
            result.success = True
            return result

        info(f"HTTP checker: probing {len(cls.PLATFORMS)} platforms for '{username}'")

        def check(item: tuple[str, str]) -> Optional[AccountRecord]:
            platform_name, url_template = item
            url = url_template.format(username=username)
            return cls.check_url(url, platform_name, username)

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(check, item): item
                for item in cls.PLATFORMS.items()
            }
            for future in concurrent.futures.as_completed(futures):
                try:
                    acc = future.result()
                    if acc:
                        result.accounts.append(acc)
                except Exception as e:
                    logger.debug(f"HTTP check error: {e}")

        result.duration = time.time() - start
        result.success = True
        cache.set(ck, [a.to_dict() for a in result.accounts])
        logger.info(f"http_checker: {username} → {len(result.accounts)} accounts")
        return result


class GravatarChecker:
    """Check Gravatar for email-based profile data and avatar."""

    @classmethod
    def run(cls, email: str) -> ToolResult:
        result = ToolResult("gravatar", email, "email")
        start = time.time()

        email_hash = hashlib.md5(email.lower().strip().encode()).hexdigest()
        profile_url = f"https://www.gravatar.com/{email_hash}.json"
        avatar_url   = f"https://www.gravatar.com/avatar/{email_hash}?d=404&s=200"

        try:
            req = urllib.request.Request(
                profile_url,
                headers={"User-Agent": "OSINT-Audit/3.0"},
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                if response.status == 200:
                    data  = json.loads(response.read().decode())
                    entry = data.get("entry", [{}])[0]
                    display_name = entry.get("displayName", "")
                    pref_user    = entry.get("preferredUsername", "")
                    profile_link = entry.get(
                        "profileUrl", f"https://gravatar.com/{pref_user}"
                    )
                    result.accounts.append(AccountRecord(
                        platform="Gravatar",
                        url=profile_link,
                        email=email,
                        username=pref_user,
                        source_tool="gravatar",
                        confidence=90,
                        status="found",
                        metadata={
                            "display_name": display_name,
                            "avatar_url":   avatar_url,
                            "about_me":     entry.get("aboutMe", ""),
                            "location":     entry.get("currentLocation", ""),
                        },
                    ))
                    result.success = True
        except urllib.error.HTTPError as e:
            if e.code == 404:
                result.success = True
            else:
                result.error = str(e)
        except Exception as e:
            result.error = str(e)
            logger.debug(f"Gravatar check error: {e}")

        result.duration = time.time() - start
        return result


class HaveIBeenPwnedChecker:
    """Check HIBP for breach data."""

    @classmethod
    def check_email_breaches(cls, email: str) -> ToolResult:
        result = ToolResult("hibp", email, "email")
        start = time.time()

        ck = cache.make_key("hibp", email)
        cached = cache.get(ck)
        if cached is not None:
            result.accounts = [AccountRecord(**a) for a in cached]
            result.success = True
            return result

        encoded = urllib.parse.quote(email)
        url = (
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{encoded}"
            f"?truncateResponse=false"
        )
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent":  "OSINT-Audit/3.0",
                    "hibp-api-key": "",   # API key needed for v3
                },
            )
            with urllib.request.urlopen(req, timeout=15) as response:
                if response.status == 200:
                    breaches = json.loads(response.read().decode())
                    for breach in breaches:
                        domain = breach.get("Domain", "")
                        domain_url = f"https://{domain}" if domain and "." in domain else domain
                        result.accounts.append(AccountRecord(
                            platform=f"BREACH: {breach.get('Name', 'Unknown')}",
                            url=domain_url,
                            email=email,
                            source_tool="hibp",
                            confidence=95,
                            status="breached",
                            metadata={
                                "breach_date":  breach.get("BreachDate", ""),
                                "pwn_count":    breach.get("PwnCount", 0),
                                "data_classes": breach.get("DataClasses", []),
                                "description":  breach.get("Description", ""),
                                "logo_path":    breach.get("LogoPath", ""),
                                "avatar_url":   breach.get("LogoPath", ""),
                            },
                        ))
                    result.success = True
        except urllib.error.HTTPError as e:
            if e.code == 404:
                result.success = True
            elif e.code == 401:
                result.error = "HIBP API key required"
                warn("HIBP email breach check requires an API key. Skipping.")
            elif e.code == 429:
                result.error = "HIBP rate limited"
                warn("HIBP rate limited. Waiting...")
                time.sleep(2)
        except Exception as e:
            result.error = str(e)
            logger.debug(f"HIBP check error: {e}")

        result.duration = time.time() - start
        if result.success:
            cache.set(ck, [a.to_dict() for a in result.accounts])
        return result


class PublicRecordsChecker:
    """Check publicly available social profile APIs."""

    GITHUB_API = "https://api.github.com/users/{username}"

    @classmethod
    def check_github(cls, username: str) -> Optional[AccountRecord]:
        try:
            url = cls.GITHUB_API.format(username=username)
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "OSINT-Audit/3.0",
                    "Accept":     "application/vnd.github.v3+json",
                },
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                if response.status == 200:
                    data = json.loads(response.read().decode())
                    return AccountRecord(
                        platform="GitHub",
                        url=data.get("html_url", f"https://github.com/{username}"),
                        username=username,
                        source_tool="github_api",
                        confidence=95,
                        status="found",
                        metadata={
                            "name":             data.get("name", ""),
                            "bio":              data.get("bio", ""),
                            "public_repos":     data.get("public_repos", 0),
                            "followers":        data.get("followers", 0),
                            "following":        data.get("following", 0),
                            "created_at":       data.get("created_at", ""),
                            "avatar_url":       data.get("avatar_url", ""),
                            "location":         data.get("location", ""),
                            "company":          data.get("company", ""),
                            "blog":             data.get("blog", ""),
                            "email":            data.get("email", ""),
                            "hireable":         data.get("hireable", False),
                            "twitter_username": data.get("twitter_username", ""),
                        },
                    )
        except urllib.error.HTTPError as e:
            if e.code == 403:
                logger.warning("GitHub API rate limited")
        except Exception as e:
            logger.debug(f"GitHub API error: {e}")
        return None

    @classmethod
    def run(cls, username: str) -> ToolResult:
        result = ToolResult("public_apis", username, "username")
        start = time.time()

        gh = cls.check_github(username)
        if gh:
            result.accounts.append(gh)

        result.success = True
        result.duration = time.time() - start
        return result


# =============================================================================
# SCAN ORCHESTRATOR
# =============================================================================

class ScanOrchestrator:
    def __init__(
        self,
        emails: list[str],
        usernames: list[str],
        mode: ScanModeConfig,
        available_tools: dict[str, bool],
    ):
        self.emails         = emails
        self.usernames      = usernames
        self.mode           = mode
        self.available_tools = available_tools
        self.all_results:   list[ToolResult] = []
        self._lock          = threading.Lock()
        self.progress: Optional[ProgressBar] = None

    def _add_result(self, result: ToolResult) -> None:
        with self._lock:
            self.all_results.append(result)
            if self.progress:
                self.progress.update(1)

    def _run_email_tools(self, email: str) -> None:
        self._add_result(GravatarChecker.run(email))
        self._add_result(HaveIBeenPwnedChecker.check_email_breaches(email))

        if self.available_tools.get("holehe"):
            self._add_result(HolehRunner.run(email, timeout=self.mode.tool_timeout))
        if self.available_tools.get("maigret"):
            self._add_result(
                MaigretRunner.run(email, "email", timeout=self.mode.tool_timeout)
            )
        if self.available_tools.get("socialscan"):
            self._add_result(
                SocialscanRunner.run(email, "email", timeout=self.mode.tool_timeout)
            )

    def _run_username_tools(self, username: str) -> None:
        self._add_result(HTTPChecker.run(username, workers=self.mode.workers))
        self._add_result(PublicRecordsChecker.run(username))

        if self.available_tools.get("sherlock"):
            self._add_result(SherlockRunner.run(username, timeout=self.mode.tool_timeout))
        if self.available_tools.get("maigret"):
            self._add_result(
                MaigretRunner.run(username, "username", timeout=self.mode.tool_timeout)
            )
        if self.available_tools.get("socialscan"):
            self._add_result(
                SocialscanRunner.run(username, "username", timeout=self.mode.tool_timeout)
            )

    def _count_tasks(self) -> int:
        email_tools = 2 + sum(
            1 for t in ["holehe", "maigret", "socialscan"]
            if self.available_tools.get(t)
        )
        user_tools = 2 + sum(
            1 for t in ["sherlock", "maigret", "socialscan"]
            if self.available_tools.get(t)
        )
        return len(self.emails) * email_tools + len(self.usernames) * user_tools

    def run(self) -> list[ToolResult]:
        total = max(self._count_tasks(), 1)
        section_header("SCAN EXECUTION")
        self.progress = ProgressBar(total=total, label="Scanning")

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.mode.workers
        ) as executor:
            futures = []
            for email in self.emails:
                futures.append(executor.submit(self._run_email_tools, email))
            for username in self.usernames:
                futures.append(executor.submit(self._run_username_tools, username))

            for future in concurrent.futures.as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    logger.error(f"Scan task error: {e}")

        print()
        success(f"Scan complete — {len(self.all_results)} tool result(s) collected.")
        return self.all_results


# =============================================================================
# DATA NORMALIZATION & DEDUPLICATION
# =============================================================================

class DataNormalizer:
    @staticmethod
    def normalize_url(url: str) -> str:
        if not url:
            return ""
        url = url.strip().rstrip("/")
        if not url.startswith("http"):
            url = "https://" + url
        return url.lower()

    @staticmethod
    def compute_confidence(
        accounts: list[AccountRecord],
    ) -> list[AccountRecord]:
        url_groups: dict[str, list[AccountRecord]] = defaultdict(list)
        for acc in accounts:
            key = DataNormalizer.normalize_url(acc.url)
            if not key:
                key = f"{acc.platform.lower()}::{acc.username or acc.email}"
            url_groups[key].append(acc)

        result: list[AccountRecord] = []
        for key, group in url_groups.items():
            best = max(group, key=lambda a: a.confidence)
            boost = min(len(group) * 5, 15)
            best.confidence = min(best.confidence + boost, 99)
            for acc in group:
                if acc is best:
                    continue
                # Merge metadata — prefer existing values
                for k, v in acc.metadata.items():
                    if k not in best.metadata or not best.metadata[k]:
                        best.metadata[k] = v
                if not best.username and acc.username:
                    best.username = acc.username
                if not best.email and acc.email:
                    best.email = acc.email
            result.append(best)
        return result

    @staticmethod
    def assign_confidence_label(score: int) -> str:
        if score >= CONFIDENCE_THRESHOLDS["HIGH"]:
            return "HIGH"
        elif score >= CONFIDENCE_THRESHOLDS["MEDIUM"]:
            return "MEDIUM"
        return "LOW"

    @classmethod
    def build_master_json(
        cls,
        emails: list[str],
        usernames: list[str],
        tool_results: list[ToolResult],
        scan_info: ScanInfo,
        system_info: SystemInfo,
        mode: ScanModeConfig,
    ) -> dict:
        all_accounts: list[AccountRecord] = []
        tool_summaries: list[dict] = []
        errors: list[dict] = []

        for tr in tool_results:
            all_accounts.extend(tr.accounts)
            if tr.error:
                errors.append({
                    "tool":   tr.tool,
                    "target": tr.target,
                    "error":  tr.error,
                })
            tool_summaries.append(tr.to_dict())

        deduped = cls.compute_confidence(all_accounts)
        deduped.sort(key=lambda a: a.confidence, reverse=True)

        breaches       = [a for a in deduped if a.status == "breached"]
        found_accounts = [a for a in deduped if a.status != "breached"]

        platform_counts: dict[str, int] = defaultdict(int)
        for a in found_accounts:
            platform_counts[a.platform] += 1

        confidence_dist = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for a in found_accounts:
            confidence_dist[cls.assign_confidence_label(a.confidence)] += 1

        tools_used = sorted({tr.tool for tr in tool_results if tr.success})

        scan_info.errors    = errors
        scan_info.end_time  = datetime.now(timezone.utc).isoformat()
        scan_info.duration_seconds = (
            datetime.fromisoformat(scan_info.end_time) -
            datetime.fromisoformat(scan_info.start_time)
        ).total_seconds()

        return {
            "scan_info": {
                **scan_info.to_dict(),
                "mode":       mode.name,
                "tools_used": tools_used,
            },
            "system_info": system_info.to_dict(),
            "emails":      emails,
            "usernames":   usernames,
            "accounts":    [a.to_dict() for a in found_accounts],
            "breaches":    [b.to_dict() for b in breaches],
            "tool_summaries": tool_summaries,
            "statistics": {
                "total_accounts_found":  len(found_accounts),
                "total_breaches":        len(breaches),
                "unique_platforms":      len(set(a.platform for a in found_accounts)),
                "platform_breakdown":    dict(
                    sorted(platform_counts.items(), key=lambda x: x[1], reverse=True)
                ),
                "confidence_distribution": confidence_dist,
                "emails_scanned":          len(emails),
                "usernames_scanned":       len(usernames),
                "tools_run":               len(tools_used),
                "scan_duration_seconds":   scan_info.duration_seconds,
            },
            "generator":    f"MasterOSINT v{VERSION}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }


# =============================================================================
# AVATAR DOWNLOAD PASS
# =============================================================================

def download_all_avatars(master_json: dict) -> dict:
    """
    Download avatars for all accounts, update local_avatar_path in metadata.
    Returns updated master_json.
    """
    accounts = master_json.get("accounts", [])
    breaches = master_json.get("breaches", [])

    def process(acc_dict: dict) -> dict:
        acc = AccountRecord(**acc_dict)
        local_path = AvatarDownloader.download_for_account(acc)
        if local_path:
            acc_dict["metadata"]["local_avatar_path"] = local_path
        return acc_dict

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        master_json["accounts"] = list(executor.map(process, accounts))
        master_json["breaches"] = list(executor.map(process, breaches))

    return master_json


# =============================================================================
# HTML REPORT GENERATOR — FULL REWRITE WITH PROFILE IMAGES
# =============================================================================

class HTMLReportGenerator:
    @staticmethod
    def _safe(value: Any) -> str:
        """HTML-escape a value for inline use."""
        return html_module.escape(str(value or ""))

    @classmethod
    def generate(cls, master_json: dict) -> str:
        stats     = master_json.get("statistics", {})
        scan_info = master_json.get("scan_info", {})
        accounts  = master_json.get("accounts", [])
        breaches  = master_json.get("breaches", [])

        # Embed JSON (safe for inline <script>)
        json_data = json.dumps(master_json, ensure_ascii=False).replace(
            "</script>", "<\\/script>"
        )

        # ── Profile Pictures Gallery ────────────────────────────────────────
        gallery_cards = ""
        accounts_with_avatar = [
            a for a in accounts
            if a.get("metadata", {}).get("avatar_url")
               or a.get("metadata", {}).get("local_avatar_path")
        ]

        for acc in accounts_with_avatar:
            meta    = acc.get("metadata", {})
            local   = meta.get("local_avatar_path", "")
            remote  = meta.get("avatar_url", "")
            img_src = local if local else remote
            url     = acc.get("url", "")
            plat    = cls._safe(acc.get("platform", "Unknown"))
            uname   = cls._safe(acc.get("username") or acc.get("email") or "")
            conf    = acc.get("confidence", 0)
            conf_cls = (
                "conf-high" if conf >= 80
                else "conf-medium" if conf >= 50
                else "conf-low"
            )
            url_display = cls._safe(url)
            gallery_cards += f"""
            <div class="profile-card">
                <img
                    src="{cls._safe(img_src)}"
                    class="profile-avatar"
                    alt="{plat} avatar"
                    onerror="this.src='data:image/svg+xml,%3Csvg xmlns=\\'http://www.w3.org/2000/svg\\' width=\\'80\\' height=\\'80\\'%3E%3Crect width=\\'80\\' height=\\'80\\' fill=\\'%23e2e8f0\\'/%3E%3Ctext x=\\'50%25\\' y=\\'55%25\\' dominant-baseline=\\'middle\\' text-anchor=\\'middle\\' font-size=\\'32\\' fill=\\'%2394a3b8\\'%3E{plat[0].upper() if plat else '?'}%3C/text%3E%3C/svg%3E'"
                >
                <div class="profile-platform">{plat}</div>
                <div class="profile-username">{uname}</div>
                <span class="badge {conf_cls}">{conf}%</span>
                <div class="profile-url">
                    <a href="{cls._safe(url)}" target="_blank" rel="noopener noreferrer">
                        {url_display[:50]}{"…" if len(url_display) > 50 else ""}
                    </a>
                </div>
            </div>"""

        # ── Accounts Table Rows (static fallback; JS renders live) ─────────
        # (rows are rendered via JS renderTable(); we just need the container)

        # ── Breaches Section ───────────────────────────────────────────────
        breach_rows = ""
        for b in breaches:
            meta  = b.get("metadata", {})
            name  = cls._safe(b.get("platform", "Unknown").replace("BREACH: ", ""))
            email = cls._safe(b.get("email", ""))
            bdate = cls._safe(meta.get("breach_date", "N/A"))
            cnt   = f"{meta.get('pwn_count', 0):,}"
            dc    = cls._safe(", ".join(meta.get("data_classes", [])))
            logo  = meta.get("local_avatar_path") or meta.get("logo_path") or meta.get("avatar_url", "")
            logo_tag = (
                f'<img src="{cls._safe(logo)}" class="breach-logo" alt="{name} logo">'
                if logo else ""
            )
            breach_rows += f"""
            <tr>
                <td>{logo_tag} {name}</td>
                <td>{email}</td>
                <td>{bdate}</td>
                <td>{cnt}</td>
                <td style="font-size:0.8rem">{dc}</td>
            </tr>"""

        # ── Top Platforms Bar Chart (pure CSS) ─────────────────────────────
        platform_bd   = stats.get("platform_breakdown", {})
        top_platforms = list(platform_bd.items())[:10]
        max_count     = max((v for _, v in top_platforms), default=1)

        bars = ""
        for plat_name, count in top_platforms:
            pct = int(count / max_count * 100)
            bars += f"""
            <div class="bar-row">
                <span class="bar-label">{cls._safe(plat_name)}</span>
                <div class="bar-track">
                    <div class="bar-fill" style="width:{pct}%"></div>
                </div>
                <span class="bar-count">{count}</span>
            </div>"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"/>
    <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
    <title>OSINT Report — {cls._safe(scan_info.get('scan_id', 'N/A'))}</title>
    <style>
        /* ── Reset / Base ───────────────────────────────────────────── */
        *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
        :root {{
            --text:    #1e293b;
            --muted:   #64748b;
            --bg:      #f8fafc;
            --surface: #ffffff;
            --border:  #e2e8f0;
            --accent:  #2563eb;
            --accent2: #7c3aed;
            --danger:  #dc2626;
            --success: #16a34a;
            --warn:    #d97706;
            --radius:  8px;
        }}
        body {{
            font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.6;
        }}

        /* ── Layout ─────────────────────────────────────────────────── */
        .wrapper {{ max-width: 1280px; margin: 0 auto; padding: 2rem 1.5rem; }}
        header {{
            background: linear-gradient(135deg, #1e40af 0%, #7c3aed 100%);
            color: #fff;
            padding: 2rem 1.5rem;
            border-radius: var(--radius);
            margin-bottom: 2rem;
        }}
        header h1 {{ font-size: 1.8rem; font-weight: 800; }}
        header p  {{ opacity: 0.85; margin-top: 0.3rem; font-size: 0.9rem; }}

        /* ── Stats Grid ─────────────────────────────────────────────── */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
            gap: 1rem;
            margin-bottom: 2.5rem;
        }}
        .stat-card {{
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 1.25rem;
            text-align: center;
            box-shadow: 0 1px 4px rgba(0,0,0,0.06);
        }}
        .stat-card .val {{
            font-size: 2rem;
            font-weight: 800;
            color: var(--accent);
            line-height: 1.1;
        }}
        .stat-card .val.danger {{ color: var(--danger); }}
        .stat-card .lbl {{
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--muted);
            margin-top: 0.4rem;
        }}

        /* ── Section ────────────────────────────────────────────────── */
        section {{ margin-bottom: 3rem; }}
        section h2 {{
            font-size: 1.3rem;
            font-weight: 700;
            border-left: 4px solid var(--accent);
            padding-left: 0.75rem;
            margin-bottom: 1.25rem;
            color: var(--text);
        }}

        /* ── Profile Gallery ────────────────────────────────────────── */
        .profile-gallery {{
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
            gap: 1.25rem;
        }}
        .profile-card {{
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 1rem;
            text-align: center;
            box-shadow: 0 1px 4px rgba(0,0,0,0.06);
            transition: transform 0.15s, box-shadow 0.15s;
        }}
        .profile-card:hover {{
            transform: translateY(-3px);
            box-shadow: 0 6px 20px rgba(0,0,0,0.1);
        }}
        .profile-avatar {{
            width: 80px;
            height: 80px;
            border-radius: 50%;
            object-fit: cover;
            border: 3px solid var(--accent);
            margin: 0 auto 0.75rem;
            display: block;
        }}
        .profile-platform {{
            font-weight: 700;
            font-size: 0.9rem;
            color: var(--text);
        }}
        .profile-username {{
            font-size: 0.78rem;
            color: var(--muted);
            margin: 0.2rem 0 0.4rem;
            word-break: break-all;
        }}
        .profile-url {{
            font-size: 0.72rem;
            margin-top: 0.5rem;
            word-break: break-all;
        }}
        .profile-url a {{
            color: var(--accent);
            text-decoration: none;
        }}
        .profile-url a:hover {{ text-decoration: underline; }}

        /* ── Filters ────────────────────────────────────────────────── */
        .filters {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.75rem;
            margin-bottom: 1rem;
        }}
        .filters input,
        .filters select {{
            padding: 0.5rem 0.75rem;
            border: 1px solid var(--border);
            border-radius: var(--radius);
            font-size: 0.88rem;
            background: var(--surface);
            color: var(--text);
            min-width: 200px;
        }}
        .filters input:focus,
        .filters select:focus {{
            outline: 2px solid var(--accent);
            outline-offset: 1px;
        }}

        /* ── Table ──────────────────────────────────────────────────── */
        .table-wrap {{ overflow-x: auto; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            background: var(--surface);
            box-shadow: 0 1px 4px rgba(0,0,0,0.06);
            border-radius: var(--radius);
            overflow: hidden;
            font-size: 0.88rem;
        }}
        thead tr {{ background: #1e40af; color: #fff; }}
        th {{
            padding: 0.85rem 1rem;
            font-weight: 600;
            text-align: left;
            cursor: pointer;
            white-space: nowrap;
            user-select: none;
        }}
        th:hover {{ background: #1d4ed8; }}
        td {{
            padding: 0.75rem 1rem;
            border-bottom: 1px solid var(--border);
            vertical-align: middle;
        }}
        tr:last-child td {{ border-bottom: none; }}
        tbody tr:hover td {{ background: #f1f5f9; }}

        /* URL cell — force it to show fully */
        td.url-cell {{
            max-width: 340px;
            word-break: break-all;
        }}
        td.url-cell a {{
            color: var(--accent);
            text-decoration: none;
            display: inline-block;
            max-width: 100%;
        }}
        td.url-cell a:hover {{ text-decoration: underline; }}

        /* ── Badges ─────────────────────────────────────────────────── */
        .badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 700;
        }}
        .conf-high   {{ background: #dcfce7; color: #166534; }}
        .conf-medium {{ background: #fef9c3; color: #854d0e; }}
        .conf-low    {{ background: #fee2e2; color: #991b1b; }}
        .status-found    {{ background: #dbeafe; color: #1e40af; }}
        .status-claimed  {{ background: #ede9fe; color: #5b21b6; }}
        .status-breached {{ background: #fee2e2; color: #991b1b; }}

        /* ── Detail rows ────────────────────────────────────────────── */
        .detail-row {{ display: none; }}
        .detail-row td {{
            background: #f8fafc;
            padding: 1rem 1.25rem;
            font-size: 0.83rem;
            color: var(--muted);
        }}
        .detail-inner {{
            display: flex;
            gap: 1.5rem;
            align-items: flex-start;
            flex-wrap: wrap;
        }}
        .detail-avatar {{
            width: 72px;
            height: 72px;
            border-radius: 50%;
            object-fit: cover;
            border: 2px solid var(--accent);
            flex-shrink: 0;
        }}
        .detail-meta pre {{
            white-space: pre-wrap;
            font-family: "Fira Code", "Cascadia Code", monospace;
            font-size: 0.8rem;
            color: var(--text);
        }}

        /* ── Expand button ──────────────────────────────────────────── */
        .btn-expand {{
            padding: 0.3rem 0.7rem;
            font-size: 0.78rem;
            border: 1px solid var(--border);
            background: var(--surface);
            cursor: pointer;
            border-radius: 6px;
            color: var(--muted);
            transition: 0.15s;
        }}
        .btn-expand:hover {{ border-color: var(--accent); color: var(--accent); }}

        /* ── Bar chart ──────────────────────────────────────────────── */
        .bar-row {{
            display: flex;
            align-items: center;
            gap: 0.75rem;
            margin-bottom: 0.6rem;
        }}
        .bar-label  {{ width: 130px; font-size: 0.85rem; text-align: right; flex-shrink: 0; }}
        .bar-track  {{
            flex: 1;
            height: 18px;
            background: #e2e8f0;
            border-radius: 999px;
            overflow: hidden;
        }}
        .bar-fill   {{
            height: 100%;
            background: linear-gradient(90deg, #2563eb, #7c3aed);
            border-radius: 999px;
            transition: width 0.4s ease;
        }}
        .bar-count  {{ font-size: 0.8rem; color: var(--muted); width: 30px; }}

        /* ── Breaches Table ─────────────────────────────────────────── */
        .breach-logo {{
            width: 28px;
            height: 28px;
            vertical-align: middle;
            border-radius: 4px;
            margin-right: 0.4rem;
        }}

        /* ── No-avatar placeholder ──────────────────────────────────── */
        .avatar-placeholder {{
            width: 80px;
            height: 80px;
            border-radius: 50%;
            background: #e2e8f0;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 2rem;
            color: #94a3b8;
            margin: 0 auto 0.75rem;
        }}

        /* ── Footer ─────────────────────────────────────────────────── */
        footer {{
            text-align: center;
            font-size: 0.8rem;
            color: var(--muted);
            margin-top: 3rem;
            padding-top: 1.5rem;
            border-top: 1px solid var(--border);
        }}

        @media (max-width: 640px) {{
            .profile-gallery {{ grid-template-columns: repeat(auto-fill, minmax(120px, 1fr)); }}
            th, td {{ padding: 0.6rem 0.7rem; }}
        }}
    </style>
</head>
<body>
<div class="wrapper">

    <!-- ── Header ──────────────────────────────────────────────────── -->
    <header>
        <h1>🔍 OSINT Audit Report</h1>
        <p>
            Scan ID: <strong>{cls._safe(scan_info.get('scan_id', 'N/A'))}</strong>
            &nbsp;|&nbsp; Generated: {cls._safe(master_json.get('generated_at', ''))}
            &nbsp;|&nbsp; Mode: {cls._safe(scan_info.get('mode', 'N/A'))}
            &nbsp;|&nbsp; Duration: {scan_info.get('duration_seconds', 0):.1f}s
        </p>
    </header>

    <!-- ── Stats ───────────────────────────────────────────────────── -->
    <div class="stats-grid">
        <div class="stat-card">
            <div class="val">{stats.get('total_accounts_found', 0)}</div>
            <div class="lbl">Accounts Found</div>
        </div>
        <div class="stat-card">
            <div class="val">{stats.get('unique_platforms', 0)}</div>
            <div class="lbl">Unique Platforms</div>
        </div>
        <div class="stat-card">
            <div class="val {'danger' if stats.get('total_breaches', 0) > 0 else ''}">{stats.get('total_breaches', 0)}</div>
            <div class="lbl">Data Breaches</div>
        </div>
        <div class="stat-card">
            <div class="val">{stats.get('confidence_distribution', {}).get('HIGH', 0)}</div>
            <div class="lbl">High Confidence</div>
        </div>
        <div class="stat-card">
            <div class="val">{stats.get('emails_scanned', 0)}</div>
            <div class="lbl">Emails Scanned</div>
        </div>
        <div class="stat-card">
            <div class="val">{stats.get('usernames_scanned', 0)}</div>
            <div class="lbl">Usernames Scanned</div>
        </div>
        <div class="stat-card">
            <div class="val">{len(scan_info.get('tools_used', []))}</div>
            <div class="lbl">Tools Used</div>
        </div>
    </div>

    <!-- ── Profile Pictures Gallery ────────────────────────────────── -->
    <section>
        <h2>👤 Profile Pictures</h2>
        {f'<div class="profile-gallery">{gallery_cards}</div>' if gallery_cards else
         '<p style="color:var(--muted)">No profile pictures were retrieved for discovered accounts.</p>'}
    </section>

    <!-- ── Discovered Accounts ──────────────────────────────────────── -->
    <section>
        <h2>📋 Discovered Accounts</h2>
        <div class="filters">
            <input
                type="text"
                id="search"
                placeholder="🔎 Search platform, URL, username…"
                oninput="renderTable()"
            >
            <select id="confFilter" onchange="renderTable()">
                <option value="all">All Confidence</option>
                <option value="HIGH">🟢 High (≥80%)</option>
                <option value="MEDIUM">🟡 Medium (≥50%)</option>
                <option value="LOW">🔴 Low (&lt;50%)</option>
            </select>
            <select id="statusFilter" onchange="renderTable()">
                <option value="all">All Statuses</option>
                <option value="found">Found</option>
                <option value="claimed">Claimed</option>
            </select>
        </div>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th onclick="sortBy('platform')">Platform ⇅</th>
                        <th onclick="sortBy('url')">URL ⇅</th>
                        <th onclick="sortBy('username')">Target ⇅</th>
                        <th onclick="sortBy('source_tool')">Source ⇅</th>
                        <th onclick="sortBy('confidence')">Confidence ⇅</th>
                        <th>Status</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody id="tbody"></tbody>
            </table>
        </div>
        <p id="result-count" style="font-size:0.82rem;color:var(--muted);margin-top:0.75rem;"></p>
    </section>

    <!-- ── Breaches ──────────────────────────────────────────────────── -->
    <section>
        <h2>🚨 Data Breaches</h2>
        {f'''<div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Breach Name</th>
                    <th>Email</th>
                    <th>Date</th>
                    <th>Accounts Affected</th>
                    <th>Exposed Data</th>
                </tr>
            </thead>
            <tbody>{breach_rows}</tbody>
        </table>
        </div>''' if breaches else
        '<p style="color:var(--success);font-weight:600;">✅ No data breaches detected.</p>'}
    </section>

    <!-- ── Platform Breakdown ───────────────────────────────────────── -->
    <section>
        <h2>📊 Top Platforms</h2>
        {bars if bars else '<p style="color:var(--muted)">No platform data.</p>'}
    </section>

    <!-- ── System Info ───────────────────────────────────────────────── -->
    <section>
        <h2>🖥 System & Scan Info</h2>
        <div style="font-size:0.88rem;line-height:2;background:var(--surface);padding:1rem;border-radius:var(--radius);border:1px solid var(--border);">
            <strong>Tools Used:</strong>
            {cls._safe(', '.join(scan_info.get('tools_used', ['built-in only'])))}<br>
            <strong>CPU:</strong>
            {cls._safe(master_json.get('system_info', {}).get('cpu_model', 'N/A'))}<br>
            <strong>Cores:</strong>
            {cls._safe(str(master_json.get('system_info', {}).get('cores', 'N/A')))}<br>
            <strong>RAM:</strong>
            {cls._safe(str(master_json.get('system_info', {}).get('ram_gb', 'N/A')))} GB<br>
            <strong>OS:</strong>
            {cls._safe(master_json.get('system_info', {}).get('os_name', 'N/A'))}<br>
            <strong>Python:</strong>
            {cls._safe(master_json.get('system_info', {}).get('python_version', 'N/A'))}<br>
        </div>
    </section>

    <footer>
        Generated by <strong>MasterOSINT v{VERSION}</strong>
        — Responsible OSINT for personal digital footprint auditing.
    </footer>

</div><!-- /wrapper -->

<script>
/* ===== Embedded data ===== */
const RAW = {json_data};
let accounts  = RAW.accounts  || [];
let sortCol   = 'confidence';
let sortAsc   = false;

/* ===== Helpers ===== */
function esc(s) {{
    return String(s ?? '').replace(/[&<>"']/g, c => ({{
        '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
    }}[c]));
}}

function confClass(n) {{
    if (n >= 80) return 'conf-high';
    if (n >= 50) return 'conf-medium';
    return 'conf-low';
}}

function statusClass(s) {{
    if (s === 'found')    return 'status-found';
    if (s === 'claimed')  return 'status-claimed';
    if (s === 'breached') return 'status-breached';
    return '';
}}

function formatUrl(url) {{
    if (!url) return '<span style="color:#94a3b8">—</span>';
    const display = url.length > 60 ? url.substring(0, 60) + '…' : url;
    return `<a href="${{esc(url)}}" target="_blank" rel="noopener noreferrer" title="${{esc(url)}}">${{esc(display)}}</a>`;
}}

/* ===== Toggle detail row ===== */
function toggleDetail(idx) {{
    const row = document.getElementById('det-' + idx);
    if (!row) return;
    row.style.display = row.style.display === 'table-row' ? 'none' : 'table-row';
}}

/* ===== Main render ===== */
function renderTable() {{
    const search     = document.getElementById('search').value.toLowerCase();
    const confFilter = document.getElementById('confFilter').value;
    const statFilter = document.getElementById('statusFilter').value;

    let filtered = accounts.filter(a => {{
        const blob = `${{a.platform}} ${{a.url}} ${{a.username}} ${{a.email}} ${{a.source_tool}}`.toLowerCase();
        if (search && !blob.includes(search)) return false;

        const lvl = a.confidence >= 80 ? 'HIGH' : a.confidence >= 50 ? 'MEDIUM' : 'LOW';
        if (confFilter !== 'all' && lvl !== confFilter) return false;
        if (statFilter !== 'all' && a.status !== statFilter) return false;
        return true;
    }});

    filtered.sort((a, b) => {{
        let va = a[sortCol] ?? '';
        let vb = b[sortCol] ?? '';
        if (typeof va === 'string') va = va.toLowerCase();
        if (typeof vb === 'string') vb = vb.toLowerCase();
        if (va < vb) return sortAsc ? -1 : 1;
        if (va > vb) return sortAsc ?  1 : -1;
        return 0;
    }});

    const tbody = document.getElementById('tbody');
    if (filtered.length === 0) {{
        tbody.innerHTML = `
            <tr>
                <td colspan="7" style="text-align:center;padding:2.5rem;color:#94a3b8;">
                    No accounts match the current filters.
                </td>
            </tr>`;
        document.getElementById('result-count').textContent = 'No results.';
        return;
    }}

    tbody.innerHTML = filtered.map((a, i) => {{
        const meta    = a.metadata || {{}};
        const avatar  = meta.local_avatar_path || meta.avatar_url || '';
        const restMeta = Object.fromEntries(
            Object.entries(meta).filter(([k]) => k !== 'avatar_url' && k !== 'local_avatar_path')
        );
        const metaStr = Object.keys(restMeta).length
            ? JSON.stringify(restMeta, null, 2)
            : '';

        const avatarHtml = avatar
            ? `<img src="${{esc(avatar)}}" class="detail-avatar" alt="avatar"
                    onerror="this.style.display='none'">`
            : '';

        const detailContent = `
            <div class="detail-inner">
                ${{avatarHtml}}
                <div class="detail-meta">
                    ${{metaStr ? `<pre>${{esc(metaStr)}}</pre>` : '<em>No additional metadata.</em>'}}
                </div>
            </div>`;

        return `
        <tr>
            <td><strong>${{esc(a.platform)}}</strong></td>
            <td class="url-cell">${{formatUrl(a.url)}}</td>
            <td>${{esc(a.username || a.email || '—')}}</td>
            <td><code style="font-size:0.78rem">${{esc(a.source_tool)}}</code></td>
            <td><span class="badge ${{confClass(a.confidence)}}">${{a.confidence}}%</span></td>
            <td><span class="badge ${{statusClass(a.status)}}">${{esc(a.status)}}</span></td>
            <td>
                <button class="btn-expand" onclick="toggleDetail(${{i}})">▼ View</button>
            </td>
        </tr>
        <tr id="det-${{i}}" class="detail-row">
            <td colspan="7">${{detailContent}}</td>
        </tr>`;
    }}).join('');

    document.getElementById('result-count').textContent =
        `Showing ${{filtered.length}} of ${{accounts.length}} account(s).`;
}}

function sortBy(col) {{
    sortAsc = (sortCol === col) ? !sortAsc : true;
    sortCol = col;
    renderTable();
}}

/* Initial render */
renderTable();
</script>
</body>
</html>"""
        return html


# =============================================================================
# AI SUMMARY GENERATOR
# =============================================================================

class AISummaryGenerator:
    @staticmethod
    def generate(master_json: dict) -> str:
        stats      = master_json.get("statistics", {})
        scan_info  = master_json.get("scan_info", {})
        accounts   = master_json.get("accounts", [])
        breaches   = master_json.get("breaches", [])
        emails     = master_json.get("emails", [])
        usernames  = master_json.get("usernames", [])
        sys_info   = master_json.get("system_info", {})
        conf_dist  = stats.get("confidence_distribution", {})
        plat_bd    = stats.get("platform_breakdown", {})
        top_plats  = list(plat_bd.items())[:10]

        high_conf  = [a for a in accounts if a.get("confidence", 0) >= CONFIDENCE_THRESHOLDS["HIGH"]]
        med_conf   = [a for a in accounts if CONFIDENCE_THRESHOLDS["MEDIUM"] <= a.get("confidence", 0) < CONFIDENCE_THRESHOLDS["HIGH"]]

        uname_to_plats: dict[str, list[str]] = defaultdict(list)
        for acc in accounts:
            if acc.get("username"):
                uname_to_plats[acc["username"]].append(acc.get("platform", ""))
        duplicate_usernames = {k: v for k, v in uname_to_plats.items() if len(v) > 1}

        github_accs  = [a for a in accounts if a.get("platform") == "GitHub"]
        github_meta  = github_accs[0].get("metadata", {}) if github_accs else {}

        lines = [
            "# OSINT Audit Summary",
            "",
            f"**Generated:** {master_json.get('generated_at', 'N/A')}  ",
            f"**Scan Mode:** {scan_info.get('mode', 'N/A')}  ",
            f"**Duration:** {stats.get('scan_duration_seconds', 0):.1f} seconds  ",
            f"**System:** {sys_info.get('cpu_model', 'N/A')} | {sys_info.get('cores', 0)} cores | {sys_info.get('ram_gb', 0)} GB RAM  ",
            "",
            "---",
            "",
            "## Executive Overview",
            "",
            f"Automated OSINT audit of **{len(emails)} email(s)** and **{len(usernames)} username(s)** "
            f"using {len(scan_info.get('tools_used', []))} tool(s).",
            "",
            "| Metric | Value |",
            "|--------|-------|",
            f"| Accounts Found | **{stats.get('total_accounts_found', 0)}** |",
            f"| Unique Platforms | **{stats.get('unique_platforms', 0)}** |",
            f"| Data Breaches | **{stats.get('total_breaches', 0)}** |",
            f"| High Confidence | **{conf_dist.get('HIGH', 0)}** |",
            f"| Medium Confidence | **{conf_dist.get('MEDIUM', 0)}** |",
            f"| Low Confidence | **{conf_dist.get('LOW', 0)}** |",
            "",
            "---",
            "",
            "## Accounts Found",
            "",
        ]

        if high_conf:
            lines.append(f"### 🟢 High Confidence ({len(high_conf)})")
            lines.append("")
            for acc in high_conf[:20]:
                url  = acc.get("url", "")
                plat = acc.get("platform", "Unknown")
                conf = acc.get("confidence", 0)
                url_str = f"[{url}]({url})" if url else "N/A"
                lines.append(f"- **{plat}** — {url_str} *(confidence: {conf}%)*")
            lines.append("")

        if med_conf:
            lines.append(f"### 🟡 Medium Confidence ({len(med_conf)})")
            lines.append("")
            for acc in med_conf[:10]:
                url  = acc.get("url", "")
                plat = acc.get("platform", "Unknown")
                conf = acc.get("confidence", 0)
                url_str = f"[{url}]({url})" if url else "N/A"
                lines.append(f"- **{plat}** — {url_str} *(confidence: {conf}%)*")
            lines.append("")

        lines += [
            "---",
            "",
            "## Duplicate Usernames Across Platforms",
            "",
        ]
        if duplicate_usernames:
            for uname, plats in list(duplicate_usernames.items())[:10]:
                lines.append(f"- **{uname}** → {', '.join(plats)}")
        else:
            lines.append("No duplicate usernames detected.")

        lines += ["", "---", "", "## Data Breaches", ""]
        if breaches:
            lines.append(f"⚠️ **{len(breaches)} breach(es) detected:**")
            lines.append("")
            for b in breaches[:10]:
                meta = b.get("metadata", {})
                lines.append(f"- **{b.get('platform', 'Unknown')}**")
                if meta.get("breach_date"):
                    lines.append(f"  - Date: {meta['breach_date']}")
                if meta.get("pwn_count"):
                    lines.append(f"  - Affected: {meta['pwn_count']:,}")
                if meta.get("data_classes"):
                    lines.append(f"  - Exposed: {', '.join(meta['data_classes'])}")
        else:
            lines.append("✅ No data breaches detected.")

        lines += ["", "---", "", "## Top Platforms", ""]
        for plat, count in top_plats:
            lines.append(f"- **{plat}**: {count}")

        if github_meta:
            lines += ["", "---", "", "## GitHub Profile", "", "| Field | Value |", "|-------|-------|"]
            for k, v in github_meta.items():
                if v and k not in ("avatar_url", "local_avatar_path"):
                    lines.append(f"| {k.replace('_', ' ').title()} | {v} |")

        lines += [
            "",
            "---",
            "",
            "## Suggested Actions",
            "",
        ]

        suggestions: list[str] = []
        if breaches:
            suggestions.append("1. **Change passwords** for all accounts tied to breached emails immediately.")
            suggestions.append("2. **Enable 2FA** on all critical accounts.")
        if stats.get("total_accounts_found", 0) > 0:
            suggestions.append("3. **Audit discovered accounts** — deactivate ones you no longer use.")
        if duplicate_usernames:
            suggestions.append("4. **Vary your usernames** to reduce cross-platform tracking.")
        if github_meta.get("email"):
            suggestions.append("5. **Hide email on GitHub** via Settings → Emails → Keep private.")

        suggestions += [
            "6. **Use a password manager** with unique passwords per service.",
            "7. **Monitor breaches** via HaveIBeenPwned notifications.",
            "8. **Review privacy settings** on all discovered profiles.",
            "9. **Use email aliases** for different service categories.",
            "10. **Request data deletion** under GDPR/CCPA where applicable.",
        ]
        lines.extend(suggestions)

        lines += [
            "",
            "---",
            "",
            f"*MasterOSINT v{VERSION} — Responsible OSINT for personal digital footprint auditing.*",
        ]

        return "\n".join(lines)


# =============================================================================
# REPORT WRITER
# =============================================================================

class ReportWriter:
    @staticmethod
    def save_json(data: dict) -> None:
        with open(REPORT_JSON, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        logger.info(f"JSON report saved: {REPORT_JSON}")

    @staticmethod
    def save_html(data: dict) -> None:
        html_content = HTMLReportGenerator.generate(data)
        with open(REPORT_HTML, "w", encoding="utf-8") as f:
            f.write(html_content)
        logger.info(f"HTML report saved: {REPORT_HTML}")

    @staticmethod
    def save_ai_summary(data: dict) -> None:
        summary = AISummaryGenerator.generate(data)
        with open(AI_SUMMARY_MD, "w", encoding="utf-8") as f:
            f.write(summary)
        logger.info(f"AI summary saved: {AI_SUMMARY_MD}")

    @classmethod
    def save_all(cls, data: dict) -> None:
        with Spinner("Saving reports..."):
            cls.save_json(data)
            cls.save_html(data)
            cls.save_ai_summary(data)


# =============================================================================
# DISPLAY HELPERS
# =============================================================================

def display_summary_panel(
    system_info: SystemInfo,
    mode: ScanModeConfig,
    emails: list[str],
    usernames: list[str],
    tool_status: dict[str, bool],
) -> None:
    section_header("MASTER OSINT — SCAN SUMMARY")
    width = 60
    print(colorize("  " + "=" * width, Colors.BLUE))

    def row(label: str, value: str, color: str = Colors.GREEN) -> None:
        print(f"  {colorize(label.ljust(22), Colors.GRAY)} {colorize(value, color)}")

    ok_count = sum(tool_status.values())
    row("System Check", "OK ✓")
    row("Dependencies", f"OK ✓ ({ok_count}/{len(tool_status)} tools)")
    row("Scan Mode",    mode.name,             Colors.YELLOW)
    row("Workers",      str(mode.workers),     Colors.CYAN)
    row("Emails",       str(len(emails)),      Colors.CYAN)
    row("Usernames",    str(len(usernames)),   Colors.CYAN)
    row("CPU",          system_info.cpu_model[:40], Colors.WHITE)
    row("Cores",        str(system_info.cores),Colors.WHITE)
    row("RAM",          f"{system_info.ram_gb} GB", Colors.WHITE)

    print(colorize("  " + "=" * width, Colors.BLUE))
    active = [t for t, ok in tool_status.items() if ok]
    print(
        f"\n  {colorize('Active tools:', Colors.GRAY)} "
        f"{colorize(', '.join(active) if active else 'built-in only', Colors.CYAN)}"
    )
    print()


def confirm_scan() -> bool:
    return prompt("Start scan? [Y/N]").upper() == "Y"


def print_final_results(master_json: dict) -> None:
    stats = master_json.get("statistics", {})
    section_header("SCAN COMPLETE")
    print()
    success(f"Accounts found:    {stats.get('total_accounts_found', 0)}")
    success(f"Unique platforms:  {stats.get('unique_platforms', 0)}")
    if stats.get("total_breaches", 0) > 0:
        error_msg(f"Data breaches:     {stats.get('total_breaches', 0)} ⚠️")
    else:
        success("Data breaches:     0 (clean)")
    success(f"High confidence:   {stats.get('confidence_distribution', {}).get('HIGH', 0)}")
    print()
    info(f"Results saved to: {RESULTS_DIR.absolute()}")
    print()
    print(f"  {colorize('HTML Report:', Colors.YELLOW)}  {REPORT_HTML.absolute()}")
    print(f"  {colorize('JSON Report:', Colors.YELLOW)}  {REPORT_JSON.absolute()}")
    print(f"  {colorize('AI Summary: ', Colors.YELLOW)}  {AI_SUMMARY_MD.absolute()}")
    print(f"  {colorize('Avatars Dir:', Colors.YELLOW)}  {AVATARS_DIR.absolute()}")
    print(f"  {colorize('Log File:   ', Colors.YELLOW)}  {LOG_FILE.absolute()}")
    print()


# =============================================================================
# MAIN
# =============================================================================

def main() -> None:
    RESULTS_DIR.mkdir(exist_ok=True, parents=True)
    AVATARS_DIR.mkdir(exist_ok=True, parents=True)

    start_time = datetime.now(timezone.utc)
    logger.info(f"MasterOSINT v{VERSION} started at {start_time.isoformat()}")

    banner()

    # ── System detection ───────────────────────────────────────────────────
    section_header("SYSTEM DETECTION")
    with Spinner("Detecting hardware..."):
        system_info = HardwareDetector.detect()

    status_line("CPU",    system_info.cpu_model[:50])
    status_line("Cores",  str(system_info.cores))
    status_line("RAM",    f"{system_info.ram_gb} GB")
    status_line("OS",     system_info.os_name)
    status_line("Python", system_info.python_version)

    # ── Dependency check ───────────────────────────────────────────────────
    section_header("DEPENDENCY CHECK")
    DependencyManager.check_python_deps()
    tool_status = DependencyManager.check_and_install(TOOL_INSTALL_MAP)

    tool_versions: dict[str, str] = {}
    for tool, available in tool_status.items():
        if available:
            tool_versions[tool] = DependencyManager.get_tool_version(tool)
            status_line(tool, f"OK ({tool_versions[tool][:30]})")
        else:
            status_line(tool, "Not available", ok=False)

    # ── Scan mode ──────────────────────────────────────────────────────────
    mode = select_scan_mode(system_info.cores)

    # ── Target input ───────────────────────────────────────────────────────
    emails, usernames = collect_targets()

    # ── Scan ID ────────────────────────────────────────────────────────────
    scan_id = hashlib.sha256(
        f"{','.join(emails)}{','.join(usernames)}{start_time.isoformat()}".encode()
    ).hexdigest()[:12]

    scan_info = ScanInfo(
        scan_id=scan_id,
        start_time=start_time.isoformat(),
        tool_versions=tool_versions,
    )

    # ── Summary & confirmation ─────────────────────────────────────────────
    display_summary_panel(system_info, mode, emails, usernames, tool_status)
    if not confirm_scan():
        warn("Scan cancelled by user.")
        sys.exit(0)

    # ── Run scans ──────────────────────────────────────────────────────────
    orchestrator = ScanOrchestrator(
        emails=emails,
        usernames=usernames,
        mode=mode,
        available_tools=tool_status,
    )
    tool_results = orchestrator.run()

    # ── Build master JSON ─────────────────────────────────────────────────
    section_header("DATA PROCESSING")
    with Spinner("Normalizing and deduplicating results..."):
        master_json = DataNormalizer.build_master_json(
            emails=emails,
            usernames=usernames,
            tool_results=tool_results,
            scan_info=scan_info,
            system_info=system_info,
            mode=mode,
        )

    stats = master_json.get("statistics", {})
    info(f"Raw account records:    {sum(len(tr.accounts) for tr in tool_results)}")
    info(f"Deduplicated accounts:  {stats.get('total_accounts_found', 0)}")
    info(f"Breaches detected:      {stats.get('total_breaches', 0)}")

    # ── Download avatars ──────────────────────────────────────────────────
    section_header("PROFILE PICTURES")
    with Spinner("Downloading profile pictures..."):
        master_json = download_all_avatars(master_json)

    avatar_count = sum(
        1 for a in master_json.get("accounts", [])
        if a.get("metadata", {}).get("local_avatar_path")
    )
    success(f"Downloaded {avatar_count} profile picture(s) to {AVATARS_DIR.name}/")

    # ── Save reports ──────────────────────────────────────────────────────
    section_header("REPORT GENERATION")
    ReportWriter.save_all(master_json)
    success("All reports generated successfully.")

    # ── Log completion ────────────────────────────────────────────────────
    end_time = datetime.now(timezone.utc)
    duration = (end_time - start_time).total_seconds()
    logger.info(f"Scan completed at {end_time.isoformat()} | Duration: {duration:.1f}s")
    logger.info(f"Accounts: {stats.get('total_accounts_found', 0)} | Breaches: {stats.get('total_breaches', 0)}")

    print_final_results(master_json)


# =============================================================================
# ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    if sys.version_info < (3, 11):
        print(f"ERROR: Python 3.11+ required. Current: {platform.python_version()}")
        sys.exit(1)

    try:
        main()
    except KeyboardInterrupt:
        print()
        warn("Scan interrupted by user (Ctrl+C).")
        logger.warning("Scan interrupted by user.")
        sys.exit(0)
    except Exception as e:
        error_msg(f"Unexpected error: {e}")
        logger.exception(f"Fatal error: {e}")
        sys.exit(1)