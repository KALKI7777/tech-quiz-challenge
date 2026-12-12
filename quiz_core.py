import csv
import hashlib
import hmac
import io
import json
import os
import random
import re
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:  # pragma: no cover
    ZoneInfo = None
    ZoneInfoNotFoundError = Exception

try:
    from dotenv import load_dotenv
    load_dotenv()  # populates os.environ from a local .env file, if present
except ImportError:
    pass

try:
    from pymongo import MongoClient
    from pymongo.errors import DuplicateKeyError, PyMongoError
except ImportError:
    MongoClient = None
    DuplicateKeyError = PyMongoError = Exception

BASE_DIR = Path(__file__).resolve().parent
# All mutable data lives in one directory so Docker can bind-mount it as a
# whole. Mounting individual files breaks atomic writes (os.replace) with
# "Device or resource busy", since a bind-mounted file can't be swapped out.
DATA_DIR = Path(os.environ.get("QUIZ_DATA_DIR", BASE_DIR / "data"))
RESULTS_FILE = DATA_DIR / "results.json"
USERS_FILE = DATA_DIR / "users.json"
SETTINGS_FILE = DATA_DIR / "settings.json"
QUIZ_SESSIONS_FILE = DATA_DIR / "quiz_sessions.json"  # legacy single-file store, migrated on startup
QUIZ_SESSIONS_DIR = DATA_DIR / "quiz_sessions"
NETWORKING_FILE = DATA_DIR / "networking_questions.json"
REASONING_FILE = DATA_DIR / "reasoning_questions.json"
SECURITY_FTD_FILE = DATA_DIR / "security_ftd_questions.json"
SECURITY_IDENTITY_CLOUD_FILE = DATA_DIR / "security_identity_cloud_questions.json"

DEFAULT_QUIZ_DURATION_SECONDS = 60
SETTINGS_DOC_ID = "quiz_settings"

# ---------------------------------------------------------------------------
# Schedule. The quiz can only be STARTED inside one of these windows; an
# attempt started inside a window always gets its full duration, even if
# that runs past the window's end. Times are wall-clock in QUIZ_TIMEZONE
# (default IST) -- never the server's local zone, since Docker containers
# run in UTC and "16:00" would otherwise open the quiz at 21:30 IST.
# Admins can edit the windows and switch enforcement off from /admin.
# ---------------------------------------------------------------------------
QUIZ_TIMEZONE_NAME = os.environ.get("QUIZ_TIMEZONE", "Asia/Kolkata").strip() or "Asia/Kolkata"
try:
    QUIZ_TZ = ZoneInfo(QUIZ_TIMEZONE_NAME)
except (ZoneInfoNotFoundError, TypeError, ValueError):
    if QUIZ_TIMEZONE_NAME != "Asia/Kolkata":
        print(f"WARNING: Unknown QUIZ_TIMEZONE '{QUIZ_TIMEZONE_NAME}'; using IST (UTC+05:30).")
    # IST has no DST, so a fixed offset is exact if tzdata is unavailable.
    QUIZ_TZ = timezone(timedelta(hours=5, minutes=30), "IST")
    QUIZ_TIMEZONE_NAME = "Asia/Kolkata"
QUIZ_TZ_LABEL = "IST" if QUIZ_TIMEZONE_NAME == "Asia/Kolkata" else QUIZ_TIMEZONE_NAME

WINDOW_FORMAT = "%Y-%m-%d %H:%M"
# No event dates are baked into the code. A fresh install is open to anyone
# (schedule enforcement defaults to OFF) and an organizer switches enforcement
# ON and enters real slots from /admin. Shipping yesterday's sample slots
# silently closed the quiz the moment the last one ended.
DEFAULT_QUIZ_WINDOWS = []

NAME_MAX_LENGTH = 60
USERNAME_PATTERN = re.compile(r"^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_]{4,20}$")
SAP_ID_PATTERN = re.compile(r"^\d{8}$")

# "username" (free-chosen, external participants) or "sap_id" (8-digit,
# internal/org participants). Controls which validator and UI copy
# validate_identifier()/IDENTITY_LABEL/IDENTITY_PLACEHOLDER expose below.
IDENTITY_MODE = os.environ.get("IDENTITY_MODE", "username").strip().lower()
if IDENTITY_MODE not in ("username", "sap_id"):
    print(f"WARNING: Unknown IDENTITY_MODE '{IDENTITY_MODE}'; defaulting to 'username'.")
    IDENTITY_MODE = "username"

IDENTITY_LABEL = "SAP ID" if IDENTITY_MODE == "sap_id" else "Username"
IDENTITY_PLACEHOLDER = "8-digit numeric ID" if IDENTITY_MODE == "sap_id" else "e.g. alex2026"

# Every quiz draws this many questions from each bank. The internal (sap_id,
# Docker-deployed) quiz runs the Cisco FTD/ISE/Cloud-security bank; the
# external (username) quiz keeps the original networking/reasoning bank.
if IDENTITY_MODE == "sap_id":
    # Matches the event poster: 10 questions = 6 Security + 4 Aptitude.
    QUIZ_COMPOSITION = {
        SECURITY_FTD_FILE: 3,
        SECURITY_IDENTITY_CLOUD_FILE: 3,
        REASONING_FILE: 4,
    }
else:
    QUIZ_COMPOSITION = {
        NETWORKING_FILE: 3,
        REASONING_FILE: 2,
    }

QUESTIONS_PER_QUIZ = sum(QUIZ_COMPOSITION.values())
IS_SAP_ID_MODE = IDENTITY_MODE == "sap_id"

# Labels the category pill shown on the question card; keyed by the same
# bank-file paths used in QUIZ_COMPOSITION.
CATEGORY_LABELS = {
    NETWORKING_FILE: "Networking",
    REASONING_FILE: "Aptitude",
    SECURITY_FTD_FILE: "Security",
    SECURITY_IDENTITY_CLOUD_FILE: "Security",
}

# "6 Security • 4 Aptitude" style summary for the start-page info pill --
# derived from the actual composition so it can never drift out of sync
# with what the quiz really draws from.
_bank_size_cache = {}
_max_questions_cache = None


def _bank_size(path):
    """Number of questions available in a bank file (cached; banks only change
    with a deploy)."""
    if path not in _bank_size_cache:
        try:
            _bank_size_cache[path] = len(_load_json(path))
        except (OSError, json.JSONDecodeError):
            _bank_size_cache[path] = 0
    return _bank_size_cache[path]


def _allocate_question_counts(total):
    """Splits `total` across the banks proportionally to QUIZ_COMPOSITION,
    using the largest-remainder method. Returns {path: count}, or None if the
    banks cannot supply that many questions at the configured mix."""
    weights = list(QUIZ_COMPOSITION.items())
    weight_sum = sum(weight for _, weight in weights)
    if total < 1 or weight_sum < 1:
        return None
    exact = [(path, total * weight / weight_sum) for path, weight in weights]
    counts = {path: int(value) for path, value in exact}
    order = sorted(
        range(len(exact)),
        key=lambda i: exact[i][1] - int(exact[i][1]),
        reverse=True,
    )
    remaining = total - sum(counts.values())
    while remaining > 0:
        handed_out = False
        for i in order:
            if remaining == 0:
                break
            path = exact[i][0]
            if counts[path] < _bank_size(path):
                counts[path] += 1
                remaining -= 1
                handed_out = True
        if not handed_out:
            return None
    if any(counts[path] > _bank_size(path) for path in counts):
        return None
    return counts


def max_questions_per_quiz():
    """Largest total the banks can serve while keeping the category mix."""
    global _max_questions_cache
    if _max_questions_cache is None:
        capacity = sum(_bank_size(path) for path in QUIZ_COMPOSITION)
        _max_questions_cache = 1
        for total in range(capacity, 0, -1):
            if _allocate_question_counts(total) is not None:
                _max_questions_cache = total
                break
    return _max_questions_cache


def quiz_category_breakdown(total=None):
    """Human-readable category mix for `total` questions (default: the
    currently configured count)."""
    if total is None:
        total = get_questions_per_quiz()
    counts = _allocate_question_counts(total)
    if not counts:
        return ""
    by_label = {}
    for path, count in counts.items():
        if count:
            label = CATEGORY_LABELS.get(path, "General")
            by_label[label] = by_label.get(label, 0) + count
    return " • ".join(f"{n} {label}" for label, n in by_label.items())


RESULT_FIELDS = ["first_name", "last_name", "name", "identifier", "score", "total", "time_taken", "status", "timestamp"]

# Guards every read-modify-write of results.json so two concurrent
# "Start Quiz" clicks for the same identifier can't both pass the duplicate check.
# (Only relevant to the local JSON backend -- Mongo gets its atomicity from
# the unique index on identifier instead.)
_results_lock = threading.Lock()


def _atomic_write_json(path, data):
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with open(tmp_path, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp_path, path)


def _load_json(path):
    with open(path, "r") as f:
        return json.load(f)


def ensure_data_dir():
    """Creates data/ and seeds results.json / settings.json with empty
    defaults on first run, so a fresh checkout works without setup. Runs
    unconditionally -- even in Mongo mode -- so local fallback is always
    genuinely ready, not just configured."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not RESULTS_FILE.exists():
        _atomic_write_json(RESULTS_FILE, [])
    if not USERS_FILE.exists():
        _atomic_write_json(USERS_FILE, [])
    if not SETTINGS_FILE.exists():
        _atomic_write_json(SETTINGS_FILE, {"quiz_duration_seconds": DEFAULT_QUIZ_DURATION_SECONDS})
    missing_banks = [p.name for p in QUIZ_COMPOSITION if not p.exists()]
    if missing_banks:
        raise FileNotFoundError(
            f"Missing required question bank file(s) in {DATA_DIR}: {', '.join(missing_banks)}"
        )


ensure_data_dir()


def _json_load_quiz_sessions():
    """Loads in-progress quiz sessions (sid -> session dict) persisted by
    save_quiz_session(), so a process restart doesn't strand anyone
    mid-quiz with no way to resume or retry (their identifier is already
    reserved in results). Each session is its own small file under
    data/quiz_sessions/ -- rewriting one shared file on every answer took
    ~150 ms at 1000 participants and serialized the whole server. A legacy
    data/quiz_sessions.json is migrated into the directory once."""
    QUIZ_SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    sessions = {}
    if QUIZ_SESSIONS_FILE.exists():
        try:
            legacy = _load_json(QUIZ_SESSIONS_FILE)
        except (json.JSONDecodeError, OSError):
            legacy = {}
        for sid, session in legacy.items():
            _json_save_quiz_session(sid, session)
        os.replace(QUIZ_SESSIONS_FILE, QUIZ_SESSIONS_FILE.with_suffix(".json.migrated"))
    for path in QUIZ_SESSIONS_DIR.glob("*.json"):
        try:
            sessions[path.stem] = _load_json(path)
        except (json.JSONDecodeError, OSError):
            print(f"WARNING: skipping unreadable session file {path.name}")
    return sessions


def _json_save_quiz_session(sid, session):
    path = QUIZ_SESSIONS_DIR / f"{sid}.json"
    tmp_path = path.with_suffix(".json.tmp")
    with open(tmp_path, "w") as f:
        json.dump(session, f, separators=(",", ":"))
    os.replace(tmp_path, path)


def _json_delete_quiz_session(sid):
    try:
        (QUIZ_SESSIONS_DIR / f"{sid}.json").unlink()
    except FileNotFoundError:
        pass


def sample_quiz_questions(total=None):
    if total is None:
        total = get_questions_per_quiz()
    counts = _allocate_question_counts(total)
    if not counts:
        raise ValueError(f"Cannot build a {total}-question quiz from the banks.")
    questions = []
    for path, count in counts.items():
        if count <= 0:
            continue
        category = CATEGORY_LABELS.get(path, "General")
        for q in random.sample(_load_json(path), count):
            questions.append({**q, "category": category})
    random.shuffle(questions)
    return questions


def normalize_name(raw):
    return " ".join(raw.strip().split())


def validate_name(raw):
    """Public names: letters (including non-Latin scripts), spaces, hyphens,
    apostrophes and periods -- so "O'Brien", "Anne-Marie" and "A. Kumar" work.
    At least one letter is required, and the length is capped."""
    name = normalize_name(raw)
    if not (1 <= len(name) <= NAME_MAX_LENGTH):
        return None, f"Please enter a valid name (1-{NAME_MAX_LENGTH} characters)."
    if not any(ch.isalpha() for ch in name):
        return None, "Please enter a valid name."
    if any(
        not (
            ch.isalpha()
            # Combining marks (e.g. the vowel signs in Devanagari names)
            # are not isalpha(), but they belong to the letters around them.
            or unicodedata.category(ch).startswith("M")
            or ch in " '-."
        )
        for ch in name
    ):
        return None, "Names can use letters, spaces, hyphens, apostrophes and periods."
    return name, None


PASSWORD_MIN_LENGTH = 6
PASSWORD_MAX_LENGTH = 128
_PBKDF2_ITERATIONS = 200_000


def validate_password(raw):
    if len(raw or "") < PASSWORD_MIN_LENGTH:
        return None, f"Password must be at least {PASSWORD_MIN_LENGTH} characters."
    if len(raw) > PASSWORD_MAX_LENGTH:
        return None, f"Password must be at most {PASSWORD_MAX_LENGTH} characters."
    return raw, None


def hash_password(password):
    """PBKDF2-SHA256 with a per-user random salt (stdlib only, no extra
    dependency). Stored as 'pbkdf2_sha256$iterations$salt_hex$hash_hex'."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        algo, iterations, salt_hex, hash_hex = (stored or "").split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), hash_hex)


def validate_username(raw):
    username = raw.strip().lower()
    if not USERNAME_PATTERN.match(username):
        return None, (
            "Username must be 4-20 characters and include at least one letter "
            "and one number (letters, numbers, underscore only)."
        )
    return username, None


def validate_sap_id(raw):
    sap_id = raw.strip()
    if not SAP_ID_PATTERN.match(sap_id):
        return None, "Please enter a valid 8-digit numerical SAP ID."
    return sap_id, None


def validate_identifier(raw):
    """Dispatches to validate_sap_id or validate_username based on
    IDENTITY_MODE -- the one function server.py/templates should call so
    neither term is ever hardcoded outside this module."""
    if IDENTITY_MODE == "sap_id":
        return validate_sap_id(raw)
    return validate_username(raw)


# ---------------------------------------------------------------------------
# Storage backends. Each implements the same low-level interface:
#   get_results(), save_attempt(attempt), check_attempt_exists(identifier),
#   update_attempt(identifier, updates), reset_attempt(identifier),
#   replace_all_results(rows), get_settings(), update_settings(new_settings)
# Everything above this point (validation, question sampling) is
# storage-agnostic and unchanged. Everything below picks one backend and
# exposes the same public functions server.py already imports.
# ---------------------------------------------------------------------------


class _JsonBackend:
    def get_results(self):
        return _load_json(RESULTS_FILE)

    def check_attempt_exists(self, identifier):
        return any(r.get("identifier") == identifier for r in self.get_results())

    def save_attempt(self, attempt):
        with _results_lock:
            results = self.get_results()
            if any(r.get("identifier") == attempt["identifier"] for r in results):
                return False
            results.append(attempt)
            _atomic_write_json(RESULTS_FILE, results)
            return True

    def update_attempt(self, identifier, updates):
        with _results_lock:
            results = self.get_results()
            for r in results:
                if r.get("identifier") == identifier:
                    r.update(updates)
                    break
            _atomic_write_json(RESULTS_FILE, results)

    def reset_attempt(self, identifier):
        with _results_lock:
            results = [r for r in self.get_results() if r.get("identifier") != identifier]
            _atomic_write_json(RESULTS_FILE, results)

    def replace_all_results(self, rows):
        with _results_lock:
            _atomic_write_json(RESULTS_FILE, rows)

    # -- user accounts --
    def get_user(self, username):
        return next((u for u in _load_json(USERS_FILE) if u.get("username") == username), None)

    def create_user(self, user):
        with _results_lock:
            users = _load_json(USERS_FILE)
            if any(u.get("username") == user["username"] for u in users):
                return False
            users.append(user)
            _atomic_write_json(USERS_FILE, users)
            return True

    def update_user(self, username, updates):
        with _results_lock:
            users = _load_json(USERS_FILE)
            for u in users:
                if u.get("username") == username:
                    u.update(updates)
            _atomic_write_json(USERS_FILE, users)

    def delete_user(self, username):
        with _results_lock:
            users = [u for u in _load_json(USERS_FILE) if u.get("username") != username]
            _atomic_write_json(USERS_FILE, users)

    def list_users(self):
        return _load_json(USERS_FILE)

    # -- in-progress quiz sessions --
    def load_sessions(self):
        return _json_load_quiz_sessions()

    def save_session(self, sid, session):
        _json_save_quiz_session(sid, session)

    def delete_session(self, sid):
        _json_delete_quiz_session(sid)

    def get_settings(self):
        data = _load_json(SETTINGS_FILE)
        data.setdefault("quiz_duration_seconds", DEFAULT_QUIZ_DURATION_SECONDS)
        return data

    def update_settings(self, new_settings):
        settings = self.get_settings()
        settings.update(new_settings)
        _atomic_write_json(SETTINGS_FILE, settings)


class _MongoBackend:
    def __init__(self, db):
        self.db = db
        self.results = db["results"]
        self.settings = db["settings"]
        self.users = db["users"]
        self.sessions = db["quiz_sessions"]

    def get_results(self):
        return list(self.results.find({}, {"_id": 0}))

    def check_attempt_exists(self, identifier):
        return self.results.find_one({"identifier": identifier}, {"_id": 1}) is not None

    def save_attempt(self, attempt):
        try:
            self.results.insert_one(dict(attempt))
            return True
        except DuplicateKeyError:
            return False

    def update_attempt(self, identifier, updates):
        self.results.update_one({"identifier": identifier}, {"$set": updates})

    def reset_attempt(self, identifier):
        self.results.delete_one({"identifier": identifier})

    def replace_all_results(self, rows):
        self.results.delete_many({})
        if rows:
            self.results.insert_many([dict(r) for r in rows])

    def get_user(self, username):
        return self.users.find_one({"username": username}, {"_id": 0})

    def create_user(self, user):
        try:
            self.users.insert_one(dict(user))
            return True
        except DuplicateKeyError:
            return False

    def update_user(self, username, updates):
        self.users.update_one({"username": username}, {"$set": updates})

    def delete_user(self, username):
        self.users.delete_one({"username": username})

    def list_users(self):
        return list(self.users.find({}, {"_id": 0}))

    # Sessions live in Mongo here because free PaaS disks (Render) are wiped
    # on every restart/redeploy -- a file store would strand people mid-quiz.
    def load_sessions(self):
        return {doc.pop("_id"): doc for doc in self.sessions.find({})}

    def save_session(self, sid, session):
        doc = {k: v for k, v in session.items() if k != "_id"}
        self.sessions.replace_one({"_id": sid}, doc, upsert=True)

    def delete_session(self, sid):
        self.sessions.delete_one({"_id": sid})

    def get_settings(self):
        doc = self.settings.find_one({"_id": SETTINGS_DOC_ID}, {"_id": 0}) or {}
        doc.setdefault("quiz_duration_seconds", DEFAULT_QUIZ_DURATION_SECONDS)
        return doc

    def update_settings(self, new_settings):
        self.settings.update_one({"_id": SETTINGS_DOC_ID}, {"$set": new_settings}, upsert=True)


def _init_mongo_backend():
    uri = os.environ.get("MONGODB_URI")
    if not uri or MongoClient is None:
        return None
    try:
        client = MongoClient(uri, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")
        db = client["cisco_quiz"]
        existing_indexes = db["results"].index_information()
        for stale_index in ("sap_id_1", "username_1"):
            if stale_index in existing_indexes:
                db["results"].drop_index(stale_index)
        db["results"].create_index("identifier", unique=True)
        db["users"].create_index("username", unique=True)
        return _MongoBackend(db)
    except Exception as exc:
        print(f"WARNING: Could not connect to MongoDB ({exc}). Falling back to local JSON storage.")
        return None


_backend = _init_mongo_backend()
if _backend is None:
    if os.environ.get("REQUIRE_MONGO", "").strip().lower() in ("1", "true", "yes"):
        # On free PaaS hosts the local disk is wiped on every restart, so
        # silently falling back to JSON would lose every account and score.
        raise RuntimeError(
            "REQUIRE_MONGO is set but MongoDB is unavailable. Check MONGODB_URI and that "
            "Atlas Network Access allows 0.0.0.0/0."
        )
    _backend = _JsonBackend()
USING_MONGO = isinstance(_backend, _MongoBackend)


# ---------------------------------------------------------------------------
# Public API -- unchanged names/signatures/contracts from before the
# storage split, now delegating to whichever backend is active.
# ---------------------------------------------------------------------------


def load_results():
    return _backend.get_results()


def load_quiz_sessions():
    return _backend.load_sessions()


def save_quiz_session(sid, session):
    _backend.save_session(sid, session)


def delete_quiz_session(sid):
    _backend.delete_session(sid)


# ---- user accounts (username + first/last name + hashed password) ----

def register_user(first_name, last_name, username, password, timestamp):
    """Returns True if created, False if the username is taken."""
    return _backend.create_user({
        "username": username,
        "first_name": first_name,
        "last_name": last_name,
        "password_hash": hash_password(password),
        "created_at": timestamp,
    })


def authenticate_user(username, password):
    """Returns the user dict (without the hash) or None."""
    user = _backend.get_user(username)
    if not user or not verify_password(password, user.get("password_hash")):
        return None
    return {k: v for k, v in user.items() if k != "password_hash"}


def get_user(username):
    user = _backend.get_user(username)
    return {k: v for k, v in user.items() if k != "password_hash"} if user else None


def list_users():
    users = [{k: v for k, v in u.items() if k != "password_hash"} for u in _backend.list_users()]
    return sorted(users, key=lambda u: u.get("created_at", ""), reverse=True)


def reset_user_password(username, new_password):
    _backend.update_user(username, {"password_hash": hash_password(new_password)})


def delete_user(username):
    _backend.delete_user(username)


def start_attempt(first_name, last_name, identifier, total, duration, timestamp):
    """Atomically checks for a prior attempt and reserves this identifier by
    writing an in-progress entry. Returns False if the identifier was already
    used (by a completed or in-progress attempt)."""
    if _backend.check_attempt_exists(identifier):
        return False
    attempt = {
        "first_name": first_name,
        "last_name": last_name,
        "name": f"{first_name} {last_name}".strip(),
        "identifier": identifier,
        "score": 0,
        "total": total,
        "time_taken": duration,
        "status": "in_progress",
        "timestamp": timestamp,
    }
    return _backend.save_attempt(attempt)


def complete_attempt(identifier, score, time_taken, timestamp):
    _backend.update_attempt(identifier, {
        "score": score,
        "time_taken": time_taken,
        "status": "completed",
        "timestamp": timestamp,
    })


# Settings are read several times per page (schedule, duration, reveal).
# With a remote Atlas cluster each read is a network round trip, so keep a
# short in-process cache. Single uvicorn worker, so invalidating on write
# keeps it exact for admin changes made through this app.
_SETTINGS_CACHE_TTL = 5.0
_settings_cache = {"value": None, "ts": 0.0}


def load_settings():
    now = time.monotonic()
    if _settings_cache["value"] is None or now - _settings_cache["ts"] > _SETTINGS_CACHE_TTL:
        _settings_cache["value"] = _backend.get_settings()
        _settings_cache["ts"] = now
    return dict(_settings_cache["value"])


def _update_settings(new_settings):
    _backend.update_settings(new_settings)
    _settings_cache["value"] = None


def get_quiz_duration():
    return load_settings()["quiz_duration_seconds"]


def set_quiz_duration(seconds):
    _update_settings({"quiz_duration_seconds": seconds})


def get_questions_per_quiz():
    """Configured question count, clamped to what the banks can actually
    supply at the current category mix."""
    value = load_settings().get("questions_per_quiz", QUESTIONS_PER_QUIZ)
    try:
        value = int(value)
    except (TypeError, ValueError):
        value = QUESTIONS_PER_QUIZ
    return max(1, min(value, max_questions_per_quiz()))


def set_questions_per_quiz(total):
    _update_settings({"questions_per_quiz": int(total)})


def is_leaderboard_revealed():
    return load_settings().get("leaderboard_revealed", False)


def set_leaderboard_revealed(revealed):
    _update_settings({"leaderboard_revealed": revealed})


def now_local():
    return datetime.now(QUIZ_TZ)


def now_local_str():
    return now_local().strftime("%Y-%m-%d %H:%M:%S")


def _parse_local(value):
    return datetime.strptime(value.strip(), WINDOW_FORMAT).replace(tzinfo=QUIZ_TZ)


def get_quiz_windows():
    """Returns the configured windows as a sorted list of {"start", "end"}
    strings. Falls back to DEFAULT_QUIZ_WINDOWS only if the admin has never
    saved a schedule (an explicitly saved empty list stays empty)."""
    settings = load_settings()
    windows = settings["quiz_windows"] if "quiz_windows" in settings else DEFAULT_QUIZ_WINDOWS
    valid = []
    for w in windows or []:
        try:
            _parse_local(w["start"]), _parse_local(w["end"])
            valid.append({"start": w["start"].strip(), "end": w["end"].strip()})
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return sorted(valid, key=lambda w: w["start"])


def set_quiz_windows(windows):
    _update_settings({"quiz_windows": windows})


def is_schedule_enforced():
    # OFF by default: a public quiz should be playable until an organizer
    # deliberately turns on timed slots. This also means a stale schedule can
    # never lock everyone out.
    return bool(load_settings().get("schedule_enforced", False))


def set_schedule_enforced(enforced):
    _update_settings({"schedule_enforced": bool(enforced)})


def format_windows_text(windows):
    """One window per line, "YYYY-MM-DD HH:MM - HH:MM" (end date omitted when
    it's the same day) -- the format the admin textarea round-trips."""
    lines = []
    for w in windows:
        start, end = _parse_local(w["start"]), _parse_local(w["end"])
        end_text = end.strftime("%H:%M") if end.date() == start.date() else end.strftime(WINDOW_FORMAT)
        lines.append(f"{start.strftime(WINDOW_FORMAT)} - {end_text}")
    return "\n".join(lines)


_WINDOW_LINE = re.compile(
    r"^\s*(\d{4}-\d{2}-\d{2})\s+(\d{1,2}:\d{2})\s*(?:-|to)\s*(?:(\d{4}-\d{2}-\d{2})\s+)?(\d{1,2}:\d{2})\s*$",
    re.IGNORECASE,
)


def parse_windows_text(text):
    """Parses the admin textarea. Returns (windows, error); nothing should be
    saved if error is not None. Rejects end <= start and overlapping windows
    so a typo can't silently open or close the quiz at the wrong time."""
    windows = []
    for line_no, raw in enumerate((text or "").splitlines(), start=1):
        if not raw.strip():
            continue
        m = _WINDOW_LINE.match(raw)
        if not m:
            return None, f"Line {line_no}: use the format 'YYYY-MM-DD HH:MM - HH:MM' (got '{raw.strip()}')."
        start_date, start_time, end_date, end_time = m.groups()
        try:
            start = datetime.strptime(f"{start_date} {start_time}", WINDOW_FORMAT)
            end = datetime.strptime(f"{end_date or start_date} {end_time}", WINDOW_FORMAT)
        except ValueError:
            return None, f"Line {line_no}: '{raw.strip()}' is not a real date/time."
        if end <= start:
            return None, f"Line {line_no}: end time must be after start time."
        windows.append({"start": start.strftime(WINDOW_FORMAT), "end": end.strftime(WINDOW_FORMAT)})
    windows.sort(key=lambda w: w["start"])
    for prev, cur in zip(windows, windows[1:]):
        if cur["start"] < prev["end"]:
            return None, f"Windows overlap: {prev['start']}–{prev['end']} and {cur['start']}–{cur['end']}."
    return windows, None


def _describe_window(w, now):
    start, end = _parse_local(w["start"]), _parse_local(w["end"])
    return {
        "start": w["start"],
        "end": w["end"],
        "date_label": start.strftime("%a, %d %b %Y"),
        "time_label": f"{start.strftime('%I:%M %p').lstrip('0')} – {end.strftime('%I:%M %p').lstrip('0')}",
        "end_label": end.strftime('%I:%M %p').lstrip('0'),
        "is_open": start <= now < end,
        "is_past": end <= now,
        "seconds_until_start": max(0, int((start - now).total_seconds())),
        "seconds_until_end": max(0, int((end - now).total_seconds())),
    }


def get_schedule_status(now=None):
    """Single source of truth for "can someone start the quiz right now?".
    Returns {"is_open", "enforced", "current", "next", "all_ended",
    "windows", "tz_label"}; current/next are _describe_window() dicts."""
    now = now or now_local()
    enforced = is_schedule_enforced()
    windows = [_describe_window(w, now) for w in get_quiz_windows()]
    current = next((w for w in windows if w["is_open"]), None)
    upcoming = next((w for w in windows if not w["is_past"] and not w["is_open"]), None)
    return {
        "is_open": (not enforced) or current is not None,
        "enforced": enforced,
        "current": current,
        "next": upcoming,
        "all_ended": enforced and current is None and upcoming is None,
        "windows": windows,
        "tz_label": QUIZ_TZ_LABEL,
    }


def delete_result_by_identifier(identifier):
    _backend.reset_attempt(identifier)


def update_result_by_identifier(old_identifier, first_name, last_name, identifier, score, total, time_taken):
    """Returns an error message, or None on success. Rejects reassigning an
    identifier that's already used by a different entry."""
    if not _backend.check_attempt_exists(old_identifier):
        return "Entry not found."
    if identifier != old_identifier and _backend.check_attempt_exists(identifier):
        return f"That {IDENTITY_LABEL} is already used by another entry."
    _backend.update_attempt(old_identifier, {
        "first_name": first_name,
        "last_name": last_name,
        "name": f"{first_name} {last_name}".strip(),
        "identifier": identifier,
        "score": score,
        "total": total,
        "time_taken": time_taken,
        "status": "completed",
    })
    return None


def add_result(first_name, last_name, identifier, score, total, time_taken, timestamp):
    """Returns an error message, or None on success. Rejects an identifier
    that already has an entry (in progress or completed)."""
    if _backend.check_attempt_exists(identifier):
        return f"That {IDENTITY_LABEL} already has a recorded attempt."
    attempt = {
        "first_name": first_name,
        "last_name": last_name,
        "name": f"{first_name} {last_name}".strip(),
        "identifier": identifier,
        "score": score,
        "total": total,
        "time_taken": time_taken,
        "status": "completed",
        "timestamp": timestamp,
    }
    if not _backend.save_attempt(attempt):
        return f"That {IDENTITY_LABEL} already has a recorded attempt."
    return None


def export_results_csv():
    """Returns the current results as UTF-8 CSV bytes, for backing up
    data that lives only on a PaaS's temporary disk."""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=RESULT_FIELDS)
    writer.writeheader()
    for r in load_results():
        writer.writerow({field: r.get(field, "") for field in RESULT_FIELDS})
    return output.getvalue().encode("utf-8")


USER_FIELDS = ["username", "first_name", "last_name", "created_at"]


def export_users_csv():
    """Account list for record-keeping (attendance, password resets, cleanup).
    Password hashes are deliberately excluded -- this file is not a login
    backup, and accounts themselves live in Atlas, which is the durable store.
    """
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=USER_FIELDS)
    writer.writeheader()
    for u in list_users():
        writer.writerow({field: u.get(field, "") for field in USER_FIELDS})
    return output.getvalue().encode("utf-8")


def restore_results_from_csv(file_bytes):
    """Validates every row of a previously exported CSV, then replaces
    all results wholesale. Returns (row_count, error) -- error is None
    on success. Nothing is written if any row fails validation."""
    try:
        text = file_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None, "Could not read the file as UTF-8 text."

    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None or set(RESULT_FIELDS) - set(reader.fieldnames):
        return None, f"CSV must have these columns: {', '.join(RESULT_FIELDS)}"

    rows = []
    seen_identifiers = set()
    for line_no, row in enumerate(reader, start=2):  # header is line 1
        first_name, first_name_error = validate_name(row.get("first_name", ""))
        if first_name_error:
            return None, f"Row {line_no}: {first_name_error}"
        last_name, last_name_error = validate_name(row.get("last_name", ""))
        if last_name_error:
            return None, f"Row {line_no}: {last_name_error}"
        identifier, identifier_error = validate_identifier(row.get("identifier", ""))
        if identifier_error:
            return None, f"Row {line_no}: {identifier_error}"
        if identifier in seen_identifiers:
            return None, f"Row {line_no}: duplicate {IDENTITY_LABEL} {identifier} in file."
        seen_identifiers.add(identifier)
        status = (row.get("status") or "completed").strip()
        if status not in ("completed", "in_progress"):
            return None, f"Row {line_no}: invalid status '{status}'."
        timestamp = (row.get("timestamp") or "").strip()
        if not timestamp:
            return None, f"Row {line_no}: timestamp is required."
        try:
            score = int(row["score"])
            total = int(row["total"])
            time_taken = float(row["time_taken"])
        except (KeyError, ValueError):
            return None, f"Row {line_no}: score/total/time_taken must be numeric."
        # Accept any supported length: the admin may have changed the question
        # count since the backup was taken, and old rows keep their own total.
        limit = max_questions_per_quiz()
        if not (1 <= total <= limit):
            return None, (
                f"Row {line_no}: total is {total}, but this quiz supports 1-"
                f"{limit} questions. Use a CSV exported from this edition."
            )
        if not (0 <= score <= total):
            return None, f"Row {line_no}: score must be between 0 and {total}."
        if not (0 <= time_taken <= 86400):
            return None, f"Row {line_no}: time_taken must be between 0 and 86400 seconds."
        rows.append({
            "first_name": first_name,
            "last_name": last_name,
            "name": f"{first_name} {last_name}".strip(),
            "identifier": identifier,
            "score": score,
            "total": total,
            "time_taken": time_taken,
            "status": status,
            "timestamp": timestamp,
        })

    _backend.replace_all_results(rows)
    return len(rows), None
