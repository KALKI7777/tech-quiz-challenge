import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

from fastapi import FastAPI, Form, Request, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from quiz_core import (
    IDENTITY_LABEL,
    IDENTITY_PLACEHOLDER,
    PASSWORD_MIN_LENGTH,
    authenticate_user,
    delete_user,
    export_users_csv,
    get_user,
    list_users,
    register_user,
    reset_user_password,
    validate_password,
    add_result,
    complete_attempt,
    delete_result_by_identifier,
    export_results_csv,
    format_windows_text,
    get_questions_per_quiz,
    get_quiz_windows,
    get_schedule_status,
    get_quiz_duration,
    is_leaderboard_revealed,
    load_quiz_sessions,
    load_results,
    max_questions_per_quiz,
    now_local_str,
    parse_windows_text,
    quiz_category_breakdown,
    restore_results_from_csv,
    save_quiz_session,
    delete_quiz_session,
    sample_quiz_questions,
    set_leaderboard_revealed,
    set_questions_per_quiz,
    set_quiz_windows,
    set_schedule_enforced,
    set_quiz_duration,
    start_attempt,
    update_result_by_identifier,
    validate_identifier,
    validate_name,
)

BASE_DIR = Path(__file__).resolve().parent
ADMIN_KEY = os.environ.get("ADMIN_KEY")
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    print("WARNING: SECRET_KEY is not set; using a random key (admin sessions won't survive a restart).")
    SECRET_KEY = secrets.token_hex(32)

QUIZ_SESSION_COOKIE = "qsid"
QUIZ_DONE_COOKIE = "quiz_done"

# Mark cookies Secure only when the app is served over HTTPS. render.yaml sets
# COOKIE_SECURE=1; local `uvicorn server:app` over http://localhost leaves it
# off so login still works during development.
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes")

# Surfaced by /healthz so a deploy can be confirmed as the expected revision.
APP_VERSION = "1.2.0"

app = FastAPI(docs_url=None, redoc_url=None)
app.add_middleware(
    SessionMiddleware, secret_key=SECRET_KEY, same_site="lax", https_only=COOKIE_SECURE
)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
app.mount("/assets", StaticFiles(directory=str(BASE_DIR / "assets")), name="assets")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

HAS_LOGO = (BASE_DIR / "assets" / "CODC_30_transparent.png").exists()

# In-memory quiz sessions, mirrored to disk (data/quiz_sessions.json) after
# every mutation so a process restart (crash, redeploy, rebuild) doesn't
# strand someone mid-quiz with no session AND no way to retry (their
# identifier is already reserved in results.json). Single uvicorn worker
# only -- concurrent workers would need a shared store instead of this dict.
_QUIZ_SESSIONS = load_quiz_sessions()
for _sid, _session in _QUIZ_SESSIONS.items():
    _session["sid"] = _sid

# FastAPI runs these sync handlers on a thread pool, so two requests (a
# double-click, the timer firing while an answer is in flight, the sweeper)
# can touch the same session at once. Every read-modify-write of
# _QUIZ_SESSIONS holds this (each save only writes that one session's file).
_sessions_lock = threading.RLock()

# The browser answers locally and syncs in the background, so the final
# submit can arrive a little after the deadline on a slow mobile network.
# Answers in a submit arriving within this window still count.
FINISH_GRACE_SECONDS = 5
# Finished sessions are only kept so a reload re-shows the result page; the
# score itself lives in results. Drop them after this long to keep the
# sessions file (rewritten on every answer) small.
FINISHED_SESSION_TTL_SECONDS = 6 * 60 * 60
SWEEP_INTERVAL_SECONDS = 15


# Session persistence (Mongo on Render, files locally) is done by one
# background writer instead of inline: a remote Atlas write is tens of ms,
# and doing it while holding _sessions_lock made every participant's answer
# wait behind everyone else's. Dirty sids are coalesced, so a burst of
# answers from one person costs one write.
_dirty_sids = set()
_dirty_cond = threading.Condition()


def _save_session(session):
    with _dirty_cond:
        _dirty_sids.add(session["sid"])
        _dirty_cond.notify()


def _session_writer_loop():
    while True:
        with _dirty_cond:
            while not _dirty_sids:
                _dirty_cond.wait()
            sid = _dirty_sids.pop()
        with _sessions_lock:
            session = _QUIZ_SESSIONS.get(sid)
            snapshot = json.loads(json.dumps(session)) if session else None
        try:
            if snapshot is None:
                delete_quiz_session(sid)
            else:
                save_quiz_session(sid, snapshot)
        except Exception as exc:
            print(f"WARNING: could not persist quiz session {sid[:6]}...: {exc}")
            time.sleep(1)
            with _dirty_cond:
                _dirty_sids.add(sid)


threading.Thread(target=_session_writer_loop, name="quiz-session-writer", daemon=True).start()


def _now_str():
    return now_local_str()


def _get_quiz_session(request: Request):
    sid = request.cookies.get(QUIZ_SESSION_COOKIE)
    if not sid:
        return None, None
    return sid, _QUIZ_SESSIONS.get(sid)


def _mark_finished(session, auto):
    """Scores the session in memory. Caller must hold _sessions_lock and,
    after releasing it, pass the return value to _record_finish(). Returns
    None if the session was already finished."""
    if session["finished"]:
        return None
    duration = session.get("duration") or get_quiz_duration()
    elapsed = time.time() - session["start_ts"]
    time_taken = duration if auto else round(min(elapsed, duration), 1)
    score = sum(
        1 for ans, q in zip(session["answers"], session["questions"]) if ans == q["answer"]
    )
    session["finished"] = True
    session["score"] = score
    session["time_taken"] = time_taken
    session["finished_ts"] = time.time()
    return (session["identifier"], score, time_taken, _now_str())


def _record_finish(finished):
    if finished:
        complete_attempt(*finished)


def _sweep_sessions():
    """Scores attempts whose deadline has passed but were never submitted
    (tab closed, phone locked, network dropped) so they show up as
    completed with the answers they did give, instead of being stuck at
    "in_progress" with 0. Also prunes old finished sessions."""
    now = time.time()
    to_record, to_delete = [], []
    with _sessions_lock:
        for sid, session in list(_QUIZ_SESSIONS.items()):
            if not session["finished"] and now >= session["deadline"] + FINISH_GRACE_SECONDS:
                to_record.append((session, _mark_finished(session, auto=True)))
            elif session["finished"] and now - session.get("finished_ts", now) > FINISHED_SESSION_TTL_SECONDS:
                del _QUIZ_SESSIONS[sid]
                to_delete.append(sid)
    for session, finished in to_record:
        try:
            _record_finish(finished)
            _save_session(session)
        except Exception as exc:  # keep sweeping the rest
            print(f"WARNING: could not finalize session for {session.get('identifier')}: {exc}")
    for sid in to_delete:
        with _dirty_cond:
            _dirty_sids.add(sid)
            _dirty_cond.notify()


def _discard_sessions_for_identifier(identifier):
    """Drop any in-memory quiz session owned by an account being deleted, so a
    stale tab can't keep answering. Removing it from _QUIZ_SESSIONS makes the
    session writer delete the persisted copy too."""
    with _sessions_lock:
        sids = [
            sid for sid, session in _QUIZ_SESSIONS.items()
            if session.get("identifier") == identifier
        ]
        for sid in sids:
            del _QUIZ_SESSIONS[sid]
    for sid in sids:
        with _dirty_cond:
            _dirty_sids.add(sid)
            _dirty_cond.notify()


def _sweeper_loop():
    while True:
        try:
            _sweep_sessions()
        except Exception as exc:
            print(f"WARNING: session sweep failed: {exc}")
        time.sleep(SWEEP_INTERVAL_SECONDS)


# Finalize anything that expired while the server was down, then keep
# sweeping in the background.
_sweep_sessions()
threading.Thread(target=_sweeper_loop, name="quiz-session-sweeper", daemon=True).start()


def _review(session):
    items = []
    for q, ans in zip(session["questions"], session["answers"]):
        items.append({
            "question": q["question"],
            "user_answer": ans,
            "correct_answer": q["answer"],
            "correct": ans == q["answer"],
        })
    return items


def _result_context(session):
    return {
        "name": session["name"],
        "identifier": session["identifier"],
        "identity_label": IDENTITY_LABEL,
        "score": session["score"],
        "total": len(session["questions"]),
        "time_taken": session["time_taken"],
        "review": _review(session),
    }


def _current_user(request: Request):
    return request.session.get("user")


# ---------------------------------------------------------------------------
# Rate limiting. The app runs as a single process (--workers 1), so a small
# in-memory sliding window is enough. Failed logins are counted per
# (IP, username): brute-forcing one account is slowed down without locking out
# everyone behind a shared NAT (a live event or office wifi). A per-IP cap
# catches spraying across many usernames, and admin passcode attempts are
# capped per IP.
# ---------------------------------------------------------------------------
_RATE_LOCK = threading.Lock()
_RATE_EVENTS = {}
_RATE_MAX_KEYS = 5000

LOGIN_WINDOW_SECONDS = 300
LOGIN_PER_ACCOUNT = 8
LOGIN_PER_IP = 40
ADMIN_WINDOW_SECONDS = 900
ADMIN_PER_IP = 8


def _client_ip(request: Request):
    # uvicorn runs with --proxy-headers on Render, so this is the real client
    # taken from X-Forwarded-For rather than the proxy itself.
    return request.client.host if request.client else "unknown"


def _rate_count(key, window):
    now = time.time()
    with _RATE_LOCK:
        hits = [t for t in _RATE_EVENTS.get(key, ()) if now - t < window]
        if hits:
            _RATE_EVENTS[key] = hits
        else:
            _RATE_EVENTS.pop(key, None)
        return len(hits)


def _rate_add(key):
    now = time.time()
    with _RATE_LOCK:
        if len(_RATE_EVENTS) > _RATE_MAX_KEYS:
            cutoff = now - 3600
            for stale in [k for k, v in _RATE_EVENTS.items() if not v or v[-1] < cutoff]:
                _RATE_EVENTS.pop(stale, None)
        _RATE_EVENTS.setdefault(key, []).append(now)


def _too_many_attempts(request: Request, template: str, context: dict):
    return templates.TemplateResponse(
        request, template, context, status_code=429, headers={"Retry-After": "300"}
    )


def _session_belongs_to_user(request: Request, session):
    """A quiz session may only be used by the account that started it.

    The qsid cookie alone is not enough: on a shared browser the next person
    could otherwise be dropped into the previous person's quiz and result.
    """
    user = _current_user(request)
    return bool(user) and session.get("identifier") == user["username"]


def _clear_quiz_cookie(response):
    response.delete_cookie(QUIZ_SESSION_COOKIE, path="/")
    return response


def _home_redirect(request: Request):
    """Redirect to /, normalising the quiz-session cookie for the account that
    just signed in.

    A qsid belonging to someone else is dropped (shared browser). If the
    signed-in account still has an unfinished attempt in memory -- phone died,
    new browser, or the other person used this browser in between -- it is
    reattached so the attempt can be resumed instead of being stranded.
    """
    response = RedirectResponse("/", status_code=303)
    user = _current_user(request)
    if not user:
        return response

    sid, session = _get_quiz_session(request)
    if session and session.get("identifier") == user["username"]:
        return response

    if session:
        _clear_quiz_cookie(response)

    with _sessions_lock:
        match = next(
            (
                s
                for s in _QUIZ_SESSIONS.values()
                if s.get("identifier") == user["username"]
                and not s["finished"]
                and s.get("deadline", 0) > time.time()
            ),
            None,
        )
    if match:
        response.set_cookie(
            QUIZ_SESSION_COOKIE, match["sid"], httponly=True, samesite="lax",
            secure=COOKIE_SECURE, max_age=(match.get("duration") or get_quiz_duration()) + 600,
        )
    return response


def _start_context(request: Request, **extra):
    user = _current_user(request)
    attempt = None
    if user:
        attempt = next((r for r in load_results() if r.get("identifier") == user["username"]), None)
    ctx = {
        "has_logo": HAS_LOGO,
        "already_done": request.cookies.get(QUIZ_DONE_COOKIE) is not None and not user,
        "schedule": get_schedule_status(),
        "duration": get_quiz_duration(),
        "questions_per_quiz": get_questions_per_quiz(),
        "category_breakdown": quiz_category_breakdown(),
        "identity_label": IDENTITY_LABEL,
        "identity_placeholder": IDENTITY_PLACEHOLDER,
        "password_min_length": PASSWORD_MIN_LENGTH,
        "user": user,
        "attempt": attempt,
        "tab": "login",
    }
    ctx.update(extra)
    return ctx


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    sid, session = _get_quiz_session(request)
    if session and not session["finished"] and _session_belongs_to_user(request, session):
        return RedirectResponse("/quiz", status_code=303)
    response = templates.TemplateResponse(request, "start.html", _start_context(request))
    # A different signed-in account is using this browser: drop the leftover
    # session cookie. If nobody is signed in, keep it so the owner can log
    # back in and resume; /quiz itself still refuses to show it to anyone else.
    user = _current_user(request)
    if session and user and session.get("identifier") != user["username"]:
        _clear_quiz_cookie(response)
    return response


@app.post("/register", response_class=HTMLResponse)
def register(
    request: Request,
    first_name: str = Form(""),
    last_name: str = Form(""),
    username: str = Form(""),
    password: str = Form(""),
    confirm_password: str = Form(""),
):
    clean_first, first_error = validate_name(first_name)
    clean_last, last_error = validate_name(last_name)
    clean_username, username_error = validate_identifier(username)
    _, password_error = validate_password(password)
    if not password_error and password != confirm_password:
        password_error = "Passwords do not match."
    errors = {
        "first_name_error": first_error,
        "last_name_error": last_error,
        "username_error": username_error,
        "password_error": password_error,
    }
    form = {"first_name": first_name, "last_name": last_name, "username": username}
    if not any(errors.values()):
        if register_user(clean_first, clean_last, clean_username, password, _now_str()):
            request.session["user"] = {
                "username": clean_username, "first_name": clean_first, "last_name": clean_last,
            }
            return _home_redirect(request)
        errors["username_error"] = "That username is already taken. Pick another one or log in."
    return templates.TemplateResponse(
        request, "start.html", _start_context(request, tab="register", form=form, **errors)
    )


@app.post("/login", response_class=HTMLResponse)
def login(request: Request, username: str = Form(""), password: str = Form("")):
    ip = _client_ip(request)
    username_key = username.strip().lower()
    account_key = f"login:user:{ip}:{username_key}"
    ip_key = f"login:ip:{ip}"
    if (
        _rate_count(account_key, LOGIN_WINDOW_SECONDS) >= LOGIN_PER_ACCOUNT
        or _rate_count(ip_key, LOGIN_WINDOW_SECONDS) >= LOGIN_PER_IP
    ):
        return _too_many_attempts(request, "start.html", _start_context(
            request, tab="login",
            login_error="Too many attempts. Wait a few minutes, then try again.",
            form={"username": username},
        ))

    user = authenticate_user(username_key, password)
    if not user:
        _rate_add(account_key)
        _rate_add(ip_key)
        return templates.TemplateResponse(request, "start.html", _start_context(
            request, tab="login", login_error="Incorrect username or password.",
            form={"username": username},
        ))
    request.session["user"] = {
        "username": user["username"], "first_name": user["first_name"], "last_name": user["last_name"],
    }
    return _home_redirect(request)


@app.post("/logout")
def logout(request: Request):
    request.session.pop("user", None)
    return RedirectResponse("/", status_code=303)


@app.post("/quiz/start", response_class=HTMLResponse)
def quiz_start(request: Request):
    user = _current_user(request)
    if not user:
        return RedirectResponse("/", status_code=303)
    # The account may have been deleted by an admin since login.
    if get_user(user["username"]) is None:
        request.session.pop("user", None)
        return RedirectResponse("/", status_code=303)

    # Re-checked server-side: the page may have been loaded while the
    # window was open, or the request crafted by hand.
    schedule = get_schedule_status()
    if not schedule["is_open"]:
        nxt = schedule["next"]
        error = (
            f"The quiz is not open right now. Next slot: {nxt['date_label']}, {nxt['time_label']} {schedule['tz_label']}."
            if nxt else "The quiz is closed. All scheduled slots have ended."
        )
        return templates.TemplateResponse(request, "start.html", _start_context(request, error=error))

    duration = get_quiz_duration()
    total = get_questions_per_quiz()
    # Load the questions before reserving the attempt. If a bank file is
    # unreadable, the participant gets an error but NOT a permanent
    # "in_progress" row they could never complete or retry.
    questions = sample_quiz_questions(total)

    # start_attempt is atomic on its own (Mongo unique index / JSON file
    # lock), so it doesn't need _sessions_lock -- keeps Atlas latency out
    # of everyone else's answers.
    started = start_attempt(
        user["first_name"], user["last_name"], user["username"], total, duration, _now_str()
    )
    if not started:
        return templates.TemplateResponse(request, "start.html", _start_context(
            request,
            error="You have already attempted this quiz. Each username gets only 1 attempt. "
                  "Check your standing on the Leaderboard.",
        ))

    sid = secrets.token_urlsafe(24)
    now = time.time()
    session = {
        "sid": sid,
        "identifier": user["username"],
        "name": f"{user['first_name']} {user['last_name']}".strip(),
        "questions": questions,
        "answers": [None] * len(questions),
        "start_ts": now,
        "deadline": now + duration,
        "duration": duration,
        "finished": False,
        "score": None,
        "time_taken": None,
    }
    with _sessions_lock:
        _QUIZ_SESSIONS[sid] = session
    _save_session(session)

    response = RedirectResponse("/quiz", status_code=303)
    response.set_cookie(
        QUIZ_SESSION_COOKIE, sid, httponly=True, samesite="lax",
        secure=COOKIE_SECURE, max_age=duration + 600,
    )
    return response


@app.get("/quiz", response_class=HTMLResponse)
def quiz_page(request: Request):
    sid, session = _get_quiz_session(request)
    if session is None:
        return _clear_quiz_cookie(RedirectResponse("/", status_code=303))

    user = _current_user(request)
    if not user or user["username"] != session["identifier"]:
        response = RedirectResponse("/", status_code=303)
        # Different account on this browser: discard the leftover session.
        # Logged out (no user): keep it so the owner can log back in and resume.
        if user:
            _clear_quiz_cookie(response)
        return response

    ctx = {
        "has_logo": HAS_LOGO,
        "identifier": session["identifier"],
        "identity_label": IDENTITY_LABEL,
        # Seconds left by the SERVER clock; the browser adds this to its own
        # clock, so a participant's wrong phone time can't skew the countdown.
        "remaining": max(0.0, round(session["deadline"] - time.time(), 2)),
        "duration": session["duration"],
        "finished": session["finished"],
        "total": len(session["questions"]),
    }
    if session["finished"]:
        ctx.update(_result_context(session))
    else:
        # Every question ships with the page (WITHOUT the correct answer), so
        # moving to the next question is instant on the phone -- no network
        # round trip between questions. Answers are synced in the background
        # and scored only on the server.
        ctx["quiz_payload"] = {
            "questions": [
                {"question": q["question"], "options": q.get("options", []), "category": q.get("category", "")}
                for q in session["questions"]
            ],
            "answers": session["answers"],
        }
    return templates.TemplateResponse(request, "quiz.html", ctx)


async def _read_json(request: Request):
    try:
        data = await request.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _apply_answer(session, index, option):
    """Records an answer once; a recorded answer can never be changed (so a
    replayed request can't rewrite history). Caller holds _sessions_lock."""
    if not isinstance(index, int) or not (0 <= index < len(session["questions"])):
        return False
    if session["answers"][index] is not None:
        return False
    if option not in session["questions"][index].get("options", []):
        return False
    session["answers"][index] = option
    return True


@app.post("/quiz/answer")
async def quiz_answer(request: Request):
    """Background sync of a single answer (fire-and-forget from the page)."""
    sid, session = _get_quiz_session(request)
    if session is None or not _session_belongs_to_user(request, session):
        return JSONResponse({"ok": False, "lost": True})
    data = await _read_json(request)
    changed = False
    with _sessions_lock:
        if session["finished"]:
            return JSONResponse({"ok": False, "finished": True})
        if time.time() < session["deadline"] + FINISH_GRACE_SECONDS:
            changed = _apply_answer(session, data.get("index"), data.get("option"))
    if changed:
        _save_session(session)
    return JSONResponse({"ok": True})


@app.post("/quiz/finish", response_class=HTMLResponse)
async def quiz_finish(request: Request):
    """Final submit (last question answered, or timer ran out). Carries all
    answers so anything whose background sync was lost still counts."""
    sid, session = _get_quiz_session(request)
    if session is None or not _session_belongs_to_user(request, session):
        return _clear_quiz_cookie(
            Response(status_code=200, headers={"X-Quiz-Redirect": "/"})
        )
    data = await _read_json(request)
    answers = data.get("answers") if isinstance(data.get("answers"), list) else []
    with _sessions_lock:
        finished = None
        if not session["finished"]:
            late = time.time() >= session["deadline"] + FINISH_GRACE_SECONDS
            if not late:
                for i, option in enumerate(answers[: len(session["questions"])]):
                    if option is not None:
                        _apply_answer(session, i, option)
            auto = bool(data.get("timeout")) or late
            finished = _mark_finished(session, auto=auto)
    _record_finish(finished)
    _save_session(session)
    return templates.TemplateResponse(request, "partials/result.html", _result_context(session))


@app.middleware("http")
async def set_quiz_done_cookie(request: Request, call_next):
    response = await call_next(request)
    sid, session = _get_quiz_session(request)
    if (
        session
        and session["finished"]
        and _session_belongs_to_user(request, session)
        and request.cookies.get(QUIZ_DONE_COOKIE) is None
    ):
        response.set_cookie(
            QUIZ_DONE_COOKIE, "1", max_age=60 * 60 * 24 * 30,
            samesite="lax", secure=COOKIE_SECURE,
        )
    return response


@app.get("/leaderboard", response_class=HTMLResponse)
def leaderboard(request: Request):
    revealed = is_leaderboard_revealed()
    results = load_results()
    for r in results:
        r.setdefault("time_taken", 0)
        r.setdefault("identifier", "—")
        r.setdefault("status", "completed")

    if not revealed:
        completed_count = sum(1 for r in results if r["status"] == "completed")
        return templates.TemplateResponse(request, "leaderboard.html", {
            "has_logo": HAS_LOGO,
            "revealed": False,
            "completed_count": completed_count,
        })

    completed = [r for r in results if r["status"] == "completed"]
    if not completed:
        return templates.TemplateResponse(request, "leaderboard.html", {
            "has_logo": HAS_LOGO,
            "revealed": True,
            "completed_results": [],
        })

    sorted_results = sorted(completed, key=lambda r: (-r["score"], r["time_taken"], r["timestamp"]))
    podium = sorted_results[:3]
    first = podium[0] if len(podium) > 0 else None
    second = podium[1] if len(podium) > 1 else None
    third = podium[2] if len(podium) > 2 else None
    remaining = sorted_results[3:]
    top10 = sorted_results[:10]
    max_score = max((r["score"] for r in top10), default=0) or 1
    max_time = max((r["time_taken"] for r in top10), default=0) or 1

    return templates.TemplateResponse(request, "leaderboard.html", {
        "has_logo": HAS_LOGO,
        "revealed": True,
        "completed_results": completed,
        "first": first,
        "second": second,
        "third": third,
        "remaining": remaining,
        "top10": top10,
        "max_score": max_score,
        "max_time": max_time,
        "questions_per_quiz": get_questions_per_quiz(),
        "identity_label": IDENTITY_LABEL,
    })


def _require_admin(request: Request):
    return bool(request.session.get("is_admin"))


@app.get("/admin/login", response_class=HTMLResponse)
def admin_login_page(request: Request):
    if _require_admin(request):
        return RedirectResponse("/admin", status_code=303)
    return templates.TemplateResponse(request, "admin_login.html", {"has_logo": HAS_LOGO})


@app.post("/admin/login", response_class=HTMLResponse)
def admin_login(request: Request, passcode: str = Form("")):
    if not ADMIN_KEY:
        return templates.TemplateResponse(request, "admin_login.html", {
            "has_logo": HAS_LOGO,
            "error": "Admin access is disabled: the ADMIN_KEY environment variable is not set.",
        })
    ip_key = f"admin:{_client_ip(request)}"
    if _rate_count(ip_key, ADMIN_WINDOW_SECONDS) >= ADMIN_PER_IP:
        return _too_many_attempts(request, "admin_login.html", {
            "has_logo": HAS_LOGO,
            "error": "Too many attempts. Wait 15 minutes, then try again.",
        })
    if hmac.compare_digest(passcode.encode("utf-8"), ADMIN_KEY.encode("utf-8")):
        request.session["is_admin"] = True
        return RedirectResponse("/admin", status_code=303)
    _rate_add(ip_key)
    return templates.TemplateResponse(request, "admin_login.html", {
        "has_logo": HAS_LOGO,
        "error": "Incorrect passcode.",
    })


@app.post("/admin/logout")
def admin_logout(request: Request):
    request.session.pop("is_admin", None)
    return RedirectResponse("/", status_code=303)


def _admin_context(extra=None):
    results = load_results()
    for r in results:
        r.setdefault("time_taken", 0)
        r.setdefault("identifier", "—")
        r.setdefault("first_name", r.get("name", ""))
        r.setdefault("last_name", "")
        r.setdefault("status", "completed")
    sorted_results = sorted(results, key=lambda r: (-r["score"], r["time_taken"], r["timestamp"]))
    ctx = {
        "has_logo": HAS_LOGO,
        "revealed": is_leaderboard_revealed(),
        "duration": get_quiz_duration(),
        "questions_per_quiz": get_questions_per_quiz(),
        "max_questions": max_questions_per_quiz(),
        "identity_label": IDENTITY_LABEL,
        "results": sorted_results,
        "unique_count": len({r["identifier"] for r in results}),
        "schedule": get_schedule_status(),
        "windows_text": format_windows_text(get_quiz_windows()),
        "users": list_users(),
        "password_min_length": PASSWORD_MIN_LENGTH,
    }
    if extra:
        ctx.update(extra)
    return ctx


@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    return templates.TemplateResponse(request, "admin.html", _admin_context())


@app.post("/admin/reveal")
def admin_reveal(request: Request, revealed: str = Form("false")):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    set_leaderboard_revealed(revealed == "true")
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/duration")
def admin_duration(request: Request, duration: int = Form(...)):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    if not (10 <= duration <= 3600):
        return templates.TemplateResponse(request, "admin.html", _admin_context({
            "error": "Quiz duration must be between 10 and 3600 seconds.",
        }))
    set_quiz_duration(duration)
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/questions", response_class=HTMLResponse)
def admin_questions(request: Request, questions: int = Form(...)):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    limit = max_questions_per_quiz()
    if not (1 <= questions <= limit):
        return templates.TemplateResponse(request, "admin.html", _admin_context({
            "error": f"Questions per quiz must be between 1 and {limit}.",
        }))
    set_questions_per_quiz(questions)
    return templates.TemplateResponse(request, "admin.html", _admin_context({
        "success": (
            f"New attempts will have {questions} questions "
            f"({quiz_category_breakdown(questions)}). Existing results keep "
            "the score they were recorded with."
        ),
    }))


@app.post("/admin/schedule", response_class=HTMLResponse)
def admin_schedule(request: Request, windows: str = Form("")):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    parsed, error = parse_windows_text(windows)
    if error:
        return templates.TemplateResponse(request, "admin.html", _admin_context({"error": error, "windows_text": windows}))
    set_quiz_windows(parsed)
    return templates.TemplateResponse(request, "admin.html", _admin_context({"success": f"Saved {len(parsed)} quiz slot(s)."}))


@app.post("/admin/schedule/enforce")
def admin_schedule_enforce(request: Request, enforced: str = Form("true")):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    set_schedule_enforced(enforced == "true")
    return RedirectResponse("/admin", status_code=303)


@app.get("/admin/export.csv")
def admin_export(request: Request):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    return Response(
        content=export_results_csv(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=quiz_results_backup.csv"},
    )


@app.get("/admin/export-users.csv")
def admin_export_users(request: Request):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    return Response(
        content=export_users_csv(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=quiz_accounts.csv"},
    )


@app.post("/admin/restore", response_class=HTMLResponse)
async def admin_restore(request: Request, file: UploadFile = File(...), confirm: str = Form("")):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    if confirm != "yes":
        return templates.TemplateResponse(request, "admin.html", _admin_context({
            "error": "Tick the confirmation box before restoring.",
        }))
    row_count, error = restore_results_from_csv(await file.read())
    extra = {"error": error} if error else {"success": f"Restored {row_count} result(s)."}
    return templates.TemplateResponse(request, "admin.html", _admin_context(extra))


@app.post("/admin/results/add", response_class=HTMLResponse)
def admin_add_result(
    request: Request,
    first_name: str = Form(""),
    last_name: str = Form(""),
    identifier: str = Form(""),
    score: int = Form(0),
    time_taken: float = Form(0.0),
):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    clean_first, first_error = validate_name(first_name)
    clean_last, last_error = validate_name(last_name)
    clean_identifier, identifier_error = validate_identifier(identifier)
    error = first_error or last_error or identifier_error
    total = get_questions_per_quiz()
    if not error and not (0 <= score <= total):
        error = f"Score must be between 0 and {total}."
    if not error and not (0 <= time_taken <= 86400):
        error = "Time taken must be between 0 and 86400 seconds."
    if not error:
        error = add_result(
            clean_first, clean_last, clean_identifier, score, total, time_taken, _now_str()
        )
    extra = {"error": error} if error else {"success": f"Added entry for {clean_first} {clean_last}."}
    return templates.TemplateResponse(request, "admin.html", _admin_context(extra))


@app.post("/admin/results/{old_identifier}/edit", response_class=HTMLResponse)
def admin_edit_result(
    request: Request,
    old_identifier: str,
    first_name: str = Form(""),
    last_name: str = Form(""),
    identifier: str = Form(""),
    score: int = Form(0),
    time_taken: float = Form(0.0),
):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    clean_first, first_error = validate_name(first_name)
    clean_last, last_error = validate_name(last_name)
    clean_identifier, identifier_error = validate_identifier(identifier)
    error = first_error or last_error or identifier_error
    total = get_questions_per_quiz()
    if not error and not (0 <= score <= total):
        error = f"Score must be between 0 and {total}."
    if not error and not (0 <= time_taken <= 86400):
        error = "Time taken must be between 0 and 86400 seconds."
    if not error:
        error = update_result_by_identifier(
            old_identifier, clean_first, clean_last, clean_identifier, score, total, time_taken
        )
    extra = {"error": error} if error else {"success": "Entry updated."}
    return templates.TemplateResponse(request, "admin.html", _admin_context(extra))


@app.post("/admin/results/{identifier}/delete")
def admin_delete_result(request: Request, identifier: str):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    delete_result_by_identifier(identifier)
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/users/{username}/password", response_class=HTMLResponse)
def admin_reset_password(request: Request, username: str, new_password: str = Form("")):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    _, error = validate_password(new_password)
    if not error and get_user(username) is None:
        error = "Account not found."
    if not error:
        reset_user_password(username, new_password)
    extra = {"error": error} if error else {"success": f"Password reset for @{username}. Share it with them privately."}
    return templates.TemplateResponse(request, "admin.html", _admin_context(extra))


@app.post("/admin/users/{username}/delete", response_class=HTMLResponse)
def admin_delete_user(request: Request, username: str):
    if not _require_admin(request):
        return RedirectResponse("/admin/login", status_code=303)
    delete_user(username)
    delete_result_by_identifier(username)
    _discard_sessions_for_identifier(username)
    return templates.TemplateResponse(request, "admin.html", _admin_context(
        {"success": f"Deleted account @{username} and their quiz result. They can register again."}
    ))


@app.get("/healthz")
def healthz():
    return {
        "status": "ok",
        "version": APP_VERSION,
        "commit": os.environ.get("RENDER_GIT_COMMIT", "")[:7],
    }
