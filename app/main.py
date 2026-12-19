"""SecureVault: small, auditable application for the academic P2 requirements."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.config import Settings, from_environment
from app.db import connect, initialize
from app.security import (
    USERNAME_RE, decrypt_note, encrypt_note, good_password, hash_password,
    new_token, now_utc, opaque_digest, password_matches, sign_export, verify_export,
)

BASE = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(BASE / 'templates'))
SESSION_SECONDS = 3600
LOCK_WINDOW_SECONDS = 600
LOCK_AFTER_FAILURES = 5


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or from_environment()
    initialize(cfg.db_path)
    app = FastAPI(title='SecureVault', docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = cfg
    app.mount('/static', StaticFiles(directory=str(BASE / 'static')), name='static')

    @app.middleware('http')
    async def headers(request: Request, call_next):
        response = await call_next(request)
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        return response

    def audit(action: str, result: str, actor: int | None = None, detail: str = ''):
        with connect(cfg.db_path) as db:
            db.execute('INSERT INTO audit_events(timestamp,actor_id,action,result,detail) VALUES(?,?,?,?,?)',
                       (now_utc(), actor, action, result, detail[:100]))
            db.commit()

    def auth_context(request: Request):
        raw = request.cookies.get('sv_session', '')
        if not raw:
            return None, None
        with connect(cfg.db_path) as db:
            row = db.execute('''SELECT s.token_hash,s.user_id,s.csrf_token,s.expires_at,u.username,u.role,u.active
                                FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?''',
                             (opaque_digest(raw),)).fetchone()
            if row is None:
                return None, None
            if row['expires_at'] <= int(time.time()) or row['active'] != 1:
                db.execute('DELETE FROM sessions WHERE token_hash=?', (row['token_hash'],))
                db.commit()
                return None, None
            return dict(row), dict(row)

    def anon_token(request: Request) -> tuple[str, bool]:
        cookie = request.cookies.get('sv_anon', '')
        parts = cookie.split('.')
        if len(parts) == 2:
            raw, signature = parts
            if len(raw) >= 30 and len(signature) == 64 and hmac.compare_digest(
                hmac.new(cfg.app_key, raw.encode(), hashlib.sha256).hexdigest(), signature
            ):
                return raw, False
        return new_token(), True

    def render(request: Request, template: str, *, user: dict | None = None,
               status_code: int = 200, **values: Any) -> HTMLResponse:
        ctx = user if user is not None else auth_context(request)[0]
        if ctx:
            csrf, set_anon = ctx['csrf_token'], False
        else:
            csrf, set_anon = anon_token(request)
        response = TEMPLATES.TemplateResponse(
            request, template, {'user': ctx, 'csrf': csrf, 'error': None, 'notice': None, **values},
            status_code=status_code,
        )
        if set_anon:
            signature = hmac.new(cfg.app_key, csrf.encode(), hashlib.sha256).hexdigest()
            response.set_cookie('sv_anon', f'{csrf}.{signature}', max_age=1200,
                                httponly=True, secure=cfg.secure_cookie, samesite='lax', path='/')
        return response

    def csrf_valid(request: Request, supplied: str, user: dict | None) -> bool:
        if not isinstance(supplied, str) or not supplied:
            return False
        expected = user['csrf_token'] if user else anon_token(request)[0]
        # For anonymous POST, reject missing cookie rather than generating a fresh token.
        if not user and not request.cookies.get('sv_anon'):
            return False
        return hmac.compare_digest(supplied, expected)

    def invalid_csrf(request: Request) -> HTMLResponse:
        audit('csrf_rejected', 'denied')
        return render(request, 'message.html', title='Requête refusée',
                      message='Jeton CSRF absent ou invalide.', status_code=403)

    def denied(request: Request, user: dict | None):
        audit('authorization', 'denied', user['user_id'] if user else None)
        return render(request, 'message.html', user=user, status_code=403,
                      title='Accès interdit — 403', message='Votre compte ne possède pas ce privilège.')

    def redirect(path: str) -> RedirectResponse:
        return RedirectResponse(path, status_code=303)

    @app.get('/health')
    def health():
        return {'status': 'ok', 'service': 'securevault', 'environment': 'local-lab'}

    @app.get('/')
    def root(request: Request):
        return redirect('/dashboard' if auth_context(request)[0] else '/login')

    @app.get('/register', response_class=HTMLResponse)
    def register_page(request: Request):
        if auth_context(request)[0]:
            return redirect('/dashboard')
        return render(request, 'register.html')

    @app.post('/register', response_class=HTMLResponse)
    async def register(request: Request):
        form = await request.form()
        user = auth_context(request)[0]
        if not csrf_valid(request, str(form.get('csrf', '')), user):
            return invalid_csrf(request)
        username = str(form.get('username', '')).strip().lower()
        password = str(form.get('password', ''))
        confirmation = str(form.get('confirmation', ''))
        if not USERNAME_RE.fullmatch(username) or not good_password(password) or password != confirmation:
            return render(request, 'register.html', status_code=400,
                          error='Identifiant invalide, mot de passe insuffisant (12 caractères et un chiffre), ou confirmation différente.')
        with connect(cfg.db_path) as db:
            try:
                db.execute('INSERT INTO users(username,password_hash,role,active,created_at) VALUES(?,?,?,1,?)',
                           (username, hash_password(password), 'user', now_utc()))
                db.commit()
            except Exception as exc:
                if 'UNIQUE constraint failed' in str(exc):
                    return render(request, 'register.html', status_code=400,
                                  error='Cet identifiant est indisponible.')
                raise
        audit('register', 'ok', detail='user-created')
        return redirect('/login?registered=1')

    @app.get('/login', response_class=HTMLResponse)
    def login_page(request: Request):
        if auth_context(request)[0]:
            return redirect('/dashboard')
        return render(request, 'login.html', notice='Compte créé. Connectez-vous.' if request.query_params.get('registered') == '1' else None)

    @app.post('/login', response_class=HTMLResponse)
    async def login(request: Request):
        form = await request.form()
        if not csrf_valid(request, str(form.get('csrf', '')), None):
            return invalid_csrf(request)
        username = str(form.get('username', '')).strip().lower()[:100]
        password = str(form.get('password', ''))[:1024]
        ip = request.client.host if request.client else 'unknown'
        attempt_key = hmac.new(cfg.app_key, f'{ip}|{username}'.encode(), hashlib.sha256).hexdigest()
        current_time = int(time.time())
        with connect(cfg.db_path) as db:
            db.execute('DELETE FROM login_attempts WHERE attempt_at < ?', (current_time - LOCK_WINDOW_SECONDS,))
            recent = db.execute('SELECT COUNT(*) AS n FROM login_attempts WHERE key_hash=? AND attempt_at>?',
                                (attempt_key, current_time - LOCK_WINDOW_SECONDS)).fetchone()['n']
            if recent >= LOCK_AFTER_FAILURES:
                db.commit()
                audit('login_rate_limited', 'blocked')
                return render(request, 'login.html', status_code=429,
                              error='Trop de tentatives. Réessayez dans quelques minutes.')
            row = db.execute('SELECT id,password_hash,active FROM users WHERE username=?', (username,)).fetchone()
            # Always check a valid hash, including when username is unknown, to reduce enumeration timing gaps.
            stored_hash = row['password_hash'] if row else DUMMY_HASH
            correct = password_matches(stored_hash, password)
            if row is None or row['active'] != 1 or not correct:
                db.execute('INSERT INTO login_attempts(key_hash,attempt_at) VALUES (?,?)', (attempt_key, current_time))
                db.commit()
                audit('login', 'failed')
                return render(request, 'login.html', status_code=401,
                              error='Identifiants incorrects ou compte indisponible.')
            db.execute('DELETE FROM login_attempts WHERE key_hash=?', (attempt_key,))
            raw_token = new_token()
            csrf = new_token()
            db.execute('DELETE FROM sessions WHERE user_id=?', (row['id'],))
            db.execute('INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)',
                       (opaque_digest(raw_token), row['id'], csrf, current_time + SESSION_SECONDS, current_time))
            db.commit()
        audit('login', 'ok', row['id'])
        resp = redirect('/dashboard')
        resp.set_cookie('sv_session', raw_token, max_age=SESSION_SECONDS, httponly=True,
                        secure=cfg.secure_cookie, samesite='lax', path='/')
        resp.delete_cookie('sv_anon', path='/')
        return resp

    @app.post('/logout')
    async def logout(request: Request):
        user, _ = auth_context(request)
        form = await request.form()
        if not csrf_valid(request, str(form.get('csrf', '')), user):
            return invalid_csrf(request)
        if user:
            with connect(cfg.db_path) as db:
                db.execute('DELETE FROM sessions WHERE token_hash=?', (user['token_hash'],))
                db.commit()
            audit('logout', 'ok', user['user_id'])
        resp = redirect('/login')
        resp.delete_cookie('sv_session', path='/')
        return resp

    @app.get('/dashboard', response_class=HTMLResponse)
    def dashboard(request: Request):
        user, _ = auth_context(request)
        if not user:
            return redirect('/login')
        with connect(cfg.db_path) as db:
            count = db.execute('SELECT COUNT(*) FROM notes WHERE owner_id=?', (user['user_id'],)).fetchone()[0]
            recent = db.execute('SELECT id, created_at,nonce,ciphertext FROM notes WHERE owner_id=? ORDER BY id DESC LIMIT 20',
                                (user['user_id'],)).fetchall()
        items = []
        for note in recent:
            try:
                content = decrypt_note(cfg.data_key, note['nonce'], note['ciphertext'], user['user_id'])
                items.append({'id': note['id'], 'created_at': note['created_at'], **content, 'integrity_ok': True})
            except Exception:
                items.append({'id': note['id'], 'created_at': note['created_at'],
                              'title': 'Intégrité non vérifiable', 'body': '', 'integrity_ok': False})
        return render(request, 'dashboard.html', user=user, notes=items, count=count)

    @app.post('/notes', response_class=HTMLResponse)
    async def create_note(request: Request):
        user, _ = auth_context(request)
        if not user:
            return redirect('/login')
        form = await request.form()
        if not csrf_valid(request, str(form.get('csrf', '')), user):
            return invalid_csrf(request)
        title = str(form.get('title', '')).strip()
        body = str(form.get('body', '')).strip()
        if not 1 <= len(title) <= 100 or not 1 <= len(body) <= 5000:
            return render(request, 'message.html', user=user, status_code=400,
                          title='Saisie invalide', message='Titre 1–100 caractères ; contenu 1–5000 caractères.')
        nonce, encrypted = encrypt_note(cfg.data_key, title, body, user['user_id'])
        with connect(cfg.db_path) as db:
            db.execute('INSERT INTO notes(owner_id,nonce,ciphertext,created_at) VALUES(?,?,?,?)',
                       (user['user_id'], nonce, encrypted, now_utc()))
            db.commit()
        audit('note_created', 'ok', user['user_id'])
        return redirect('/dashboard')

    @app.get('/notes/{note_id}/export')
    def export_note(request: Request, note_id: int):
        user, _ = auth_context(request)
        if not user:
            return JSONResponse({'error': 'authentication_required'}, status_code=401)
        with connect(cfg.db_path) as db:
            row = db.execute('SELECT id,owner_id,nonce,ciphertext,created_at FROM notes WHERE id=? AND owner_id=?',
                             (note_id, user['user_id'])).fetchone()
        if not row:
            audit('note_access', 'denied', user['user_id'])
            return JSONResponse({'error': 'not_found'}, status_code=404)
        payload = {'format': 'securevault-export-v1', 'note_id': row['id'],
                   'owner_id': row['owner_id'], 'created_at': row['created_at'],
                   'nonce_b64': base64.b64encode(row['nonce']).decode(),
                   'ciphertext_b64': base64.b64encode(row['ciphertext']).decode()}
        signed = {'payload': payload, 'hmac_sha256': sign_export(cfg.hmac_key, payload)}
        audit('export_signed', 'ok', user['user_id'])
        return JSONResponse(signed, headers={'Content-Disposition': f'attachment; filename="securevault-note-{note_id}.json"'})

    @app.get('/integrity', response_class=HTMLResponse)
    def integrity_page(request: Request):
        user, _ = auth_context(request)
        if not user:
            return redirect('/login')
        return render(request, 'integrity.html', user=user, result=None)

    @app.post('/integrity', response_class=HTMLResponse)
    async def verify_integrity(request: Request):
        user, _ = auth_context(request)
        if not user:
            return redirect('/login')
        form = await request.form()
        if not csrf_valid(request, str(form.get('csrf', '')), user):
            return invalid_csrf(request)
        raw = str(form.get('signed_json', ''))
        verified = False
        if len(raw) <= 50000:
            try:
                verified = verify_export(cfg.hmac_key, json.loads(raw))
            except (ValueError, TypeError):
                pass
        audit('hmac_verify', 'valid' if verified else 'invalid', user['user_id'])
        return render(request, 'integrity.html', user=user, result='valid' if verified else 'invalid')

    @app.get('/admin', response_class=HTMLResponse)
    def admin_page(request: Request):
        user, _ = auth_context(request)
        if not user:
            return redirect('/login')
        if user['role'] != 'admin':
            return denied(request, user)
        with connect(cfg.db_path) as db:
            users = db.execute('SELECT id,username,role,active,created_at FROM users ORDER BY id DESC').fetchall()
            logs = db.execute('SELECT timestamp,action,result,detail FROM audit_events ORDER BY id DESC LIMIT 16').fetchall()
        return render(request, 'admin.html', user=user, accounts=users, logs=logs)

    @app.post('/admin/accounts/{account_id}/toggle', response_class=HTMLResponse)
    async def toggle_account(request: Request, account_id: int):
        user, _ = auth_context(request)
        if not user:
            return redirect('/login')
        if user['role'] != 'admin':
            return denied(request, user)
        form = await request.form()
        if not csrf_valid(request, str(form.get('csrf', '')), user):
            return invalid_csrf(request)
        if account_id == user['user_id']:
            return render(request, 'message.html', user=user, status_code=400,
                          title='Opération refusée', message='Impossible de désactiver son propre compte admin.')
        with connect(cfg.db_path) as db:
            row = db.execute('SELECT id,active,role FROM users WHERE id=?', (account_id,)).fetchone()
            if not row:
                return render(request, 'message.html', user=user, status_code=404,
                              title='Compte absent', message='Utilisateur introuvable.')
            if row['role'] == 'admin':
                return denied(request, user)
            db.execute('UPDATE users SET active=? WHERE id=?', (0 if row['active'] else 1, account_id))
            db.execute('DELETE FROM sessions WHERE user_id=?', (account_id,))
            db.commit()
        audit('account_toggle', 'ok', user['user_id'], f'user_id:{account_id}')
        return redirect('/admin')

    return app


# Stable Argon2id dummy hash for unknown usernames: valid format, not a credential.
DUMMY_HASH = hash_password('unused-local-dummy-value-2026-please-ignore')
