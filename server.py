import hashlib
import hmac
import http.cookies
import os
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


ACCESS_GRANT_LIFETIME_SECONDS = 60
MAX_ACCESS_GRANTS = 10_000
MAX_LOGIN_BODY_BYTES = 8192
PASSWORD_SALT_BYTES = 16
PASSWORD_HASH_BYTES = 32
PASSWORD_SCRYPT_N = 2**14
PASSWORD_SCRYPT_R = 8
PASSWORD_SCRYPT_P = 1
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_LOCK_SECONDS = 60
MAX_FAILED_LOGINS = 5
MAX_TRACKED_ADDRESSES = 10_000
COOKIE_NAME = "traco_session"

LOGIN_PAGE = """<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#f5f4ef">
  <title>Acesso administrativo — Traço</title>
  <style>
    :root { color-scheme: light; font-family: "Segoe UI", "Helvetica Neue", sans-serif; color: #23332d; background: #f5f4ef; }
    * { box-sizing: border-box; }
    body { display: grid; min-height: 100vh; margin: 0; padding: 24px; place-items: center; }
    main { width: min(100%, 410px); padding: 34px; border: 1px solid #e6e7df; border-radius: 16px; background: #fffefa; box-shadow: 0 12px 35px rgb(46 57 47 / 6%); }
    .brand { margin: 0; font-family: Georgia, serif; font-size: 2rem; letter-spacing: -.04em; }
    .eyebrow { margin: 7px 0 28px; color: #78827b; font-size: .75rem; letter-spacing: .12em; text-transform: uppercase; }
    h1 { margin: 0 0 8px; font-size: 1.35rem; font-weight: 650; }
    .description { margin: 0 0 23px; color: #78827b; font-size: .88rem; line-height: 1.5; }
    label { display: block; margin: 15px 0 7px; color: #536159; font-size: .78rem; font-weight: 700; }
    input { width: 100%; min-height: 44px; padding: 0 12px; border: 1px solid #e2e5dd; border-radius: 8px; background: white; color: #23332d; font: inherit; }
    input:focus-visible, button:focus-visible { outline: 3px solid rgb(70 107 85 / 35%); outline-offset: 2px; }
    button { width: 100%; min-height: 44px; margin-top: 22px; border: 0; border-radius: 8px; background: #466b55; color: white; font: inherit; font-weight: 700; cursor: pointer; }
    button:hover { background: #345440; }
    .error { margin: 0 0 16px; color: #a33d31; font-size: .85rem; }
  </style>
</head>
<body>
  <main>
    <p class="brand">traço</p>
    <p class="eyebrow">espaço de projeto</p>
    <h1>Acesso administrativo</h1>
    <p class="description">Entre com as credenciais de administrador para acessar o ateliê.</p>
    {{ERROR}}
    <form action="/login" method="post">
      <label for="username">Usuário</label>
      <input id="username" name="username" type="text" autocomplete="username" maxlength="128" required autofocus>
      <label for="password">Senha</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <button type="submit">Entrar</button>
    </form>
  </main>
</body>
</html>
"""

APP_CSP = (
    "default-src 'self'; style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
LOGIN_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; "
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)


@dataclass(frozen=True)
class Settings:
    username: str
    password_salt: bytes
    password_digest: bytes
    cookie_secure: bool

    @classmethod
    def from_credentials(cls, username: str, password: str, cookie_secure: bool):
        salt = secrets.token_bytes(PASSWORD_SALT_BYTES)
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=PASSWORD_SCRYPT_N,
            r=PASSWORD_SCRYPT_R,
            p=PASSWORD_SCRYPT_P,
            dklen=PASSWORD_HASH_BYTES,
        )
        return cls(username, salt, digest, cookie_secure)


@dataclass
class LoginAttempt:
    window_started: float
    failures: int
    locked_until: float = 0


class AuthServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, settings: Settings):
        super().__init__(address, AuthHandler)
        self.settings = settings
        self.access_grants: dict[str, float] = {}
        self.login_attempts: dict[str, LoginAttempt] = {}
        self.state_lock = threading.Lock()


class AuthHandler(BaseHTTPRequestHandler):
    server: AuthServer

    def do_GET(self):
        if urlsplit(self.path).path != "/":
            self._send_html(404, "<!doctype html><title>Não encontrado</title>")
            return

        if not self._consume_access_grant():
            self._send_login(200)
            return

        try:
            page = Path(__file__).with_name("index.html").read_bytes()
        except OSError:
            self._send_html(500, "<!doctype html><title>Erro interno</title>")
            return

        self._send_html(
            200,
            page.decode("utf-8"),
            APP_CSP,
            {"Set-Cookie": self._access_cookie("", 0)},
        )

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/login":
            self._handle_login()
        elif path == "/logout":
            self._handle_logout()
        else:
            self._send_html(404, "<!doctype html><title>Não encontrado</title>")

    def _handle_login(self):
        client_address = self.client_address[0]
        now = time.time()
        with self.server.state_lock:
            attempt = self.server.login_attempts.get(client_address)
            if attempt and attempt.locked_until > now:
                self._send_html(429, LOGIN_PAGE.replace("{{ERROR}}", self._error_message(
                    "Muitas tentativas. Aguarde um minuto e tente novamente."
                )), LOGIN_CSP, {"Retry-After": str(max(1, int(attempt.locked_until - now)))})
                return

        form = self._read_login_form()
        if form is None:
            self._send_html(400, "<!doctype html><title>Requisição inválida</title>")
            return

        username = form.get("username", "")
        password = form.get("password", "")
        if len(username) > 128 or len(password.encode("utf-8")) > 2048:
            username = ""
            password = ""

        submitted_digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=self.server.settings.password_salt,
            n=PASSWORD_SCRYPT_N,
            r=PASSWORD_SCRYPT_R,
            p=PASSWORD_SCRYPT_P,
            dklen=PASSWORD_HASH_BYTES,
        )
        username_matches = hmac.compare_digest(
            username.encode("utf-8"), self.server.settings.username.encode("utf-8")
        )
        password_matches = hmac.compare_digest(
            submitted_digest, self.server.settings.password_digest
        )

        if not (username_matches & password_matches):
            if not self._record_failed_login(client_address, now):
                self._send_html(503, "<!doctype html><title>Tente novamente mais tarde</title>")
                return
            with self.server.state_lock:
                attempt = self.server.login_attempts[client_address]
                if attempt.locked_until > now:
                    self._send_html(429, LOGIN_PAGE.replace("{{ERROR}}", self._error_message(
                        "Muitas tentativas. Aguarde um minuto e tente novamente."
                    )), LOGIN_CSP, {"Retry-After": str(LOGIN_LOCK_SECONDS)})
                    return
            self._send_login(401, "Usuário ou senha incorretos.")
            return

        with self.server.state_lock:
            self.server.login_attempts.pop(client_address, None)
            self.server.access_grants = {
                key: expiry
                for key, expiry in self.server.access_grants.items()
                if expiry > now
            }
            if len(self.server.access_grants) >= MAX_ACCESS_GRANTS:
                self._send_html(503, "<!doctype html><title>Tente novamente mais tarde</title>")
                return
            token = secrets.token_urlsafe(32)
            self.server.access_grants[token] = now + ACCESS_GRANT_LIFETIME_SECONDS

        cookie = self._access_cookie(token, ACCESS_GRANT_LIFETIME_SECONDS)
        self._redirect("/", cookie)

    def _handle_logout(self):
        token = self._session_token()
        if token:
            with self.server.state_lock:
                self.server.access_grants.pop(token, None)
        self._redirect("/", self._access_cookie("", 0))

    def _read_login_form(self):
        content_length = self.headers.get("Content-Length", "")
        try:
            length = int(content_length)
        except ValueError:
            return None
        if length < 0 or length > MAX_LOGIN_BODY_BYTES:
            return None
        try:
            body = self.rfile.read(length).decode("utf-8")
            fields = parse_qs(body, keep_blank_values=True, max_num_fields=4)
        except (UnicodeDecodeError, ValueError):
            return None
        if any(len(values) != 1 for values in fields.values()):
            return None
        return {key: values[0] for key, values in fields.items()}

    def _record_failed_login(self, address: str, now: float) -> bool:
        with self.server.state_lock:
            attempt = self.server.login_attempts.get(address)
            if attempt is None or now - attempt.window_started >= LOGIN_WINDOW_SECONDS:
                if len(self.server.login_attempts) >= MAX_TRACKED_ADDRESSES:
                    expired = [
                        key for key, value in self.server.login_attempts.items()
                        if now - value.window_started >= LOGIN_WINDOW_SECONDS
                    ]
                    for key in expired:
                        self.server.login_attempts.pop(key, None)
                    if len(self.server.login_attempts) >= MAX_TRACKED_ADDRESSES:
                        return False
                attempt = LoginAttempt(now, 0)
                self.server.login_attempts[address] = attempt

            attempt.failures += 1
            if attempt.failures >= MAX_FAILED_LOGINS:
                attempt.locked_until = now + LOGIN_LOCK_SECONDS
            return True

    def _consume_access_grant(self) -> bool:
        token = self._session_token()
        if not token:
            return False
        now = time.time()
        with self.server.state_lock:
            expires_at = self.server.access_grants.pop(token, None)
        return expires_at is not None and expires_at > now

    def _session_token(self):
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return None
        morsel = cookie.get(self._cookie_name())
        return morsel.value if morsel else None

    def _cookie_name(self):
        return "__Host-traco_session" if self.server.settings.cookie_secure else COOKIE_NAME

    def _access_cookie(self, token: str, max_age: int):
        parts = [
            f"{self._cookie_name()}={token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Strict",
            f"Max-Age={max_age}",
        ]
        if self.server.settings.cookie_secure:
            parts.append("Secure")
        return "; ".join(parts)

    def _send_login(self, status: int, error: str = ""):
        message = self._error_message(error) if error else ""
        self._send_html(status, LOGIN_PAGE.replace("{{ERROR}}", message), LOGIN_CSP)

    @staticmethod
    def _error_message(message: str):
        return f'<p class="error" role="alert">{message}</p>'

    def _send_html(self, status: int, body: str, csp: str = LOGIN_CSP, extra_headers=None):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", csp)
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(encoded)

    def _redirect(self, location: str, cookie: str):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Set-Cookie", cookie)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format_string, *args):
        # Avoid writing request details that could contain submitted credentials.
        sys.stderr.write(f"{self.address_string()} - {format_string % args}\n")


def load_local_env():
    env_path = Path(__file__).with_name(".env")
    if not env_path.exists():
        return

    for line_number, line in enumerate(env_path.read_text(encoding="utf-8").splitlines(), 1):
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        key, separator, value = entry.partition("=")
        if not separator or key not in {"ADMIN_USERNAME", "ADMIN_PASSWORD"}:
            raise ValueError(f"Arquivo .env inválido na linha {line_number}.")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        os.environ.setdefault(key, value)


def load_settings():
    load_local_env()
    username = os.environ.get("ADMIN_USERNAME", "Arquitetura")
    password = os.environ.get("ADMIN_PASSWORD", "")
    environment = os.environ.get("APP_ENV", "development").lower()
    if not username or len(username) > 128:
        raise ValueError("ADMIN_USERNAME deve ter entre 1 e 128 caracteres.")
    if len(password) < 12:
        raise ValueError("Defina ADMIN_PASSWORD com pelo menos 12 caracteres.")
    if len(password.encode("utf-8")) > 2048:
        raise ValueError("ADMIN_PASSWORD deve ter no máximo 2048 bytes.")
    if environment not in {"development", "production"}:
        raise ValueError("APP_ENV deve ser 'development' ou 'production'.")

    return Settings.from_credentials(username, password, environment == "production")


def main():
    try:
        settings = load_settings()
        host = os.environ.get("HOST", "127.0.0.1")
        port = int(os.environ.get("PORT", "8000"))
        if not 0 <= port <= 65535:
            raise ValueError("PORT deve estar entre 0 e 65535.")
        server = AuthServer((host, port), settings)
    except (OSError, ValueError) as error:
        print(f"Não foi possível iniciar o servidor: {error}", file=sys.stderr)
        return 1

    print(f"Traço disponível em http://{host}:{server.server_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor encerrado.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
