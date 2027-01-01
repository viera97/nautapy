"""
API for interacting with Nauta Captive Portal

Example:
    from nautapy.nauta_api import NautaClient
    from nautapy.exceptions import NautaException

    nauta_client = NautaClient("pepe@nauta.com.cu", "pepepass")
    try:
        with nauta_client.login():
            # We are connected
            print(nauta_client.remaining_time)
    except NautaException as ex:
        # Handle error (login, logout or protocol error)
        print(ex)
"""

import http.cookiejar as cookielib
import json
import os
import re
import ssl
import time
import unicodedata
from html import unescape as html_unescape

import bs4
import requests
from requests import RequestException

from nautapy import appdata_path
from nautapy.__about__ import __cli__ as prog_name
from nautapy.exceptions import (
    NautaException,
    NautaLoginException,
    NautaLogoutException,
    NautaPreLoginException,
    NautaSessionException,
)

MAX_DISCONNECT_ATTEMPTS = 10
DEFAULT_TIMEOUT = 10

CHECK_PAGE = "http://www.cubadebate.cu/"
# CHECK_PAGE (cubadebate.cu) responde a veces "403 Request forbidden by
# administrative rules" (filtro de la propia red ETECSA) incluso habiendo internet.
# Si no devuelve 200/204 limpio, confirmamos con sondas estándar sin redirección.
CHECK_FALLBACK_PAGES = (
    "http://connectivitycheck.gstatic.com/generate_204",
    "http://detectportal.firefox.com/success.txt",
)
LOGIN_DOMAIN = b"secure.etecsa.net"
# El servidor OpenAS de secure.etecsa.net:8443 solo negocia TLSv1.2 con ciphers CBC
# con MAC SHA-1 (p. ej. ECDHE-RSA-AES128-SHA). OpenSSL 3 / urllib3 2.x excluyen SHA-1
# (!SHA1) en su lista por defecto y el portal corta el socket (SSLEOFError).
# Mantenemos los AEAD modernos preferidos al principio y los CBC compatibles detrás,
# sin bajar SECLEVEL ni desactivar la verificación del certificado.
ETECSA_COMPAT_CIPHERS = (
    "ECDH+AESGCM:ECDH+CHACHA20:DHE+AESGCM:DHE+CHACHA20:ECDH+AES:DH+AES:"
    "RSA+AESGCM:RSA+AES:!aNULL:!eNULL:!MD5:!DSS"
)
LOGIN_URL = "https://secure.etecsa.net:8443"
LOGOUT_URL = "https://secure.etecsa.net:8443/LogoutServlet"
QUERY_URL = "https://secure.etecsa.net:8443/EtecsaQueryServlet"

# Mensajes reales que devuelve el portal cautivo ETECSA cuando falla el login.
# Ojo: el mensaje típico de cuentas nacionales no contiene la palabra "incorrecta".
KNOWN_LOGIN_ERRORS = (
    "Entre el nombre de usuario y contraseña correctos.",
    "El nombre de usuario o contraseña son incorrectos.",
    "Usuario desconocido o contraseña incorrecta",
    "No se pudo autorizar al usuario.",
    "Su tarjeta no tiene saldo disponible.",
    "El usuario ya está conectado.",
    "Su estado de cuenta es anormal.",
    "Usted ha realizado muchos intentos. Por favor intente más tarde.",
    "El sistema está ocupado. Inténtelo de nuevo más tarde.",
)

# Alertas placeholder del JavaScript del portal que no explican el fallo al usuario.
_IGNORED_ALERT_TEXTS = frozenset({"alert window error", "???", "request error"})

# Palabras clave (sin tildes, en minúsculas) para priorizar alertas de error sobre otras.
_STRONG_LOGIN_ERROR_KEYWORDS = (
    "contrasen", "incorrect", "autorizar", "saldo", "tarjeta", "muchos intentos",
    "ya esta conectado", "estado de cuenta", "sistema esta ocupado", "captcha",
    "no coincide", "anormal", "bloquead", "expirad", "tiempo disponible", "sin tiempo",
)
_LOGIN_ERROR_KEYWORDS = (
    "usuario", "conectad", "cuenta", "verificacion", "sistema", "tiempo",
    "error", "sesion", "codigo",
)

_JS_STRING_LITERAL = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
_ALERT_CALL_RE = re.compile(
    r"(?:window\.)?alert\s*\(\s*(?P<msg>" + _JS_STRING_LITERAL + ")",
    re.DOTALL,
)
_TOASTR_CALL_RE = re.compile(
    r"\btoastr\.(?:error|warning)\s*\(\s*(?P<msg>" + _JS_STRING_LITERAL + ")",
    re.DOTALL,
)

# El estado JSON y las cookies se guardan en archivos separados para no corromperse
# mutuamente (antes ambos usaban NAUTA_SESSION_FILE).
NAUTA_SESSION_FILE = os.path.join(appdata_path, "nauta-session.json")
NAUTA_COOKIE_FILE = os.path.join(appdata_path, "nauta-session.cookies")
LEGACY_SESSION_FILE = os.path.join(appdata_path, "nauta-session")


def _restrict_permissions(path):
    """Mejor esfuerzo: permisos 0600 para datos sensibles (ignora FS sin chmod)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _remove_file(path):
    try:
        os.remove(path)
    except OSError:
        pass


def _fold_text(text):
    """Minúsculas sin tildes, para comparar mensajes del portal de forma tolerante."""
    decomposed = unicodedata.normalize("NFKD", text or "")
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch)).lower()


def _clean_js_message(token):
    """Convierte un literal de string JS ('...' o "...") en texto limpio de una línea."""
    inner = token[1:-1]

    def _replace_escape(match):
        esc = match.group(1)
        if esc.startswith("u") and len(esc) == 5:
            try:
                return chr(int(esc[1:], 16))
            except ValueError:
                return esc
        if esc.startswith("x") and len(esc) == 3:
            try:
                return chr(int(esc[1:], 16))
            except ValueError:
                return esc
        return {"n": " ", "r": " ", "t": " ", "b": "", "f": ""}.get(esc, esc)

    decoded = re.sub(r"\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", _replace_escape, inner, flags=re.DOTALL)
    decoded = html_unescape(decoded)

    # Algunos portales incrustan HTML dentro del mensaje (p. ej. listas <ul><li>).
    if "<" in decoded and re.search(r"</?\w+[^>]*>", decoded):
        soup = bs4.BeautifulSoup(decoded, "html.parser")
        sub_messages = [
            " ".join(li.get_text(" ", strip=True).split())
            for li in soup.select("li.sub-message")
            if li.get_text(strip=True)
        ]
        if sub_messages:
            decoded = "; ".join(sub_messages)
        else:
            msg_error = soup.select_one("li.msg_error, .msg_error")
            decoded = (msg_error or soup).get_text(" ", strip=True)

    return " ".join(decoded.split())


def _response_text(response):
    """Devuelve el texto de la respuesta evitando mojibake con acentos/ñ.

    `requests` asume ISO-8859-1 cuando la cabecera Content-Type no declara charset,
    pero el portal Nauta sirve HTML en UTF-8 (meta charset=UTF-8).
    """
    content = response.content
    if not content:
        return response.text or ""

    encoding = (response.encoding or "").lower()
    if not encoding or encoding in ("iso-8859-1", "latin-1", "ascii"):
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError:
            return content.decode(response.apparent_encoding or "utf-8", errors="replace")
    return response.text


class _ETECSAHTTPAdapter(requests.adapters.HTTPAdapter):
    """HTTPAdapter HTTPS que ofrece los ciphers compatibles con el portal ETECSA."""

    @staticmethod
    def _build_ssl_context():
        ctx = ssl.create_default_context()
        ctx.set_ciphers(ETECSA_COMPAT_CIPHERS)
        return ctx

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs.setdefault("ssl_context", self._build_ssl_context())
        return super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        proxy_kwargs.setdefault("ssl_context", self._build_ssl_context())
        return super().proxy_manager_for(proxy, **proxy_kwargs)


class SessionObject(object):
    _METADATA_FIELDS = ("login_action", "csrfhw", "wlanuserip", "attribute_uuid", "username")

    def __init__(self, login_action=None, csrfhw=None, wlanuserip=None, attribute_uuid=None, username=None):
        self.requests_session = self.__class__._create_requests_session()

        self.login_action = login_action
        self.csrfhw = csrfhw
        self.wlanuserip = wlanuserip
        self.attribute_uuid = attribute_uuid
        self.username = username

    @classmethod
    def _create_requests_session(cls):
        requests_session = requests.Session()
        requests_session.mount("https://", _ETECSAHTTPAdapter())
        requests_session.cookies = cookielib.MozillaCookieJar(NAUTA_COOKIE_FILE)
        return requests_session

    def save(self, username=None):
        if username is not None:
            self.username = username

        cookies = self.requests_session.cookies
        if isinstance(cookies, cookielib.FileCookieJar):
            cookies.filename = NAUTA_COOKIE_FILE
            try:
                # Las cookies de sesión no tienen fecha de expiración (discard):
                # hay que indicar explícitamente que se persistan.
                cookies.save(ignore_discard=True, ignore_expires=True)
                _restrict_permissions(NAUTA_COOKIE_FILE)
            except (cookielib.LoadError, OSError):
                pass

        data = {field: getattr(self, field, None) for field in self._METADATA_FIELDS}
        with open(NAUTA_SESSION_FILE, "w", encoding="utf-8") as fp:
            json.dump(data, fp)
        _restrict_permissions(NAUTA_SESSION_FILE)

        # Eliminar archivo antiguo de formato mixto si quedó de una versión previa.
        if LEGACY_SESSION_FILE not in (NAUTA_SESSION_FILE, NAUTA_COOKIE_FILE):
            _remove_file(LEGACY_SESSION_FILE)

    @classmethod
    def load(cls):
        session_file = NAUTA_SESSION_FILE if os.path.exists(NAUTA_SESSION_FILE) else LEGACY_SESSION_FILE
        if not os.path.exists(session_file):
            raise NautaSessionException("No hay ninguna sesión guardada")

        try:
            with open(session_file, "r", encoding="utf-8") as fp:
                data = json.load(fp)
        except (ValueError, OSError) as ex:
            raise NautaSessionException("El archivo de sesión guardado es inválido o está corrupto") from ex

        if not isinstance(data, dict):
            raise NautaSessionException("El formato del archivo de sesión guardado no es válido")

        inst = cls.__new__(cls)
        inst.requests_session = cls._create_requests_session()
        for field in cls._METADATA_FIELDS:
            setattr(inst, field, data.get(field))

        cookies = inst.requests_session.cookies
        cookie_file = NAUTA_COOKIE_FILE if os.path.exists(NAUTA_COOKIE_FILE) else LEGACY_SESSION_FILE
        if os.path.exists(cookie_file):
            try:
                cookies.load(cookie_file, ignore_discard=True, ignore_expires=True)
            except (cookielib.LoadError, OSError):
                # Cookies ilegibles o antiguas en formato incompatible: seguir con jar limpio.
                inst.requests_session.cookies = cookielib.MozillaCookieJar(NAUTA_COOKIE_FILE)

        return inst

    def dispose(self):
        try:
            self.requests_session.cookies.clear()
        except Exception:
            pass
        self.requests_session.close()

        for path in (NAUTA_SESSION_FILE, NAUTA_COOKIE_FILE, LEGACY_SESSION_FILE):
            _remove_file(path)

    @classmethod
    def is_logged_in(cls):
        return os.path.exists(NAUTA_SESSION_FILE) or os.path.exists(LEGACY_SESSION_FILE)


class NautaProtocol(object):
    """Protocol Layer (Interface)

    Abstracts the details of dealing with nauta server
    This is the lower layer of the application. API client must
    use this instead of directly talk with nauta server

    """
    @classmethod
    def _get_inputs(cls, form_soup):
        return {
            field["name"]: field.get("value", default=None)
            for field in form_soup.select("input[name]")
        }

    @classmethod
    def is_connected(cls, timeout=3):
        portal_domain = LOGIN_DOMAIN.decode("ascii")
        for url in (CHECK_PAGE,) + tuple(CHECK_FALLBACK_PAGES):
            try:
                # Sin seguir redirecciones: en portal cautivo evita hacer un handshake
                # TLS contra el propio portal y detecta el 302 de inmediato.
                r = requests.get(url, timeout=timeout, allow_redirects=False)
            except RequestException:
                continue

            location = r.headers.get("Location", "") if r.headers else ""
            content = r.content or b""
            if LOGIN_DOMAIN in content or portal_domain in location or portal_domain in (r.url or ""):
                # El portal cautivo interceptó la petición: no hay internet libre.
                return False
            if r.status_code in (200, 204):
                return True
            # Otro código (p. ej. 403 de un filtro en CHECK_PAGE): probar fallback.
        return False

    @classmethod
    def create_session(cls, timeout=DEFAULT_TIMEOUT):
        if cls.is_connected():
            if SessionObject.is_logged_in():
                raise NautaPreLoginException("Hay una sesión abierta")
            else:
                raise NautaPreLoginException("Hay una conexión activa")

        session = SessionObject()
        try:
            resp = session.requests_session.get(LOGIN_URL, timeout=timeout)
            if not resp.ok:
                raise NautaPreLoginException(
                    "Falló la creación de la sesión: {} - {}".format(resp.status_code, resp.reason)
                )

            soup = bs4.BeautifulSoup(resp.text, 'html.parser')
            action = LOGIN_URL
            data = cls._get_inputs(soup)

            # Now go to the login page
            resp = session.requests_session.post(action, data=data, timeout=timeout)
            if not resp.ok:
                raise NautaPreLoginException(
                    "Falló al obtener el formulario de inicio de sesión: {} - {}".format(resp.status_code, resp.reason)
                )

            soup = bs4.BeautifulSoup(resp.text, 'html.parser')
            form_soup = soup.find("form", id="formulario")
            if form_soup is None:
                raise NautaPreLoginException(
                    "No se encontró el formulario de inicio de sesión en la respuesta del portal"
                )

            login_action = form_soup.get("action")
            if not login_action:
                raise NautaPreLoginException("El formulario de inicio de sesión no especifica 'action'")

            form_data = cls._get_inputs(form_soup)
            if not form_data.get('CSRFHW') or not form_data.get('wlanuserip'):
                raise NautaPreLoginException("No se encontraron los campos CSRFHW o wlanuserip en el formulario")

            session.login_action = login_action
            session.csrfhw = form_data['CSRFHW']
            session.wlanuserip = form_data['wlanuserip']
            return session
        except Exception:
            # No persistir cookies parciales de una sesión que no llegó a iniciarse.
            session.requests_session.cookies.clear()
            session.requests_session.close()
            raise

    @classmethod
    def login(cls, session, username, password, timeout=DEFAULT_TIMEOUT):
        r = session.requests_session.post(
            session.login_action,
            data={
                "CSRFHW": session.csrfhw,
                "wlanuserip": session.wlanuserip,
                "username": username,
                "password": password
            },
            timeout=timeout
        )

        response_body = _response_text(r)

        if not r.ok:
            reason = cls._extract_error_reason(response_body)
            detail = reason or "{} - {}".format(r.status_code, r.reason)
            raise NautaLoginException("Falló el inicio de sesión: {}".format(detail))

        if "online.do" not in r.url:
            reason = cls._extract_error_reason(response_body)
            raise NautaLoginException(
                "Falló el inicio de sesión: {}".format(
                    reason
                    or "contraseña incorrecta o credenciales inválidas "
                    "(el portal no especificó el motivo)"
                )
            )

        m = re.search(r'ATTRIBUTE_UUID=([A-Za-z0-9]+)(?:&|$)', response_body)
        if not m:
            reason = cls._extract_error_reason(response_body)
            raise NautaLoginException(
                "Falló el inicio de sesión: {}".format(
                    reason or "no se encontró ATTRIBUTE_UUID en la respuesta del portal"
                )
            )

        return m.group(1)

    @classmethod
    def _extract_error_reason(cls, html):
        """Extrae el motivo de error de login que devuelve el portal.

        Prioriza mensajes conocidos de ETECSA y alertas relacionadas con credenciales
        o estado de cuenta, ignorando placeholders como "???" o "alert window error".
        """
        if not html:
            return None

        soup = bs4.BeautifulSoup(html, "html.parser")
        script_texts = [script.get_text() or "" for script in soup.find_all("script")]

        def _pick_reason(regex, texts):
            candidates = []
            for text in texts:
                for match in regex.finditer(text):
                    cleaned = _clean_js_message(match.group("msg"))
                    folded = _fold_text(cleaned).strip(" .:;")
                    if not cleaned or folded in _IGNORED_ALERT_TEXTS:
                        continue
                    candidates.append(cleaned)

            if not candidates:
                return None

            # El portal suele inyectar el <script> de error al inicio (en <head>) y
            # los scripts estáticos de validación quedan después (en <body>).
            folded_known = [_fold_text(known) for known in KNOWN_LOGIN_ERRORS]
            tiers = (
                lambda folded: any(known in folded for known in folded_known),
                lambda folded: any(k in folded for k in _STRONG_LOGIN_ERROR_KEYWORDS),
                lambda folded: any(k in folded for k in _LOGIN_ERROR_KEYWORDS),
            )
            for tier_matches in tiers:
                for candidate in candidates:
                    if tier_matches(_fold_text(candidate)):
                        return candidate

            return candidates[0]

        # 1. Llamadas alert(...) dentro de bloques <script> (en cualquier posición, no solo el último).
        reason = _pick_reason(_ALERT_CALL_RE, script_texts)
        if reason:
            return reason

        # 2. En el HTML crudo por si el portal devolvió scripts mal cerrados o fragmentos JS sueltos.
        reason = _pick_reason(_ALERT_CALL_RE, [html])
        if reason:
            return reason

        # 3. Variantes del portal que notifican errores con toastr en lugar de alert().
        reason = _pick_reason(_TOASTR_CALL_RE, script_texts) or _pick_reason(_TOASTR_CALL_RE, [html])
        if reason:
            return reason

        # 4. Mensajes conocidos presentes como texto visible aunque no vayan en alert().
        visible_text = _fold_text(soup.get_text(" ", strip=True))
        for known in KNOWN_LOGIN_ERRORS:
            if _fold_text(known) in visible_text:
                return known

        # 5. Contenedores HTML de error habituales (por ejemplo li.msg_error).
        for element in soup.select("li.msg_error, .msg_error, .sub-message"):
            text = " ".join(element.get_text(" ", strip=True).split())
            if text:
                return text

        return None

    @classmethod
    def logout(cls, session, username, timeout=DEFAULT_TIMEOUT):
        if session is None:
            raise NautaLogoutException("No hay información de sesión para cerrar la sesión")

        effective_username = username or getattr(session, "username", None)
        if not session.csrfhw or not session.attribute_uuid or not effective_username:
            raise NautaLogoutException(
                "Faltan datos de sesión (CSRFHW, ATTRIBUTE_UUID o username) para cerrar la sesión"
            )

        response = session.requests_session.post(
            LOGOUT_URL,
            params={
                "CSRFHW": session.csrfhw,
                "username": effective_username,
                "ATTRIBUTE_UUID": session.attribute_uuid,
                "wlanuserip": session.wlanuserip
            },
            timeout=timeout
        )
        if not response.ok:
            raise NautaLogoutException(
                "Fallo al cerrar la sesión: {} - {}".format(
                    response.status_code,
                    response.reason
                )
            )

        if "SUCCESS" not in response.text.upper():
            raise NautaLogoutException(
                "Fallo al cerrar la sesión: {}".format(
                    response.text[:100]
                )
            )

    @classmethod
    def get_user_time(cls, session, username, timeout=DEFAULT_TIMEOUT):
        r = session.requests_session.post(
            QUERY_URL,
            data={
                "op": "getLeftTime",
                "ATTRIBUTE_UUID": session.attribute_uuid,
                "CSRFHW": session.csrfhw,
                "wlanuserip": session.wlanuserip,
                "username": username,
            },
            timeout=timeout
        )

        if not r.ok:
            raise NautaException(
                "Fallo al obtener el tiempo restante: {} - {}".format(
                    r.status_code,
                    r.reason
                )
            )

        text = (r.text or "").strip()
        if not text:
            raise NautaException("El portal devolvió una respuesta vacía para el tiempo restante")

        if "errorop" in text.lower():
            raise NautaSessionException("No se pudo consultar el tiempo restante ({}): sesión expirada o inválida".format(text))

        return text

    @classmethod
    def get_user_credit(cls, session, username, password, timeout=DEFAULT_TIMEOUT):
        r = session.requests_session.post(
            QUERY_URL,
            data={
                "CSRFHW": session.csrfhw,
                "wlanuserip": session.wlanuserip,
                "username": username,
                "password": password
            },
            timeout=timeout
        )

        if not r.ok:
            raise NautaException(
                "Fallo al obtener la información del usuario: {} - {}".format(
                    r.status_code,
                    r.reason
                )
            )

        if "secure.etecsa.net" not in r.url:
            raise NautaException(
                "No se puede obtener el crédito del usuario mientras está online"
            )

        soup = bs4.BeautifulSoup(r.text, "html.parser")
        credit_tag = soup.select_one("#sessioninfo > tbody:nth-child(1) > tr:nth-child(2) > td:nth-child(2)")

        if not credit_tag:
            raise NautaException(
                "Fallo al obtener el crédito del usuario: no se encontró la información"
            )

        return credit_tag.get_text().strip()


class NautaClient(object):
    def __init__(self, user, password, timeout=DEFAULT_TIMEOUT):
        self.user = user
        self.password = password
        self.timeout = timeout
        self.session = None

    def init_session(self):
        self.session = NautaProtocol.create_session(timeout=self.timeout)
        return self.session

    @property
    def is_logged_in(self):
        return SessionObject.is_logged_in()

    def login(self):
        if not self.session:
            self.init_session()

        try:
            self.session.attribute_uuid = NautaProtocol.login(
                self.session,
                self.user,
                self.password,
                timeout=self.timeout
            )
        except Exception:
            # Un inicio de sesión fallido no debe dejar un archivo de sesión activa falso.
            self.session.dispose()
            self.session = None
            raise

        self.session.save(self.user)
        return self

    @property
    def user_credit(self):
        dispose_session = False
        try:
            if not self.session:
                dispose_session = True
                self.init_session()

            return NautaProtocol.get_user_credit(
                session=self.session,
                username=self.user,
                password=self.password,
                timeout=self.timeout
            )
        finally:
            if self.session and dispose_session:
                self.session.dispose()
                self.session = None

    @property
    def remaining_time(self):
        dispose_session = False
        try:
            if not self.session:
                if SessionObject.is_logged_in():
                    # Reutilizar la sesión guardada sin destruirla al terminar.
                    self.load_last_session()
                else:
                    dispose_session = True
                    self.init_session()

            return NautaProtocol.get_user_time(
                session=self.session,
                username=self.user or self.session.username,
                timeout=self.timeout
            )
        finally:
            if self.session and dispose_session:
                self.session.dispose()
                self.session = None

    def logout(self, max_attempts=None):
        if max_attempts is None:
            max_attempts = MAX_DISCONNECT_ATTEMPTS

        if self.session is None:
            self.load_last_session()

        last_error = None
        for i in range(0, max_attempts):
            try:
                NautaProtocol.logout(
                    session=self.session,
                    username=self.user or self.session.username,
                    timeout=self.timeout,
                )
                self.session.dispose()
                self.session = None

                return
            except RequestException as ex:
                last_error = ex
                if i < max_attempts - 1:
                    time.sleep(1)

        raise NautaLogoutException(
            "Hay problemas en la red y no se puede cerrar la sesión ({}).\n"
            "Es posible que ya esté desconectado. Intente con '{} down' "
            "dentro de unos minutos".format(last_error, prog_name)
        )

    def load_last_session(self):
        self.session = SessionObject.load()
        return self.session

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        # Solo cerrar si el archivo de sesión sigue existiendo: si desde otro
        # terminal ejecutaron 'nauta down', la sesión ya se cerró y limpió.
        if SessionObject.is_logged_in():
            self.logout()
        else:
            self.session = None
        return False
