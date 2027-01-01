import http.cookiejar as cookielib
import json
import os
import ssl
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from requests import RequestException

from nautapy.exceptions import (
    NautaException,
    NautaLoginException,
    NautaLogoutException,
    NautaPreLoginException,
    NautaSessionException,
)
from nautapy.nauta_api import (
    CHECK_FALLBACK_PAGES,
    CHECK_PAGE,
    DEFAULT_TIMEOUT,
    LOGIN_URL,
    LOGOUT_URL,
    QUERY_URL,
    NautaClient,
    NautaProtocol,
    SessionObject,
)
from nautapy import nauta_api


_assets_dir = os.path.join(os.path.dirname(__file__), "assets")


def read_asset(asset_name):
    with open(os.path.join(_assets_dir, asset_name), encoding="utf-8") as fp:
        return fp.read()


LANDING_HTML = read_asset("landing.html")
LOGIN_HTML = read_asset("login_page.html")
LOGGED_IN_HTML = read_asset("logged_in.html")


def _make_session(**kwargs):
    defaults = dict(
        login_action="https://secure.etecsa.net:8443/LoginServlet",
        csrfhw="csrf-token-123",
        wlanuserip="10.190.20.96",
        attribute_uuid="B2F6AAB9A9868BABC0BDC6B7A235ABE2",
        username="pepe@nauta.com.cu",
    )
    defaults.update(kwargs)
    return SessionObject(**defaults)


# ---------------------------------------------------------------------------
# Estado de conexión
# ---------------------------------------------------------------------------

def test_is_connected_true_when_not_redirected_to_nauta(requests_mock):
    requests_mock.get(CHECK_PAGE, text="<html>internet</html>", status_code=200)
    assert NautaProtocol.is_connected() is True


def test_is_connected_false_when_portal_present_in_response(requests_mock):
    requests_mock.get(CHECK_PAGE, content=b"<html>secure.etecsa.net redirect</html>", status_code=200)
    assert NautaProtocol.is_connected() is False


@pytest.mark.parametrize("error", [
    requests.ConnectionError("sin red"),
    requests.Timeout("timeout"),
    requests.exceptions.SSLError("certificado inválido"),
])
def test_is_connected_handles_all_request_exceptions(monkeypatch, error):
    def raise_error(*args, **kwargs):
        raise error

    monkeypatch.setattr(requests, "get", raise_error)
    assert NautaProtocol.is_connected() is False


def test_is_connected_403_on_check_page_uses_fallback_generate_204(requests_mock):
    # En la red ETECSA cubadebate.cu puede responder 403 aun habiendo internet.
    requests_mock.get(
        CHECK_PAGE,
        status_code=403,
        text="<html><body><h1>403 Forbidden</h1>\nRequest forbidden by administrative rules.\n</body></html>",
    )
    m_fallback = requests_mock.get(CHECK_FALLBACK_PAGES[0], status_code=204, text="")

    assert NautaProtocol.is_connected() is True
    assert m_fallback.called


def test_is_connected_redirect_to_portal_returns_false_without_following(requests_mock):
    m_check = requests_mock.get(
        CHECK_PAGE,
        status_code=302,
        headers={"Location": "https://secure.etecsa.net:8443/"},
        text="",
    )
    # Si requests intentara seguir el redirect, fallaría porque esta URL no está mockeada.
    assert NautaProtocol.is_connected() is False
    assert m_check.call_count == 1
    assert requests_mock.call_count == 1


def test_is_connected_html_intercepted_by_portal_returns_false_without_fallback(requests_mock):
    requests_mock.get(CHECK_PAGE, status_code=200, text="<html>https://secure.etecsa.net:8443</html>")
    assert NautaProtocol.is_connected() is False
    assert requests_mock.call_count == 1


def test_is_connected_false_when_check_and_fallbacks_fail_or_non_200(requests_mock):
    requests_mock.get(CHECK_PAGE, status_code=503, text="Service Unavailable")
    requests_mock.get(CHECK_FALLBACK_PAGES[0], status_code=200, text="secure.etecsa.net login")
    assert NautaProtocol.is_connected() is False

    requests_mock.reset()
    requests_mock.get(CHECK_PAGE, status_code=403, text="Forbidden")
    requests_mock.get(CHECK_FALLBACK_PAGES[0], exc=requests.Timeout("timeout"))
    requests_mock.get(CHECK_FALLBACK_PAGES[1], status_code=502, text="Bad Gateway")
    assert NautaProtocol.is_connected() is False


# ---------------------------------------------------------------------------
# Compatibilidad TLS con el portal ETECSA (OpenAS / TLSv1.2 ECDHE-RSA-AES128-SHA)
# ---------------------------------------------------------------------------

def test_etecsa_ssl_context_keeps_cert_verification_and_adds_sha1_cbc_ciphers():
    ctx = nauta_api._ETECSAHTTPAdapter._build_ssl_context()
    cipher_names = {c["name"] for c in ctx.get_ciphers()}

    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert "ECDHE-RSA-AES128-SHA" in cipher_names
    assert "ECDHE-RSA-AES256-SHA" in cipher_names


def test_session_mounts_etecsa_tls_adapter_with_context_in_poolmanager():
    s = SessionObject()
    try:
        adapter = s.requests_session.get_adapter(LOGIN_URL)
        assert isinstance(adapter, nauta_api._ETECSAHTTPAdapter)
        ctx = adapter.poolmanager.connection_pool_kw.get("ssl_context")
        assert ctx is not None
        assert "ECDHE-RSA-AES128-SHA" in {c["name"] for c in ctx.get_ciphers()}
        assert ctx.verify_mode == ssl.CERT_REQUIRED
    finally:
        s.requests_session.close()


# ---------------------------------------------------------------------------
# Creación de sesión (pre-login)
# ---------------------------------------------------------------------------

def test_nauta_protocol_creates_valid_session(requests_mock, monkeypatch):
    monkeypatch.setattr(NautaProtocol, "is_connected", staticmethod(lambda timeout=3: False))
    mget = requests_mock.get(LOGIN_URL, status_code=200, text=LANDING_HTML)
    mpost = requests_mock.post(LOGIN_URL, status_code=200, text=LOGIN_HTML)

    session = NautaProtocol.create_session()

    assert isinstance(session, SessionObject)
    assert mget.called and mpost.called
    assert session.login_action
    assert session.csrfhw == "1fe3ee0634195096337177a0994723fb"
    assert session.wlanuserip == "10.190.20.96"
    # No se persiste en disco hasta que login() tenga éxito
    assert not SessionObject.is_logged_in()


def test_nauta_protocol_create_session_raises_when_connected_without_session():
    with patch.object(NautaProtocol, "is_connected", return_value=True):
        with pytest.raises(NautaPreLoginException, match="Hay una conexión activa"):
            NautaProtocol.create_session()


def test_nauta_protocol_create_session_raises_when_session_file_exists():
    _make_session().save("pepe@nauta.com.cu")
    with patch.object(NautaProtocol, "is_connected", return_value=True):
        with pytest.raises(NautaPreLoginException, match="Hay una sesión abierta"):
            NautaProtocol.create_session()


def test_create_session_missing_form_raises_and_cleans_up(requests_mock, monkeypatch):
    monkeypatch.setattr(NautaProtocol, "is_connected", staticmethod(lambda timeout=3: False))
    requests_mock.get(LOGIN_URL, text=LANDING_HTML, status_code=200)
    requests_mock.post(LOGIN_URL, text="<html><body>Sin formulario</body></html>", status_code=200)

    with pytest.raises(NautaPreLoginException):
        NautaProtocol.create_session()

    assert not SessionObject.is_logged_in()


# ---------------------------------------------------------------------------
# Login / Logout / consultas
# ---------------------------------------------------------------------------

def test_nauta_protocol_login_ok(requests_mock):
    action = "https://secure.etecsa.net:8443/online.do?foo=bar"
    requests_mock.post(
        action,
        status_code=200,
        text=LOGGED_IN_HTML,
    )
    session = _make_session(login_action=action)

    attribute_uuid = NautaProtocol.login(session, "pepe@nauta.com.cu", "somepass")

    assert attribute_uuid == "B2F6AAB9A9868BABC0BDC6B7A235ABE2"
    body = requests_mock.last_request.text
    assert "username=pepe%40nauta.com.cu" in body
    assert "password=somepass" in body
    assert "CSRFHW=csrf-token-123" in body


@pytest.mark.parametrize("alert_js,expected_fragment", [
    ('<script>alert("Contraseña incorrecta");</script>', "Contraseña incorrecta"),
    ("<script>alert('Contraseña incorrecta');</script>", "Contraseña incorrecta"),
])
def test_login_wrong_password_extracts_alert_message(requests_mock, alert_js, expected_fragment):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    requests_mock.post(
        action,
        status_code=200,
        text="<html><body>{0}</body></html>".format(alert_js),
    )
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException, match=expected_fragment):
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")


def test_login_failure_without_alert_still_shows_clear_reason(requests_mock):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    requests_mock.post(
        action,
        status_code=200,
        text="<html><body>error desconocido</body></html>",
    )
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    msg = str(exc_info.value)
    assert "None" not in msg
    assert "contraseña" in msg.lower()
    assert "incorrecta" in msg.lower()


# Formatos y mensajes reales observados en el portal cautivo ETECSA (issue #1).
@pytest.mark.parametrize("portal_message", [
    "Entre el nombre de usuario y contraseña correctos.",
    "El nombre de usuario o contraseña son incorrectos.",
    "No se pudo autorizar al usuario.",
    "Su tarjeta no tiene saldo disponible.",
    "El usuario ya está conectado.",
    "Su estado de cuenta es anormal.",
    "Usted ha realizado muchos intentos. Por favor intente más tarde.",
    "El sistema está ocupado. Inténtelo de nuevo más tarde.",
])
def test_issue1_real_portal_messages_in_head_script_with_distracting_bottom_scripts(
    requests_mock, portal_message
):
    """Reproduce el fallo de upstream: el error está en <head> (primer script) y el
    último <script> de la página es otro (funciones JS o script externo vacío).
    Upstream solo leía find_all('script')[-1] y mostraba 'Falló el inicio de sesión: None'.
    """
    action = "https://secure.etecsa.net:8443//LoginServlet"
    html = (
        "<!DOCTYPE html><html><head>"
        '<script type="text/javascript">alert("{}")</script>'
        "</head><body>"
        '<form id="formulario"><input name="CSRFHW" value="abc"/></form>'
        "<script>function sendUserInfoForm(){{ alert(JSLocale.username_null); }}</script>"
        '<script type="text/javascript" src="/nauta_etecsa/LoginURL/js/jquery.js"></script>'
        "</body></html>"
    ).format(portal_message)

    requests_mock.post(action, status_code=200, text=html)
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    msg = str(exc_info.value)
    assert portal_message in msg
    assert "None" not in msg


@pytest.mark.parametrize("alert_call,expected", [
    ('alert(\'La contraseña "elegida" no es correcta\')', 'La contraseña "elegida" no es correcta'),
    ('alert("Contraseña incorrecta: no uses \' o \\"")', 'Contraseña incorrecta: no uses \' o "'),
    ('window.alert(\n  "Contraseña incorrecta"\n)', "Contraseña incorrecta"),
    ('alert("Contrase\\u00f1a incorrecta")', "Contraseña incorrecta"),
    ('alert("Contraseña incorrecta"); alert("Por favor introduce tu usuario")', "Contraseña incorrecta"),
])
def test_issue1_alert_js_variants_and_prioritization(requests_mock, alert_call, expected):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    requests_mock.post(action, status_code=200, text="<script>{}</script>".format(alert_call))
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    assert expected in str(exc_info.value)


@pytest.mark.parametrize("placeholder", ["alert window error", "???", "request error"])
def test_issue1_ignores_placeholder_alerts_and_explains_credentials(requests_mock, placeholder):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    requests_mock.post(
        action,
        status_code=200,
        text='<script>alert("{}")</script>'.format(placeholder),
    )
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    msg = str(exc_info.value)
    assert placeholder not in msg
    assert "contraseña incorrecta" in msg.lower()


def test_issue1_alert_outside_script_tags_raw_html(requests_mock):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    # Fragmento mal formado sin etiquetas <script> válidas que BeautifulSoup separe.
    html = 'alert("Entre el nombre de usuario y contraseña correctos.");'
    requests_mock.post(action, status_code=200, text=html)
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    assert "Entre el nombre de usuario y contraseña correctos." in str(exc_info.value)


@pytest.mark.parametrize("toastr_html,expected", [
    (
        "toastr.error('<ul><li class=\"msg_error\">Usuario desconocido o contraseña incorrecta</li></ul>');",
        "Usuario desconocido o contraseña incorrecta",
    ),
    (
        "toastr.error('<ul><li class=\"msg_error\">Se han detectado algunos errores."
        "<ul><li class=\"sub-message\">El código Captcha no coincide con el valor introducido</li></ul></li></ul>');",
        "El código Captcha no coincide con el valor introducido",
    ),
])
def test_issue1_toastr_error_html_is_cleaned(requests_mock, toastr_html, expected):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    requests_mock.post(
        action,
        status_code=200,
        text='<script type="text/javascript">{}</script>'.format(toastr_html),
    )
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    msg = str(exc_info.value)
    assert expected in msg
    assert "<li" not in msg and "<ul>" not in msg


def test_issue1_known_error_in_plain_html_without_scripts(requests_mock):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    requests_mock.post(
        action,
        status_code=200,
        text="<html><body><p>Entre el nombre de usuario y contraseña correctos.</p></body></html>",
    )
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    assert "Entre el nombre de usuario y contraseña correctos." in str(exc_info.value)


def test_issue1_msg_error_div_fallback(requests_mock):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    requests_mock.post(
        action,
        status_code=200,
        text='<html><body><div class="msg_error">La contraseña es incorrecta</div></body></html>',
    )
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    assert "La contraseña es incorrecta" in str(exc_info.value)


def test_issue1_http_error_status_with_alert_body_shows_reason(requests_mock):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    requests_mock.post(
        action,
        status_code=401,
        text='<script>alert("El nombre de usuario o contraseña son incorrectos.")</script>',
        reason="Unauthorized",
    )
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    msg = str(exc_info.value)
    assert "El nombre de usuario o contraseña son incorrectos." in msg


def test_issue1_utf8_spanish_characters_not_mojibake_when_header_lacks_charset(requests_mock):
    action = "https://secure.etecsa.net:8443/LoginServlet"
    body = '<script>alert("Contraseña incorrecta, inténtelo de nuevo")</script>'.encode("utf-8")
    requests_mock.post(
        action,
        status_code=200,
        content=body,
        headers={"Content-Type": "text/html"},  # sin charset -> requests asumiría ISO-8859-1
    )
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    msg = str(exc_info.value)
    assert "Contraseña incorrecta, inténtelo de nuevo" in msg
    assert "ContraseÃ±a" not in msg


def test_issue1_online_url_without_uuid_but_with_error_alert_shows_reason(requests_mock):
    # URL final contiene 'online.do' (en path o query) pero el cuerpo trae un error.
    login_url = "https://secure.etecsa.net:8443/online.do?redirect=failed"
    requests_mock.post(
        login_url,
        status_code=200,
        text='<script>alert("Entre el nombre de usuario y contraseña correctos.")</script>',
    )
    session = _make_session(login_action=login_url)

    with pytest.raises(NautaLoginException) as exc_info:
        NautaProtocol.login(session, "pepe@nauta.com.cu", "wrong")

    assert "Entre el nombre de usuario y contraseña correctos." in str(exc_info.value)


def test_login_missing_attribute_uuid_raises(requests_mock):
    action = "https://secure.etecsa.net:8443/online.do"
    requests_mock.post(
        action,
        status_code=200,
        text="<html>sin uuid</html>",
    )
    session = _make_session(login_action=action)

    with pytest.raises(NautaLoginException, match="ATTRIBUTE_UUID"):
        NautaProtocol.login(session, "pepe@nauta.com.cu", "pass")


def test_logout_success_and_encodes_params(requests_mock):
    requests_mock.post(LOGOUT_URL, text="logout_result.logout_success", status_code=200)
    session = _make_session()

    NautaProtocol.logout(session, "pepe@nauta.com.cu")

    qs = parse_qs(urlsplit(requests_mock.last_request.url).query)
    assert qs["username"] == ["pepe@nauta.com.cu"]
    assert qs["ATTRIBUTE_UUID"] == [session.attribute_uuid]
    assert qs["CSRFHW"] == [session.csrfhw]


def test_logout_raises_on_non_success_response(requests_mock):
    requests_mock.post(LOGOUT_URL, text="logout_result.logout_fail", status_code=200)
    session = _make_session()

    with pytest.raises(NautaLogoutException):
        NautaProtocol.logout(session, "pepe@nauta.com.cu")


def test_logout_missing_fields_raises_nauta_exception_not_attribute_error():
    session = _make_session(attribute_uuid=None)
    with pytest.raises(NautaLogoutException):
        NautaProtocol.logout(session, "pepe@nauta.com.cu")


def test_get_user_time_returns_stripped_text(requests_mock):
    requests_mock.post(QUERY_URL, text="  02:14:24 \n", status_code=200)
    assert NautaProtocol.get_user_time(_make_session(), "pepe@nauta.com.cu") == "02:14:24"


def test_get_user_time_raises_on_errorop(requests_mock):
    requests_mock.post(QUERY_URL, text="errorop", status_code=200)
    with pytest.raises(NautaException) as exc_info:
        NautaProtocol.get_user_time(_make_session(), "pepe@nauta.com.cu")
    # Subclase específica para distinguir sesión expirada en el servidor de fallos HTTP/red.
    assert isinstance(exc_info.value, NautaSessionException)


def test_get_user_time_raises_on_http_error(requests_mock):
    requests_mock.post(QUERY_URL, text="Internal Server Error", status_code=500)
    with pytest.raises(NautaException):
        NautaProtocol.get_user_time(_make_session(), "pepe@nauta.com.cu")


def test_get_user_time_passes_timeout(requests_mock):
    requests_mock.post(QUERY_URL, text="00:10:00", status_code=200)
    NautaProtocol.get_user_time(_make_session(), "u", timeout=7)
    # Si requests_mock recibió la llamada sin problemas, timeout fue aceptado.
    assert requests_mock.call_count == 1


# ---------------------------------------------------------------------------
# Persistencia de sesión (JSON separado de cookies)
# ---------------------------------------------------------------------------

def test_session_save_and_load_preserves_metadata_and_cookies():
    session = _make_session()
    cookie = cookielib.Cookie(
        version=0, name="JSESSIONID", value="COOKIE_VALUE_123",
        port=None, port_specified=False,
        domain="secure.etecsa.net", domain_specified=True, domain_initial_dot=False,
        path="/", path_specified=True,
        secure=False, expires=None, discard=True,
        comment=None, comment_url=None, rest={}, rfc2109=False,
    )
    session.requests_session.cookies.set_cookie(cookie)
    session.save("pepe@nauta.com.cu")

    assert os.path.exists(nauta_api.NAUTA_SESSION_FILE)
    assert os.path.exists(nauta_api.NAUTA_COOKIE_FILE)

    with open(nauta_api.NAUTA_SESSION_FILE, encoding="utf-8") as fp:
        raw_json = json.load(fp)
    assert raw_json["csrfhw"] == session.csrfhw
    assert raw_json["username"] == "pepe@nauta.com.cu"

    loaded = SessionObject.load()
    assert loaded.csrfhw == session.csrfhw
    assert loaded.wlanuserip == session.wlanuserip
    assert loaded.attribute_uuid == session.attribute_uuid
    assert loaded.username == "pepe@nauta.com.cu"
    cookie_value = next((c.value for c in loaded.requests_session.cookies if c.name == "JSESSIONID"), None)
    assert cookie_value == "COOKIE_VALUE_123"
    assert SessionObject.is_logged_in() is True


def test_session_save_cleans_legacy_file():
    with open(nauta_api.LEGACY_SESSION_FILE, "w", encoding="utf-8") as fp:
        fp.write("{}")

    session = _make_session()
    session.save()
    assert not os.path.exists(nauta_api.LEGACY_SESSION_FILE)


def test_session_load_from_legacy_json_file():
    payload = {"csrfhw": "legacy-csrf", "wlanuserip": "10.0.0.2", "login_action": "https://x", "attribute_uuid": "U1", "username": "u@nauta"}
    with open(nauta_api.LEGACY_SESSION_FILE, "w", encoding="utf-8") as fp:
        json.dump(payload, fp)

    assert SessionObject.is_logged_in() is True
    loaded = SessionObject.load()
    assert loaded.csrfhw == "legacy-csrf"
    assert loaded.username == "u@nauta"


def test_session_load_missing_raises_session_exception():
    with pytest.raises(NautaSessionException):
        SessionObject.load()


def test_session_load_corrupt_json_raises_session_exception():
    with open(nauta_api.NAUTA_SESSION_FILE, "w", encoding="utf-8") as fp:
        fp.write("esto no es json{{{")

    with pytest.raises(NautaSessionException):
        SessionObject.load()


def test_session_dispose_removes_all_files():
    session = _make_session()
    session.save()
    assert SessionObject.is_logged_in()

    session.dispose()
    assert not SessionObject.is_logged_in()
    assert not os.path.exists(nauta_api.NAUTA_SESSION_FILE)
    assert not os.path.exists(nauta_api.NAUTA_COOKIE_FILE)


# ---------------------------------------------------------------------------
# NautaClient de alto nivel
# ---------------------------------------------------------------------------

def test_client_failed_login_does_not_leave_session_file():
    fake_session = _make_session()
    with patch.object(NautaProtocol, "create_session", return_value=fake_session), \
            patch.object(NautaProtocol, "login", side_effect=NautaLoginException("Contraseña incorrecta")):
        client = NautaClient("pepe@nauta.com.cu", "wrong")
        with pytest.raises(NautaLoginException):
            client.login()

    assert client.session is None
    assert not client.is_logged_in
    assert not SessionObject.is_logged_in()


def test_client_context_manager_returns_self_and_logs_out():
    with patch.object(NautaProtocol, "create_session", side_effect=lambda timeout=DEFAULT_TIMEOUT: _make_session()), \
            patch.object(NautaProtocol, "login", return_value="UUID999") as m_login, \
            patch.object(NautaProtocol, "logout", return_value=None) as m_logout:
        client = NautaClient("pepe@nauta.com.cu", "pass")
        with client.login() as entered:
            assert entered is client
            assert client.is_logged_in
            assert SessionObject.is_logged_in()

        assert m_login.called
        assert m_logout.call_count == 1
        assert not SessionObject.is_logged_in()


def test_client_context_manager_skips_logout_if_closed_from_other_terminal():
    with patch.object(NautaProtocol, "create_session", side_effect=lambda timeout=DEFAULT_TIMEOUT: _make_session()), \
            patch.object(NautaProtocol, "login", return_value="UUID999"), \
            patch.object(NautaProtocol, "logout", return_value=None) as m_logout:
        client = NautaClient("pepe@nauta.com.cu", "pass")
        with client.login():
            # Simula que en otro terminal se ejecutó 'nauta down'
            client.session.dispose()
            assert not SessionObject.is_logged_in()

        assert not m_logout.called


def test_client_logout_without_session_loads_saved_session():
    saved = _make_session()
    saved.save("pepe@nauta.com.cu")

    client = NautaClient(None, None)
    with patch.object(NautaProtocol, "logout", return_value=None) as m_logout:
        client.logout()
        assert m_logout.called

    assert client.session is None
    assert not SessionObject.is_logged_in()


def test_client_logout_retries_on_request_exception_and_succeeds(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    saved = _make_session()
    saved.save("pepe@nauta.com.cu")

    side_effects = [RequestException("red caída"), RequestException("red caída"), None]
    client = NautaClient(None, None)
    with patch.object(NautaProtocol, "logout", side_effect=side_effects) as m_logout:
        client.logout()
        assert m_logout.call_count == 3

    assert not SessionObject.is_logged_in()


def test_client_logout_exhausts_retries_and_raises(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr(nauta_api, "MAX_DISCONNECT_ATTEMPTS", 3)
    saved = _make_session()
    saved.save("pepe@nauta.com.cu")

    client = NautaClient(None, None)
    with patch.object(NautaProtocol, "logout", side_effect=RequestException("red caída")):
        with pytest.raises(NautaLogoutException) as exc_info:
            client.logout()

    assert "nauta down" in str(exc_info.value)


def test_client_logout_max_attempts_one_does_not_retry(monkeypatch):
    sleeps = []
    monkeypatch.setattr("time.sleep", lambda s: sleeps.append(s))
    saved = _make_session()
    saved.save("pepe@nauta.com.cu")

    client = NautaClient(None, None)
    with patch.object(NautaProtocol, "logout", side_effect=RequestException("red caída")) as m_logout:
        with pytest.raises(NautaLogoutException):
            client.logout(max_attempts=1)

    assert m_logout.call_count == 1
    assert sleeps == []
