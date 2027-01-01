import os
import subprocess
from unittest.mock import patch

import pytest
from requests import RequestException

from nautapy import cli, nauta_api
from nautapy.exceptions import (
    NautaException,
    NautaLoginException,
    NautaLogoutException,
    NautaSessionException,
)
from nautapy.nauta_api import (
    CHECK_PAGE,
    LOGIN_URL,
    NautaClient,
    NautaProtocol,
    SessionObject,
)


def _read_asset(name):
    path = os.path.join(os.path.dirname(__file__), "assets", name)
    with open(path, encoding="utf-8") as fp:
        return fp.read()


def test_main_without_subcommand_prints_help_and_fails(capsys):
    rc = cli.main([])
    captured = capsys.readouterr()
    assert rc == 1
    assert "usage:" in captured.out


def test_add_and_list_users(capsys):
    assert cli.main(["users", "add", "b@nauta.com.cu", "passb"]) == 0
    assert cli.main(["users", "add", "a@nauta.com.cu", "passa"]) == 0
    assert cli.main(["users", "list"]) == 0

    out = capsys.readouterr().out.splitlines()
    assert "a@nauta.com.cu" in out
    assert "b@nauta.com.cu" in out
    assert out[-2:] == ["a@nauta.com.cu", "b@nauta.com.cu"]


def test_add_duplicate_user_fails(capsys):
    assert cli.main(["users", "add", "a@nauta.com.cu", "pass1"]) == 0
    rc = cli.main(["users", "add", "a@nauta.com.cu", "pass2"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "ya existe" in captured.err


def test_add_user_prompts_password_when_missing(monkeypatch, capsys):
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "prompted-pass")
    assert cli.main(["users", "add", "p@nauta.com.cu"]) == 0
    assert cli._find_credentials("p@nauta.com.cu")[1] == "prompted-pass"


def test_set_password_unknown_user_fails(capsys):
    rc = cli.main(["users", "set-password", "nadie", "pass"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "no existe" in captured.err


def test_set_password_updates_existing(capsys):
    cli.main(["users", "add", "a@nauta.com.cu", "old"])
    assert cli.main(["users", "set-password", "a@nauta.com.cu", "new"]) == 0
    assert cli._find_credentials("a@nauta.com.cu")[1] == "new"


def test_set_default_and_remove_user(capsys):
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    assert cli.main(["users", "set-default", "pepe"]) == 0
    assert cli._get_default_user() == "pepe@nauta.com.cu"

    # Al borrar el usuario por defecto, no debe quedar un default huérfano
    assert cli.main(["users", "remove", "pepe@nauta.com.cu"]) == 0
    assert cli._get_default_user() is None


def test_set_default_unknown_user_fails(capsys):
    rc = cli.main(["users", "set-default", "fantasma"])
    assert rc == 1
    assert "no está guardado" in capsys.readouterr().err


def test_remove_nonexistent_user_fails(capsys):
    rc = cli.main(["users", "remove", "fantasma"])
    assert rc == 1
    assert "no existe" in capsys.readouterr().err


def test_unique_prefix_matches_full_user(capsys):
    cli.main(["users", "add", "pepe@nauta.com.cu", "pepe-pass"])
    cli.main(["users", "add", "otro@nauta.com.cu", "otro-pass"])
    capsys.readouterr()

    user, password = cli._get_credentials(type("A", (), {"user": "pepe", "password": None})())
    assert user == "pepe@nauta.com.cu"
    assert password == "pepe-pass"


def test_ambiguous_prefix_fails_cleanly(capsys):
    cli.main(["users", "add", "pepe1@nauta.com.cu", "p1"])
    cli.main(["users", "add", "pepe2@nauta.com.cu", "p2"])
    capsys.readouterr()

    with pytest.raises(NautaException, match="varios usuarios"):
        cli._get_credentials(type("A", (), {"user": "pepe", "password": None})())


def test_password_env_var_preferred_over_stored(monkeypatch):
    cli.main(["users", "add", "pepe@nauta.com.cu", "stored-pass"])
    monkeypatch.setenv("NAUTA_PASSWORD", "env-pass")

    _, password = cli._get_credentials(type("A", (), {"user": "pepe", "password": None})())
    assert password == "env-pass"


def test_up_session_time_must_be_positive(capsys):
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    rc = cli.main(["up", "--session-time", "0", "pepe"])
    assert rc == 1
    assert "session-time" in capsys.readouterr().err


def test_run_connected_offline_logs_in_runs_without_shell_and_closes():
    completed = subprocess.CompletedProcess(args=["echo", "hi there"], returncode=7)

    class DummyCM:
        def __init__(self):
            self.entered = False
            self.exited = False

        def __enter__(self):
            self.entered = True
            return self

        def __exit__(self, *exc):
            self.exited = True
            return False

    dummy = DummyCM()
    with patch.object(NautaProtocol, "is_connected", return_value=False), \
            patch.object(NautaClient, "login", return_value=dummy), \
            patch("nautapy.cli.subprocess.run", return_value=completed) as m_run:
        rc = cli.main(["run-connected", "-u", "u@nauta.com.cu", "-p", "pass", "--", "echo", "hi there"])

    assert rc == 7
    assert dummy.entered and dummy.exited
    assert m_run.called
    args, kwargs = m_run.call_args
    assert args[0] == ["echo", "hi there"]
    assert kwargs.get("shell") in (None, False)


def test_run_connected_online_uses_existing_connection_without_login():
    completed = subprocess.CompletedProcess(args=["true"], returncode=0)
    dummy_login = None

    with patch.object(NautaProtocol, "is_connected", return_value=True), \
            patch.object(NautaClient, "login") as m_login, \
            patch("nautapy.cli.subprocess.run", return_value=completed) as m_run:
        rc = cli.main(["run-connected", "--", "true"])

    assert rc == 0
    assert not m_login.called
    assert m_run.call_args[0][0] == ["true"]


def test_run_connected_requires_command(capsys):
    with patch.object(NautaProtocol, "is_connected", return_value=False):
        rc = cli.main(["run-connected"])

    assert rc == 1
    assert "comando" in capsys.readouterr().err.lower()


def test_main_handles_network_error(capsys):
    with patch.object(NautaProtocol, "is_connected", side_effect=RequestException("boom")):
        rc = cli.main(["is-online"])

    captured = capsys.readouterr()
    assert rc == 1
    assert "problema en la red" in captured.err


def test_main_network_error_shows_underlying_detail(capsys):
    from requests.exceptions import SSLError

    with patch.object(NautaProtocol, "is_connected", side_effect=SSLError("EOF occurred in violation of protocol")):
        rc = cli.main(["is-online"])

    captured = capsys.readouterr()
    assert rc == 1
    assert "problema en la red" in captured.err
    assert "EOF occurred in violation of protocol" in captured.err


def test_main_handles_nauta_exception_with_exit_code_1(capsys):
    with patch.object(NautaProtocol, "is_connected", side_effect=NautaLoginException("login malo")):
        rc = cli.main(["is-online"])

    captured = capsys.readouterr()
    assert rc == 1
    assert "login malo" in captured.err


def test_info_uses_session_username_when_logged_in(monkeypatch, capsys):
    s = SessionObject(login_action="a", csrfhw="c", wlanuserip="10.0.0.1", attribute_uuid="U", username="activo@nauta.com.cu")
    s.save("activo@nauta.com.cu")

    monkeypatch.setattr(NautaProtocol, "get_user_time", classmethod(lambda cls, session, username, timeout=10: "01:02:03"))

    rc = cli.main(["info"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "activo@nauta.com.cu" in out
    assert "01:02:03" in out


def test_down_cleans_corrupt_session_file(capsys):
    with open(nauta_api.NAUTA_SESSION_FILE, "w", encoding="utf-8") as fp:
        fp.write("{{{ corrupto")

    assert SessionObject.is_logged_in() is True
    rc = cli.main(["down"])
    assert rc == 0
    assert SessionObject.is_logged_in() is False
    assert "corrupto" in capsys.readouterr().out


def _mock_full_login_flow(requests_mock, login_response_html, status_code=200):
    # is_connected() consulta CHECK_PAGE: contenido con secure.etecsa.net => offline (portal cautivo).
    requests_mock.get(CHECK_PAGE, content=b"<html>secure.etecsa.net</html>", status_code=200)
    requests_mock.get(LOGIN_URL, text=_read_asset("landing.html"), status_code=200)
    requests_mock.post(LOGIN_URL, text=_read_asset("login_page.html"), status_code=200)
    # El action del formulario en login_page.html es ...:8443//LoginServlet (doble slash intencional).
    requests_mock.post(
        "https://secure.etecsa.net:8443//LoginServlet",
        text=login_response_html,
        status_code=status_code,
    )


@pytest.mark.parametrize("login_html,expected_reason", [
    (
        '<html><head><script>alert("Entre el nombre de usuario y contraseña correctos.");</script></head>'
        "<body><script>alert(JSLocale.username_null)</script></body></html>",
        "Entre el nombre de usuario y contraseña correctos.",
    ),
    (
        '<html><body><script>alert("El nombre de usuario o contraseña son incorrectos.")</script></body></html>',
        "El nombre de usuario o contraseña son incorrectos.",
    ),
    (
        '<script>toastr.error(\'<ul><li class="msg_error">Usuario desconocido o contraseña incorrecta</li></ul>\');</script>',
        "Usuario desconocido o contraseña incorrecta",
    ),
    (
        "<html><body>Página de login sin mensaje legible</body></html>",
        "contraseña incorrecta",
    ),
])
@pytest.mark.parametrize("batch", [False, True])
def test_issue1_cli_up_wrong_password_shows_error_and_leaves_no_session(
    requests_mock, capsys, login_html, expected_reason, batch
):
    _mock_full_login_flow(requests_mock, login_html)

    assert cli.main(["users", "add", "pepe@nauta.com.cu", "wrongpass"]) == 0
    capsys.readouterr()

    argv = ["up", "pepe"] + (["--batch"] if batch else [])
    rc = cli.main(argv)

    captured = capsys.readouterr()
    assert rc == 1
    assert "Falló el inicio de sesión:" in captured.err
    assert expected_reason.lower() in captured.err.lower()
    assert "None" not in captured.err
    assert "[Sesión iniciada]" not in captured.out
    assert SessionObject.is_logged_in() is False
    assert not os.path.exists(nauta_api.NAUTA_SESSION_FILE)


# ---------------------------------------------------------------------------
# Issue 12 de upstream: detener el servicio cuando se acaba el saldo/tiempo
# ---------------------------------------------------------------------------

def _install_fake_up_client(monkeypatch, remaining_values, logout_fails=False, max_ticks=50, monotonic_values=None):
    state = {"instances": [], "ticks": 0}
    values = list(remaining_values)
    clock = list(monotonic_values or [])

    class FakeClient:
        def __init__(self, user, password, timeout=10):
            self.user = user
            self.password = password
            self.timeout = timeout
            self.session = None
            self.remaining_queries = 0
            self.logout_max_attempts = []
            state["instances"].append(self)

        @property
        def is_logged_in(self):
            return SessionObject.is_logged_in()

        def login(self):
            s = SessionObject(
                login_action="a", csrfhw="c", wlanuserip="10.0.0.1",
                attribute_uuid="U", username=self.user,
            )
            s.save(self.user)
            self.session = s
            return self

        @property
        def remaining_time(self):
            self.remaining_queries += 1
            value = values.pop(0) if len(values) > 1 else (values[0] if values else "01:00:00")
            if isinstance(value, Exception):
                raise value
            return value

        def logout(self, max_attempts=None):
            self.logout_max_attempts.append(max_attempts)
            if logout_fails:
                raise NautaLogoutException("simulado: portal inaccesible al hacer logout")
            if self.session is not None:
                self.session.dispose()
            self.session = None

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            if SessionObject.is_logged_in():
                self.logout()
            else:
                self.session = None
            return False

    def fake_sleep(seconds):
        state["ticks"] += 1
        if state["ticks"] > max_ticks:
            raise AssertionError("up() no se detuvo dentro del límite esperado de iteraciones")

    def fake_monotonic():
        if clock:
            return clock.pop(0)
        return 100.0

    monkeypatch.setattr(cli, "NautaClient", FakeClient)
    monkeypatch.setattr(cli, "REMAINING_TIME_CHECK_INTERVAL", 0)
    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    if monotonic_values is not None:
        monkeypatch.setattr(cli.time, "monotonic", fake_monotonic)
    return state


def test_issue12_up_stops_when_remaining_time_reaches_zero(monkeypatch, capsys):
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    state = _install_fake_up_client(
        monkeypatch, ["00:00:05", "00:00:03", "00:00:01", "00:00:00"]
    )

    rc = cli.main(["up", "pepe"])

    out = capsys.readouterr().out
    assert rc == 0
    assert "Se agotó el saldo/tiempo disponible de la cuenta." in out
    assert "Tiempo restante: 00:00:03" in out  # muestra saldo restante en vivo
    assert "Sesión cerrada con éxito." in out
    assert state["ticks"] == 2  # se detuvo en la 3.ª consulta del bucle
    instance = state["instances"][0]
    assert instance.logout_max_attempts == [1]  # un solo intento de logout, sin doble logout
    assert SessionObject.is_logged_in() is False


def test_issue12_up_continues_on_network_and_format_errors_when_checking_time(monkeypatch, capsys):
    """Requisito explícito del comentario de atscub: errores de red al pedir remaining_time no cortan."""
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    state = _install_fake_up_client(
        monkeypatch,
        [
            "00:00:30",
            RequestException("read timed out"),
            RequestException("connection reset"),
            NautaException("Fallo al obtener el tiempo restante: 500 - Internal Server Error"),
            "respuesta-basura-sin-formato",
            "00:00:00",
        ],
    )

    rc = cli.main(["up", "pepe"])

    out = capsys.readouterr().out
    assert rc == 0
    assert "Se agotó el saldo/tiempo disponible de la cuenta." in out
    assert state["ticks"] == 4  # sobrevivió a las 4 consultas con error y paró en la 5.ª
    assert SessionObject.is_logged_in() is False


def test_issue12_up_ignores_isolated_errorop_errors(monkeypatch, capsys):
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    err = NautaSessionException("No se pudo consultar el tiempo restante (errorop): sesión expirada o inválida")
    state = _install_fake_up_client(
        monkeypatch, ["00:00:30", err, err, "00:00:00"]
    )

    rc = cli.main(["up", "pepe"])

    out = capsys.readouterr().out
    assert rc == 0
    assert "Se agotó el saldo/tiempo disponible de la cuenta." in out
    assert "La sesión expiró o fue cerrada por el portal" not in out
    assert state["ticks"] == 2


def test_issue12_up_stops_after_persistent_errorop_session_expiry(monkeypatch, capsys):
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    err = NautaSessionException("No se pudo consultar el tiempo restante (errorop): sesión expirada o inválida")
    state = _install_fake_up_client(
        monkeypatch, ["00:00:30", err, err, err]
    )

    rc = cli.main(["up", "pepe"])

    out = capsys.readouterr().out
    assert rc == 0
    assert "La sesión expiró o fue cerrada por el portal" in out
    assert state["ticks"] == cli.MAX_SESSION_QUERY_ERRORS - 1
    assert state["instances"][0].logout_max_attempts == [1]
    assert SessionObject.is_logged_in() is False


def test_issue12_up_cleans_local_session_when_logout_fails_after_balance_exhaustion(monkeypatch, capsys):
    """Si ETECSA ya cortó la red al acabar el saldo, no falla con rc=1 ni deja sesión fantasma."""
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    state = _install_fake_up_client(
        monkeypatch, ["00:00:05", "00:00:00"], logout_fails=True
    )

    rc = cli.main(["up", "pepe"])

    captured = capsys.readouterr()
    assert rc == 0
    assert "Se agotó el saldo/tiempo disponible de la cuenta." in captured.out
    assert "Sesión cerrada con éxito." in captured.out
    assert "nauta down" not in captured.err
    assert state["instances"][0].logout_max_attempts == [1]
    assert SessionObject.is_logged_in() is False
    assert not os.path.exists(nauta_api.NAUTA_SESSION_FILE)


def test_issue12_up_session_time_limit_uses_normal_logout_path(monkeypatch, capsys):
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    state = _install_fake_up_client(
        monkeypatch,
        ["01:00:00"],
        monotonic_values=[100.0, 100.5, 101.2, 102.0],
    )
    # Sin consultas periódicas para probar aisladamente el cierre por --session-time.
    monkeypatch.setattr(cli, "REMAINING_TIME_CHECK_INTERVAL", 9999)

    rc = cli.main(["up", "--session-time", "2", "pepe"])

    out = capsys.readouterr().out
    assert rc == 0
    assert "Se agotó el saldo/tiempo disponible de la cuenta." not in out
    assert "Sesión cerrada con éxito." in out
    # Salida normal por --session-time: pasa por __exit__ con logout estándar (max_attempts=None).
    assert state["instances"][0].logout_max_attempts == [None]
    assert SessionObject.is_logged_in() is False


def _mock_real_client_portal(monkeypatch, get_user_time_effects, logout_effect=None):
    times = list(get_user_time_effects)
    logout_calls = []

    def fake_create_session(cls, timeout=10):
        return SessionObject(
            login_action="https://secure.etecsa.net:8443//LoginServlet",
            csrfhw="CSRF123", wlanuserip="10.0.0.2",
        )

    def fake_login(cls, session, username, password, timeout=10):
        return "UUID123"

    def fake_get_user_time(cls, session, username, timeout=10):
        value = times.pop(0) if len(times) > 1 else times[0]
        if isinstance(value, Exception):
            raise value
        return value

    def fake_logout(cls, session, username, timeout=10):
        logout_calls.append(username)
        if isinstance(logout_effect, Exception):
            raise logout_effect
        return None

    monkeypatch.setattr(NautaProtocol, "create_session", classmethod(fake_create_session))
    monkeypatch.setattr(NautaProtocol, "login", classmethod(fake_login))
    monkeypatch.setattr(NautaProtocol, "get_user_time", classmethod(fake_get_user_time))
    monkeypatch.setattr(NautaProtocol, "logout", classmethod(fake_logout))
    monkeypatch.setattr(cli, "REMAINING_TIME_CHECK_INTERVAL", 0)
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    return logout_calls


def test_issue12_real_nauta_client_stops_and_logs_out_once_on_zero_balance(monkeypatch, capsys):
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    logout_calls = _mock_real_client_portal(
        monkeypatch, ["00:00:05", "00:00:00"], logout_effect=None
    )

    rc = cli.main(["up", "pepe"])

    assert rc == 0
    assert "Se agotó el saldo/tiempo disponible de la cuenta." in capsys.readouterr().out
    # Una única llamada al LogoutServlet real (no la repite __exit__ al salir del with).
    assert logout_calls == ["pepe@nauta.com.cu"]
    assert SessionObject.is_logged_in() is False


def test_issue12_real_nauta_client_survives_network_cut_on_logout_after_saldo_exhaustion(monkeypatch, capsys):
    cli.main(["users", "add", "pepe@nauta.com.cu", "pass"])
    logout_calls = _mock_real_client_portal(
        monkeypatch,
        ["00:00:05", "00:00:00"],
        logout_effect=RequestException("la red ya está cortada"),
    )
    sleeps = []
    monkeypatch.setattr("time.sleep", lambda s: sleeps.append(s))

    rc = cli.main(["up", "pepe"])

    assert rc == 0
    assert "Sesión cerrada con éxito." in capsys.readouterr().out
    assert len(logout_calls) == 1  # un solo intento (no 10 reintentos con sleeps)
    assert sleeps == []
    assert SessionObject.is_logged_in() is False
