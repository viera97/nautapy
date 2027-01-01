import subprocess
from unittest.mock import patch

import pytest
from requests import RequestException

from nautapy import cli, nauta_api
from nautapy.exceptions import NautaException, NautaLoginException
from nautapy.nauta_api import NautaClient, NautaProtocol, SessionObject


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
