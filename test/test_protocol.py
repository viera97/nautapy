"""
Pruebas de integración contra el portal Nauta real (blackbox).

NO se ejecutan por defecto (marcadas como `integration` y además protegidas por
una variable de entorno explícita). Para ejecutarlas:

    export NAUTA_RUN_INTEGRATION_TESTS=1
    export TEST_NAUTA_USERNAME="periquito@nauta.com.cu"
    export TEST_NAUTA_PASSWORD="tu_contraseña"
    pytest -m integration test/test_protocol.py
"""

import os

import pytest

from nautapy.nauta_api import NautaClient, NautaProtocol


pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("NAUTA_RUN_INTEGRATION_TESTS") != "1",
        reason="Prueba contra el portal real deshabilitada (defina NAUTA_RUN_INTEGRATION_TESTS=1)",
    ),
]


def get_env_or_raise(env_var_name):
    env_var_val = os.getenv(env_var_name)
    if not env_var_val:
        pytest.fail("La variable de entorno {} no está definida".format(env_var_name))
    return env_var_val


def test_nauta_protocol_logs_in_and_out():
    username = get_env_or_raise("TEST_NAUTA_USERNAME")
    password = get_env_or_raise("TEST_NAUTA_PASSWORD")

    client = NautaClient(username, password)
    try:
        with client.login():
            assert client.is_logged_in
            remaining = client.remaining_time
            assert remaining
    finally:
        if client.is_logged_in:
            client.load_last_session()
            client.logout()

    assert not client.is_logged_in


def test_nauta_protocol_create_session_fields():
    username = get_env_or_raise("TEST_NAUTA_USERNAME")
    assert username  # valida presencia de credenciales configuradas

    if NautaProtocol.is_connected():
        pytest.skip("Ya existe una conexión a internet activa en este equipo")

    session = NautaProtocol.create_session()
    assert session.csrfhw
    assert session.wlanuserip
    assert session.login_action
