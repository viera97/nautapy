import argparse
import os
import sqlite3
import subprocess
import sys
import time
from getpass import getpass

from base64 import b85encode, b85decode

from requests import RequestException

from nautapy.exceptions import NautaException, NautaSessionException
from nautapy.nauta_api import NautaClient, NautaProtocol, SessionObject
from nautapy import utils
from nautapy.__about__ import __cli__ as prog_name, __version__ as version
from nautapy import appdata_path


USERS_DB = os.path.join(appdata_path, "users.db")
PASSWORD_ENV_VAR = "NAUTA_PASSWORD"

# Intervalo (en segundos) entre consultas de saldo/tiempo restante al portal durante 'up'.
REMAINING_TIME_CHECK_INTERVAL = 10
# Respuestas "errorop" seguidas necesarias antes de dar por cerrada la sesión en el servidor.
MAX_SESSION_QUERY_ERRORS = 3


def users_db_connect():
    conn = sqlite3.connect(USERS_DB)
    try:
        os.chmod(USERS_DB, 0o600)
    except OSError:
        pass

    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS users (user TEXT, password TEXT)")
    cursor.execute("CREATE TABLE IF NOT EXISTS default_user (user TEXT)")

    conn.commit()
    return cursor, conn


def _escape_like(value):
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _resolve_user_row(cursor, user):
    """Busca usuario exacto o, si no existe, coincidencia única por prefijo."""
    cursor.execute("SELECT user, password FROM users WHERE user = ?", (user,))
    exact = cursor.fetchone()
    if exact:
        return exact

    cursor.execute(
        "SELECT user, password FROM users WHERE user LIKE ? ESCAPE '\\' ORDER BY user",
        (_escape_like(user) + '%',)
    )
    matches = cursor.fetchall()
    if len(matches) > 1:
        candidates = ", ".join(rec[0] for rec in matches)
        raise NautaException(
            "El usuario '{}' coincide con varios usuarios: {}".format(user, candidates)
        )
    if matches:
        return matches[0]
    return None


def _get_default_user():
    cursor, connection = users_db_connect()
    try:
        # Search for explicit default value
        cursor.execute("SELECT user FROM default_user LIMIT 1")
        rec = cursor.fetchone()
        if rec and rec[0]:
            return rec[0]

        # If no explicit value exists, find the first user added
        cursor.execute("SELECT user FROM users ORDER BY rowid LIMIT 1")
        rec = cursor.fetchone()
        if rec:
            return rec[0]
        return None
    finally:
        connection.close()


def _find_credentials(user, default_password=None):
    cursor, connection = users_db_connect()
    try:
        rec = _resolve_user_row(cursor, user)
        if rec:
            return rec[0], b85decode(rec[1]).decode('utf-8')
        return user, default_password
    finally:
        connection.close()


def _ask_password(prompt):
    try:
        password = getpass(prompt)
    except EOFError as ex:
        raise NautaException(
            "No se pudo leer la contraseña en modo interactivo. "
            "Use la variable de entorno {} o pásala como argumento.".format(PASSWORD_ENV_VAR)
        ) from ex
    if not password:
        raise NautaException("La contraseña no puede estar vacía")
    return password


def add_user(args):
    password = args.password or _ask_password("Contraseña para {}: ".format(args.user))

    cursor, connection = users_db_connect()
    try:
        cursor.execute("SELECT 1 FROM users WHERE user = ?", (args.user,))
        if cursor.fetchone():
            raise NautaException(
                "El usuario '{}' ya existe. Use '{} users set-password' para cambiar su contraseña".format(
                    args.user, prog_name
                )
            )

        cursor.execute("INSERT INTO users VALUES (?, ?)", (args.user, b85encode(password.encode('utf-8'))))
        connection.commit()
    finally:
        connection.close()

    print("Usuario guardado: {}".format(args.user))


def set_default_user(args):
    cursor, connection = users_db_connect()
    try:
        rec = _resolve_user_row(cursor, args.user)
        if not rec:
            raise NautaException(
                "El usuario '{}' no está guardado. Agréguelo primero con '{} users add'".format(
                    args.user, prog_name
                )
            )

        canonical_user = rec[0]
        cursor.execute("SELECT count(user) FROM default_user")
        res = cursor.fetchone()

        if res[0]:
            cursor.execute("UPDATE default_user SET user=?", (canonical_user,))
        else:
            cursor.execute("INSERT INTO default_user VALUES (?)", (canonical_user,))

        connection.commit()
    finally:
        connection.close()

    print("Usuario predeterminado: {}".format(canonical_user))


def remove_user(args):
    cursor, connection = users_db_connect()
    try:
        cursor.execute("DELETE FROM users WHERE user=?", (args.user,))
        removed = cursor.rowcount
        cursor.execute("DELETE FROM default_user WHERE user=?", (args.user,))
        connection.commit()
    finally:
        connection.close()

    if not removed:
        raise NautaException("El usuario '{}' no existe en la base de datos".format(args.user))

    print("Usuario eliminado: {}".format(args.user))


def set_password(args):
    password = args.password or _ask_password("Contraseña para {}: ".format(args.user))

    cursor, connection = users_db_connect()
    try:
        cursor.execute("UPDATE users SET password=? WHERE user=?", (b85encode(password.encode('utf-8')), args.user))
        updated = cursor.rowcount
        connection.commit()
    finally:
        connection.close()

    if not updated:
        raise NautaException(
            "El usuario '{}' no existe. Agréguelo con '{} users add'".format(args.user, prog_name)
        )

    print("Contraseña actualizada: {}".format(args.user))


def list_users(args):
    cursor, connection = users_db_connect()
    try:
        users = cursor.execute("SELECT user FROM users ORDER BY user").fetchall()
    finally:
        connection.close()

    for rec in users:
        print(rec[0])


def _get_credentials(args):
    user = getattr(args, "user", None) or _get_default_user()

    if not user:
        raise NautaException(
            "No existe ningún usuario. Debe crear uno. "
            "Ejecute '{} --help' para más ayuda".format(prog_name)
        )

    stored_user, stored_password = _find_credentials(user=user)
    password = (
        getattr(args, "password", None)
        or os.environ.get(PASSWORD_ENV_VAR)
        or stored_password
    )
    if not password:
        password = _ask_password("Contraseña para {}: ".format(stored_user))

    return stored_user, password


def up(args):
    if args.session_time is not None and args.session_time <= 0:
        raise NautaException("--session-time debe ser un entero positivo (en segundos)")

    user, password = _get_credentials(args)
    client = NautaClient(user=user, password=password)

    print("Conectando usuario: {}".format(client.user), flush=True)

    if args.batch:
        client.login()
        print("[Sesión iniciada]")
        print("Tiempo restante: {}".format(utils.val_or_error(lambda: client.remaining_time)))
        return

    with client.login():
        login_time = time.monotonic()
        print("[Sesión iniciada]")
        print("Tiempo restante: {}".format(utils.val_or_error(lambda: client.remaining_time)))
        print(
            "Presione Ctrl+C para desconectarse, o ejecute '{} down' desde otro terminal".format(
                prog_name
            )
        )

        stop_reason = None
        remaining_at_check = None
        last_time_check = login_time
        session_error_count = 0

        try:
            while True:
                if not client.is_logged_in:
                    break

                now = time.monotonic()
                elapsed = int(now - login_time)

                # Comprobar periódicamente el saldo/tiempo real en el portal (issue 12 de upstream).
                if now - last_time_check >= REMAINING_TIME_CHECK_INTERVAL:
                    last_time_check = now
                    try:
                        remaining_seconds = utils.strtime2seconds(client.remaining_time)
                    except RequestException:
                        # Fallo de red al consultar: transitorio, NO cortar la conexión.
                        pass
                    except NautaSessionException:
                        # El portal respondió "errorop": la sesión puede haber expirado
                        # en el servidor (típico al agotarse el saldo). Pedimos varias
                        # confirmaciones seguidas para no cortar por un fallo puntual.
                        session_error_count += 1
                        if session_error_count >= MAX_SESSION_QUERY_ERRORS:
                            stop_reason = (
                                "La sesión expiró o fue cerrada por el portal "
                                "(posible agotamiento de saldo)."
                            )
                            break
                    except NautaException:
                        # HTTP 500, respuesta vacía o formato inesperado: transitorio.
                        session_error_count = 0
                    else:
                        session_error_count = 0
                        remaining_at_check = remaining_seconds
                        if remaining_seconds <= 0:
                            stop_reason = "Se agotó el saldo/tiempo disponible de la cuenta."
                            break

                line = "\rTiempo de conexión: {}".format(utils.seconds2strtime(elapsed))

                if remaining_at_check is not None:
                    estimated = max(0, int(remaining_at_check - (now - last_time_check)))
                    line += " | Tiempo restante: {}".format(utils.seconds2strtime(estimated))

                if args.session_time is not None:
                    if elapsed >= args.session_time:
                        print(line, end="", flush=True)
                        break
                    line += " La sesión se cerrará en {}".format(
                        utils.seconds2strtime(args.session_time - elapsed)
                    )

                print(line, end="", flush=True)
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            print("\n\nCerrando sesión ...")
            if stop_reason:
                print(stop_reason)
                _close_session_after_expiry(client)
            else:
                print("Tiempo restante: {}".format(utils.val_or_error(lambda: client.remaining_time)))

    print("Sesión cerrada con éxito.")


def _close_session_after_expiry(client):
    """Cierra la sesión cuando el portal agotó el tiempo o invalidó la sesión.

    En ese momento la conexión ya puede estar cortada en el servidor: hacemos un solo
    intento de logout y, falle o no, garantizamos limpiar los archivos de sesión local
    para no dejar una sesión fantasma ni bloquear al usuario reintentando durante minutos.
    """
    try:
        client.logout(max_attempts=1)
    except (NautaException, RequestException):
        pass
    finally:
        if client.session is not None:
            client.session.dispose()
        client.session = None
        SessionObject().dispose()


def down(args):
    client = NautaClient(user=None, password=None)

    if client.is_logged_in:
        try:
            client.load_last_session()
        except NautaSessionException:
            # Archivo local corrupto: limpiarlo para no dejar bloqueada la CLI.
            client.session = None
            SessionObject().dispose()
            print("Se eliminó un archivo de sesión local corrupto (no había sesión válida que cerrar).")
            return

        client.user = client.session.username
        client.logout()
        print("Sesión cerrada con éxito")
    else:
        print("No hay ninguna sesión activa")


def is_logged_in(args):
    client = NautaClient(user=None, password=None)

    print("Sesión activa: {}".format(
        "Sí" if client.is_logged_in
        else "No"
    ))


def is_online(args):
    print("Online: {}".format(
        "Sí" if NautaProtocol.is_connected()
        else "No"
    ))


def _resolve_username(user):
    cursor, connection = users_db_connect()
    try:
        rec = _resolve_user_row(cursor, user)
        return rec[0] if rec else user
    finally:
        connection.close()


def info(args):
    client = NautaClient(user=None, password=None)
    has_saved_session = client.is_logged_in

    if has_saved_session:
        client.load_last_session()

    session_username = client.session.username if client.session else None

    if session_username and (
        not args.user or args.user == session_username or session_username.startswith(args.user)
    ):
        effective_user = session_username
    elif has_saved_session and session_username:
        if args.user:
            print(
                "Aviso: la sesión activa corresponde a {}, no a {}".format(session_username, args.user),
                file=sys.stderr
            )
        effective_user = session_username
    else:
        requested_user = args.user or _get_default_user()
        if not requested_user:
            raise NautaException(
                "No existe ningún usuario. Indique un usuario o agréguelo con '{} users add'".format(prog_name)
            )
        effective_user = _resolve_username(requested_user)

    client.user = effective_user

    print("Usuario Nauta: {}".format(effective_user))
    print("Tiempo restante: {}".format(
        utils.val_or_error(lambda: client.remaining_time)
    ))


def run_connected(args):
    cmd = list(args.cmd or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]

    if not cmd:
        raise NautaException(
            "Debe especificar un comando a ejecutar. Ejemplo: {} run-connected -- ls -la".format(prog_name)
        )

    if NautaProtocol.is_connected():
        print(
            "Ya hay una conexión activa a internet; ejecutando con la conexión existente.",
            file=sys.stderr
        )
        completed = subprocess.run(cmd)
        return completed.returncode

    user, password = _get_credentials(args)
    client = NautaClient(user, password)

    with client.login():
        completed = subprocess.run(cmd)

    return completed.returncode


def create_user_subparsers(subparsers):
    users_parser = subparsers.add_parser("users", help="Administrar usuarios guardados")
    user_subparsers = users_parser.add_subparsers()

    # Add user
    user_add_parser = user_subparsers.add_parser("add", help="Agregar un usuario")
    user_add_parser.set_defaults(func=add_user)
    user_add_parser.add_argument("user", help="Usuario Nauta")
    user_add_parser.add_argument("password", nargs="?", help="Password del usuario Nauta (no recomendado)")

    # Set default user
    user_set_default_parser = user_subparsers.add_parser("set-default", help="Establecer usuario predeterminado")
    user_set_default_parser.set_defaults(func=set_default_user)
    user_set_default_parser.add_argument("user", help="Usuario Nauta")

    # Set user password
    user_set_password_parser = user_subparsers.add_parser("set-password", help="Cambiar la contraseña de un usuario")
    user_set_password_parser.set_defaults(func=set_password)
    user_set_password_parser.add_argument("user", help="Usuario Nauta")
    user_set_password_parser.add_argument("password", nargs="?", help="Password del usuario Nauta (no recomendado)")

    # Remove user
    user_remove_parser = user_subparsers.add_parser("remove", help="Eliminar un usuario")
    user_remove_parser.set_defaults(func=remove_user)
    user_remove_parser.add_argument("user", help="Usuario Nauta")

    user_list_parser = user_subparsers.add_parser("list", help="Listar usuarios")
    user_list_parser.set_defaults(func=list_users)


def build_parser():
    parser = argparse.ArgumentParser(prog=prog_name)
    parser.add_argument("--version", action="version", version="{} v{}".format(prog_name, version))
    parser.add_argument("-d", "--debug", action="store_true", help="show debug info")

    subparsers = parser.add_subparsers()

    # Create user subparsers in another function
    create_user_subparsers(subparsers)

    # Login parser
    up_parser = subparsers.add_parser("up", help="Iniciar sesión en el portal Nauta")
    up_parser.set_defaults(func=up)
    up_parser.add_argument("-t", "--session-time", action="store", default=None, type=int, help="Tiempo de desconexión en segundos")
    up_parser.add_argument("-b", "--batch", action="store_true", default=False, help="Ejecutar en modo no interactivo (no cierra la sesión al terminar)")
    up_parser.add_argument("user", nargs="?", help="Usuario Nauta (exacto o prefijo único)")
    up_parser.add_argument("password", nargs="?", help="Password del usuario Nauta (no recomendado; use {} o prompt)".format(PASSWORD_ENV_VAR))

    # Logout parser
    down_parser = subparsers.add_parser("down", help="Cerrar la sesión activa")
    down_parser.set_defaults(func=down)

    # Is logged in parser
    is_logged_in_parser = subparsers.add_parser("is-logged-in", help="Indicar si hay una sesión abierta")
    is_logged_in_parser.set_defaults(func=is_logged_in)

    # Is online parser
    is_online_parser = subparsers.add_parser("is-online", help="Indicar si hay conexión a internet")
    is_online_parser.set_defaults(func=is_online)

    # User information parser
    info_parser = subparsers.add_parser("info", help="Consultar información del usuario")
    info_parser.set_defaults(func=info)
    info_parser.add_argument("user", nargs="?", help="Usuario Nauta")
    info_parser.add_argument("password", nargs="?", help="Password del usuario Nauta (no recomendado)")

    # Run connected parser
    run_connected_parser = subparsers.add_parser("run-connected", help="Ejecutar un comando con conexión")
    run_connected_parser.set_defaults(func=run_connected)
    run_connected_parser.add_argument("-u", "--user", required=False, help="Usuario Nauta")
    run_connected_parser.add_argument("-p", "--password", required=False, help="Password del usuario Nauta (no recomendado)")
    run_connected_parser.add_argument(
        "-rc", "--reuse-connection", action="store_true", required=False,
        help="(compatibilidad) Reutilizar la conexión activa si ya hay internet; ya es el comportamiento por defecto"
    )
    run_connected_parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Comando y argumentos a ejecutar (puede precederse de --)")

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if "func" not in args:
        parser.print_help()
        return 1

    try:
        result = args.func(args)
        return int(result) if result is not None else 0
    except NautaException as ex:
        print(str(ex) or ex.__class__.__name__, file=sys.stderr)
        return 1
    except RequestException as ex:
        detail = str(ex).strip() or ex.__class__.__name__
        print(
            "Hubo un problema en la red, por favor revise su conexión ({})".format(detail),
            file=sys.stderr
        )
        return 1
    except KeyboardInterrupt:
        print("\nOperación cancelada por el usuario", file=sys.stderr)
        return 130
