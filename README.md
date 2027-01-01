# NautaPy (fork con correcciones)

__NautaPy__ Python API para el portal cautivo [Nauta](https://secure.etecsa.net:8443/) de Cuba + CLI.

Este repositorio es un fork mantenido de [`atscub/nautapy`](https://github.com/atscub/nautapy) con correcciones de persistencia de sesión, seguridad, empaquetado y manejo de errores.

Versión: 0.2.4

### Correcciones destacadas respecto a upstream

- **Compatibilidad TLS con el portal ETECSA en Python / OpenSSL modernos**: `secure.etecsa.net:8443` (servidor `OpenAS`) solo negocia TLSv1.2 con ciphers CBC con MAC SHA-1 (p. ej. `ECDHE-RSA-AES128-SHA`), que OpenSSL 3 y `urllib3` 2.x excluyen por defecto (`!SHA1`), provocando `SSLEOFError` ("Hubo un problema en la red") al hacer `nauta up` aunque clientes antiguos sí conectaran. Las sesiones HTTPS del cliente montan un adaptador con una lista de ciphers compatible (sin bajar `SECLEVEL` ni desactivar la verificación de certificados). Además, `is-online` ya no confunde el `403` de `cubadebate.cu` (filtro de la red ETECSA) con tener internet (confirma con sondas `generate_204` / Firefox) ni sigue redirecciones HTTPS al portal al comprobar conectividad, y los errores de red de la CLI incluyen el motivo técnico entre paréntesis.
- **Detener servicio cuando se agota el saldo/tiempo (issue 12 de upstream)**: durante `nauta up` en primer plano se consulta periódicamente (cada 10 s) el tiempo restante real en el portal (`getLeftTime`). Si llega a `00:00:00` o el portal confirma repetidamente que la sesión expiró (`errorop`), la CLI cierra la sesión y termina con código `0` en lugar de quedarse ejecutándose indefinidamente. Los errores transitorios de red o HTTP al consultar el saldo no cortan la conexión (tal como recomendó el autor en la issue). Al agotarse el tiempo se hace un único intento de logout y se limpian los archivos de sesión locales aunque la red ya esté cortada, evitando sesiones fantasma. También se muestra el tiempo restante estimado en la línea de estado en vivo.
- **Mensaje de error al fallar el login (issue 1 de upstream)**: cuando la contraseña es incorrecta (o falla el login por saldo, cuenta ya conectada, intentos excesivos, etc.), se muestra el motivo exacto devuelto por el portal. Se buscan los `alert(...)` en toda la página (no solo en el último `<script>`, que hacía que upstream imprimiera `Falló el inicio de sesión: None`), con comillas simples o dobles, y se soportan variantes `toastr.error(...)` y bloques `.msg_error`. Si el portal no devuelve un motivo legible, se informa explícitamente `contraseña incorrecta o credenciales inválidas` (nunca `None`). Un login fallido tampoco deja archivo de sesión activa.
- Persistencia correcta de sesión y cookies en archivos separados, timeouts HTTP y `run-connected` sin shell.

![Screenshot](screenshots/console-screenshot.png?raw=true)

## Requisitos

- Python 3.8 o superior.

## Instalación

Instalación desde este fork (rama `master` ya incluye las correcciones):

```bash
pip3 install --upgrade git+https://github.com/viera97/nautapy.git
```

O desde un checkout local (por ejemplo, como submódulo en `libs/nautapy`):

```bash
pip install -e ./libs/nautapy
```

## Modo de uso

### Usuarios guardados

Agregar un usuario (se pedirá la contraseña de forma interactiva y oculta):

```bash
nauta users add periquito@nauta.com.cu
```

Otros subcomandos:

```bash
nauta users list                         # listar usuarios
nauta users set-default periquito        # definir usuario predeterminado
nauta users set-password periquito       # actualizar contraseña (pide por prompt)
nauta users remove periquito@nauta.com.cu
```

> **Seguridad de contraseñas**
> - Se recomienda **no** pasar la contraseña por argumentos de la línea de comandos: queda visible en el historial de la shell y en la lista de procesos (`ps`). Use el prompt interactivo o la variable de entorno `NAUTA_PASSWORD`.
> - Las contraseñas guardadas en `users.db` se codifican en Base85 (ofuscación para no mostrarlas en texto plano al abrir la base, **no es cifrado fuerte**). El archivo `users.db` se crea con permisos `0600` cuando el sistema de archivos lo permite.

### Iniciar sesión

Especificando el usuario (exacto o prefijo único, p. ej. `periquito`):

```bash
nauta up periquito
```

Se muestra el tiempo en el terminal. Para cerrar la sesión pulse `Ctrl+C` o, desde otro terminal, ejecute `nauta down`.

- Duración máxima de la sesión en segundos (se desconecta automáticamente al cumplirse):

  ```bash
  nauta up --session-time 60 periquito
  ```

- Modo no interactivo (`--batch` / `-b`): inicia sesión y la deja abierta en segundo plano; ciérrela después con `nauta down`:

  ```bash
  nauta up --batch periquito
  ```

**Sin especificar el usuario:**

```bash
nauta up
```

Usa el usuario predeterminado o el primero que se haya agregado. La contraseña se toma en este orden: argumento `-p`/posicional, variable `NAUTA_PASSWORD`, contraseña guardada en la base de datos, y finalmente prompt interactivo.

### Cerrar sesión

```bash
nauta down
```

### Ejecutar un comando con conexión

```bash
nauta run-connected -- ping -c 4 8.8.8.8
nauta run-connected -u periquito -- python -c "print('online')"
```

- El comando se ejecuta **sin shell** (`subprocess.run` con lista de argumentos), conservando correctamente espacios y comillas y evitando inyección de shell.
- El código de salida del comando se propaga como código de salida de `nauta`.
- Si **no** hay conexión a internet, inicia sesión, ejecuta el comando y cierra la sesión al terminar (también si el comando falla).
- Si **ya** hay una conexión activa a internet, ejecuta el comando usando la conexión existente sin cerrarla (`--reuse-connection` se mantiene aceptado por compatibilidad).

El script `run-connected <cmd>` también está instalado como wrapper de `nauta run-connected`.

### Consultar información del usuario

```bash
nauta info            # usa el usuario de la sesión activa si la hay
nauta info periquito  # indica explícitamente un usuario
```

**Salida:**

```text
Usuario Nauta: periquito@nauta.com.cu
Tiempo restante: 02:14:24
```

(La consulta de crédito está deshabilitada en la CLI porque el portal restringe su consulta según el estado de conexión.)

### Determinar si hay conexión a internet

```bash
nauta is-online
```

```text
Online: No
```

### Determinar si hay una sesión abierta

```bash
nauta is-logged-in
```

```text
Sesión activa: No
```

## Uso como librería (API)

```python
from nautapy.nauta_api import NautaClient
from nautapy.exceptions import NautaException

client = NautaClient("periquito@nauta.com.cu", "mi_password", timeout=10)
try:
    with client.login() as c:
        print("Tiempo restante:", c.remaining_time)
except NautaException as ex:
    print("Error Nauta:", ex)
```

## Archivos de datos

Por defecto se guardan en `~/.local/share/nautapy` (puede cambiarse con la variable de entorno `NAUTA_DATA_DIR`):

- `users.db`: base SQLite con usuarios y contraseñas codificadas.
- `nauta-session.json`: metadatos de la sesión activa (`csrfhw`, `wlanuserip`, `attribute_uuid`, `username`, `login_action`).
- `nauta-session.cookies`: cookies de sesión en formato `MozillaCookieJar` (se guardan y restauran incluyendo cookies sin expiración).

## Desarrollo y tests

Los tests unitarios son 100 % offline y están aislados en directorios temporales:

```bash
pip install -r requirements/test.txt
pytest
```

Las pruebas contra el portal real (`test/test_protocol.py`) están marcadas como `integration` y **no se ejecutan por defecto**. Para correrlas explícitamente con una cuenta de prueba:

```bash
export NAUTA_RUN_INTEGRATION_TESTS=1
export TEST_NAUTA_USERNAME="periquito@nauta.com.cu"
export TEST_NAUTA_PASSWORD="tu_contraseña"
pytest -m integration test/test_protocol.py
```

## Licencia y créditos

MIT. Autor original: Abraham Toledo Sánchez ([@atscub](https://twitter.com/atscub)).
