import os


appdata_path = os.environ.get("NAUTA_DATA_DIR") or os.path.expanduser("~/.local/share/nautapy")
try:
    os.makedirs(appdata_path, exist_ok=True)
    try:
        os.chmod(appdata_path, 0o700)
    except OSError:
        pass
except OSError:
    # No impedir la importación si el directorio no se puede crear; las operaciones
    # que lo necesiten lanzarán el error correspondiente al momento de usarlo.
    pass
