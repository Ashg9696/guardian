"""Definición canónica única de «entregado» en GUARDIÁN (100 % compatible con Vigía).

Un entregable está entregado si y solo si:
  1. El archivo existe en disco;
  2. Pesa `min_bytes` o más;
  3. Su `st_mtime` es estrictamente mayor que `inicio` (cuando `inicio` no es None);
  4. Si `centinela` no es None, su última línea no vacía (sin espacios extremos, ignorando BOM UTF-8)
     coincide EXACTAMENTE con `centinela`.
"""
from __future__ import annotations

import os

COLA_BYTES = 65536
_BOM = "\ufeff"


def ultima_linea(ruta: str) -> str:
    """Última línea no vacía leyendo únicamente los últimos 64 KB del archivo."""
    with open(ruta, "rb") as f:
        f.seek(0, os.SEEK_END)
        tam = f.tell()
        f.seek(max(0, tam - COLA_BYTES))
        datos = f.read()
    for linea in reversed(datos.decode("utf-8", "replace").lstrip(_BOM).splitlines()):
        if linea.strip():
            return linea.strip()
    return ""


def termina_en_centinela(ruta: str, centinela: str) -> bool:
    return ultima_linea(ruta) == centinela


def falla_entregable(
    ruta: str,
    min_bytes: int = 1,
    centinela: str | None = None,
    inicio: float | None = None,
) -> str | None:
    """Devuelve None si el entregable cumple; de lo contrario, diagnóstico exacto de la falta."""
    try:
        if not os.path.isfile(ruta):
            return f"no existe {ruta}"
        st = os.stat(ruta)
        if st.st_size < min_bytes:
            return f"{ruta} pesa {st.st_size} B (mínimo {min_bytes})"
        if inicio is not None and st.st_mtime <= inicio:
            return f"{ruta} es anterior al inicio del encargo"
        if centinela is not None and not termina_en_centinela(ruta, centinela):
            return f"{ruta} no termina en el centinela {centinela!r}"
    except OSError as e:
        return f"no se pudo leer {ruta}: {e}"
    return None


def esta_entregado(
    ruta: str,
    min_bytes: int = 1,
    centinela: str | None = None,
    inicio: float | None = None,
) -> bool:
    return falla_entregable(ruta, min_bytes, centinela, inicio) is None
