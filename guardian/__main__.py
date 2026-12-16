"""Punto de entrada `python -m guardian` -> inicia el daemon residente `guardiand`."""
from __future__ import annotations

import sys
from .daemon import main

if __name__ == "__main__":
    sys.exit(main())
