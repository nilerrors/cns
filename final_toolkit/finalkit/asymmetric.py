"""Adapter for the repository's existing, tested asymmetric-crypto toolkit.

No RSA/ElGamal/DSA implementation is duplicated here. The backend is the
installed ``cnscrypto`` module or ``sessions/toolkit/cnscrypto.py`` in this tree.
"""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path
from types import ModuleType

_BACKEND: ModuleType | None = None


def backend() -> ModuleType:
    """Load cnscrypto once, with an actionable error if it is unavailable."""
    global _BACKEND
    if _BACKEND is not None:
        return _BACKEND
    try:
        _BACKEND = importlib.import_module("cnscrypto")
        return _BACKEND
    except ImportError:
        pass
    path = Path(__file__).resolve().parents[2] / "toolkit" / "cnscrypto.py"
    if not path.is_file():
        raise RuntimeError("cnscrypto not found; run sessions/setup.sh or keep sessions/toolkit intact")
    spec = importlib.util.spec_from_file_location("cns_existing_cnscrypto", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _BACKEND = module
    return module


def __getattr__(name: str):
    """Re-export the existing toolkit's plain-function API lazily."""
    if name.startswith("_"):
        raise AttributeError(name)
    return getattr(backend(), name)


def _load_cli_module(filename: str, import_name: str) -> ModuleType:
    """Load one existing CLI without changing its arguments or global commands."""
    try:
        return importlib.import_module(import_name)
    except ImportError:
        path = Path(__file__).resolve().parents[2] / "toolkit" / filename
        if not path.is_file():
            raise RuntimeError(f"missing existing toolkit CLI: {path}")
        spec = importlib.util.spec_from_file_location("cns_existing_" + import_name, path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


def rsa_main() -> None:
    """Run the existing auto-detecting RSA CLI."""
    _load_cli_module("solve_rsa.py", "solve_rsa").main()


def elgamal_main() -> None:
    """Run the existing ElGamal CLI."""
    _load_cli_module("solve_elgamal.py", "solve_elgamal").main()


def dsa_main() -> None:
    """Run the existing DSA CLI."""
    _load_cli_module("solve_dsa.py", "solve_dsa").main()
