"""Optional driver-specific recovery adapters.

Keeps vendor/chip-specific source-trial helpers (such as FocalTech touchscreen
firmware/diagnostics hooks) behind an explicit registry instead of leaking
direct imports into generic orchestration code.
"""
from importlib import import_module

_REGISTRY = {
    "focaltech": "krlib.focaltech",
}


def register(name, module_path):
    """Register an optional driver-specific adapter module by config key."""
    _REGISTRY[name] = module_path


def available():
    """Return sorted names of registered driver adapters."""
    return sorted(_REGISTRY)


def load(name):
    """Lazily import a registered driver adapter module, or return None."""
    target = _REGISTRY.get(name)
    return import_module(target) if target else None
