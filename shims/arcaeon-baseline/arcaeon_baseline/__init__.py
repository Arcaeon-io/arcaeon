# SPDX-License-Identifier: LicenseRef-Arcaeon-Software-License-and-Intellectual-Property-Notice
"""arcaeon_baseline: compatibility shim. This code now lives in `arcaeon.prove.baseline`.

`pip install arcaeon-baseline` installs `arcaeon` and this one forwarding module, nothing
else. Every old name (and every old submodule, `arcaeon_baseline.<name>`) resolves to
the same object in its new home. The shim has no removal date yet;
it will be set from download counts (SUNSET_DATE).
"""
import importlib as _importlib
import importlib.abc as _abc
import importlib.util as _util
import sys as _sys
import warnings as _warnings

_NEW = "arcaeon.prove.baseline"

#: this shim's own release (its pyproject version), not the moved code's
__version__ = "0.1.11"

#: old submodule -> its new home (MIGRATION.md, "Per-module tables")
_SUBMODULES = {
    'arcaeon_baseline.__main__': 'arcaeon.prove.baseline.__main__',
    'arcaeon_baseline.cli': 'arcaeon.prove.baseline.cli',
    'arcaeon_baseline.runner': 'arcaeon.prove.baseline.runner',
    'arcaeon_baseline.scoring': 'arcaeon.prove.baseline.scoring',
    'arcaeon_baseline.selftest': 'arcaeon.prove.baseline.selftest',
}

#: the old package's own __all__, unchanged
__all__ = ['Probe',
           'load_probes',
           'probe_set_digest',
           'run_probes',
           'aggregate',
           'register',
           'compare',
           'Runner',
           'CmdRunner',
           'CallableRunner',
           'RunnerError',
           'REGISTRATION_SCHEMA',
           'DIFF_SCHEMA',
           'SCORING_SEMANTICS',
           'SCHEMA_HISTORY']

#: The removal date. None = not decided: it will be set from download counts,
#: and until then the warning says so instead of naming a release.
SUNSET_DATE = None
_WHEN = (f"removed on {SUNSET_DATE}" if SUNSET_DATE
         else "no removal date yet; it will be set from download counts")

_warnings.warn(f"arcaeon_baseline is deprecated: import arcaeon.prove.baseline instead ({_WHEN})",
               DeprecationWarning, stacklevel=2)

_target = _importlib.import_module(_NEW)


def __getattr__(name):
    try:
        return getattr(_target, name)
    except AttributeError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None


def __dir__():
    return sorted(set(globals()) | set(dir(_target)))


class _Alias(_abc.MetaPathFinder, _abc.Loader):
    """`import arcaeon_baseline.x` returns the new module itself, not a copy."""

    def find_spec(self, name, path=None, target=None):
        if name not in _SUBMODULES:
            return None
        return _util.spec_from_loader(name, self, is_package=self.is_package(name))

    def create_module(self, spec):
        return _importlib.import_module(_SUBMODULES[spec.name])

    def exec_module(self, module):
        pass

    def is_package(self, name):
        spec = _util.find_spec(_SUBMODULES[name])
        return spec is not None and spec.submodule_search_locations is not None

    def get_code(self, name):          # `python -m arcaeon_baseline.x` (runpy)
        new = _SUBMODULES[name]
        return _util.find_spec(new).loader.get_code(new)


if not any(type(f).__module__ == __name__ for f in _sys.meta_path):
    _sys.meta_path.insert(0, _Alias())


def _script_arcaeon_baseline(argv=None):
    """The old `arcaeon-baseline` console script: now `arcaeon baseline`."""
    argv = list(_sys.argv[1:] if argv is None else argv)
    from arcaeon.cli import main
    return main(["baseline", *argv])
