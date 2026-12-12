"""Rule package.

Every module in this package that uses the ``@rule`` decorator is discovered
and loaded automatically. To add a new rule set, drop a new ``.py`` file here
that imports helpers from ``rules.base`` and decorates its entry function.
"""

import importlib
import pkgutil

from . import base


def load_rules():
    """Import every rule module (except ``base``) and return registered rules."""
    for modinfo in pkgutil.iter_modules(__path__):
        if modinfo.name == "base":
            continue
        importlib.import_module(f"{__name__}.{modinfo.name}")
    return base.get_rules()
