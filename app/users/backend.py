"""Where Authelia's users come from. With `authentication_backend.ldap` in the main config they live
in an external directory (LDAP): the users file does not count, even if an old one still exists, so
the configurator neither shows nor checks it.

Only the *presence* of the section is read: the LDAP address and password never leave this module.
"""

from __future__ import annotations

import re
import threading
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from app.rules.lint import UsersInfo
from app.rules.store import load_users
from app.settings import Settings

# Authelia's template filter ({{ secret "/path" }}) runs before the YAML is parsed there; an
# unquoted expression is not valid YAML here, and its value is not needed.
_TEMPLATE = re.compile(r"\{\{.*?\}\}")

_lock = threading.Lock()
_cache: dict[str, tuple[tuple[int, int], bool]] = {}


def _has_ldap(text: str) -> bool:
    try:
        data = YAML(typ="safe", pure=True).load(_TEMPLATE.sub("x", text))
    except YAMLError:
        return False
    backend = data.get("authentication_backend") if isinstance(data, dict) else None
    return isinstance(backend, dict) and isinstance(backend.get("ldap"), dict)


def users_are_external(settings: Settings) -> bool:
    """True when Authelia reads its users from LDAP. Asked on every page, so the answer is kept
    until the main config changes. An unreadable config counts as "file", as before."""
    path: Path = settings.CONFIG_MAIN
    try:
        st = path.stat()
        stamp = (st.st_mtime_ns, st.st_size)
        with _lock:
            hit = _cache.get(str(path))
        if hit and hit[0] == stamp:
            return hit[1]
        value = _has_ldap(path.read_text())
    except (OSError, UnicodeDecodeError):
        return False
    with _lock:
        _cache[str(path)] = (stamp, value)
    return value


def known_users(settings: Settings) -> UsersInfo:
    """Names and groups for the rule checks and the tester; not available with LDAP."""
    if users_are_external(settings):
        return UsersInfo(frozenset(), frozenset(), available=False)
    return load_users(settings.USERS_FILE)
