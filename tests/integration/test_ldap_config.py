"""An LDAP backend passes the check that runs before every apply, without any LDAP server."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.authelia_cli import AutheliaCLI

CONFIG = """server: {address: 'tcp://:9091'}
identity_validation: {reset_password: {jwt_secret: 'integration-test-only-jwt-value'}}
authentication_backend:
  ldap:
    implementation: 'lldap'
    address: 'ldap://lldap.example.test:3890'
    base_dn: 'DC=example,DC=com'
    user: 'UID=authelia,OU=people,DC=example,DC=com'
    password: 'integration-test-only'
access_control:
  default_policy: 'deny'
  rules:
    - domain: 'app1.example.com'
      policy: 'one_factor'
      subject: [['group:app1']]
session:
  secret: 'integration-test-only-session-value'
  cookies: [{domain: 'example.com', authelia_url: 'https://auth.example.com'}]
storage: {encryption_key: 'integration-test-only-storage-value', local: {path: '/tmp/db.sqlite3'}}
notifier: {filesystem: {filename: '/tmp/notification.txt'}}
"""


@pytest.mark.parametrize("with_password", [True, False])
def test_ldap_validates_offline_but_needs_its_password(
    cli: AutheliaCLI, tmp_path: Path, with_password: bool
) -> None:
    path = tmp_path / "configuration.yml"
    path.write_text(
        CONFIG if with_password else CONFIG.replace("    password: 'integration-test-only'\n", "")
    )
    result = cli.validate([path])
    assert result.ok is with_password, result.errors
    if not with_password:  # docs/ldap.md: a password known only to Authelia's own environment
        assert any("'password' is required" in e for e in result.errors)
