# Users in LDAP

When Authelia reads its users from a directory (lldap, OpenLDAP, Active Directory, ...), the
configurator leaves users and groups to that directory. It finds out by itself: the main
configuration has an `authentication_backend.ldap` section. It never connects to the LDAP server and
needs no LDAP credentials.

## What is different

- The *Users* and *Groups* pages are gone, and so are the user checks on the Overview.
- `USERS_FILE` is ignored, even if an old `users.yml` still exists.
- Rules are not checked for unknown users and groups: the configurator cannot know them. Type the
  names exactly as Authelia sees them (`group:app1`).
- In *Test a URL* and in access tests you type the user and the groups instead of choosing them.
- With [open sessions](sessions.md) switched on, the Overview card has the *Sign out all users*
  button. Signing out a single user is not offered in the UI.

## What you need

- **The admin group in LDAP.** The group in `ADMIN_GROUP` must exist there and contain you.
  Otherwise nobody can open the configurator.
- **The LDAP password where the validator can see it.** Before every apply the bundled Authelia
  validates the whole configuration, and an LDAP backend without a password is an error. The
  configurator does not see Authelia's environment, so a password that is only set through
  `AUTHELIA_AUTHENTICATION_BACKEND_LDAP_PASSWORD_FILE` makes every apply fail with "option
  'password' is required". Keep it in the main configuration, or load it there with Authelia's
  template filter (`{{ secret "/path" }}`), with `CONFIG_FILTERS=template` and the same secret file
  mounted at the same path in the configurator.
- **The section in the main configuration file** (`CONFIG_MAIN`). A backend that is configured only
  through environment variables is not detected.
