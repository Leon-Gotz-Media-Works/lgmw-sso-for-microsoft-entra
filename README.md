# LGMW SSO for Microsoft Entra ID

WordPress plugin: sign in with Microsoft Entra ID (OpenID Connect, authorization code + PKCE). Accounts are linked by `oid` + `tid`, roles can follow Entra groups. Single site and multisite.

Requirements: WordPress 6.4+, PHP 8.0+ with OpenSSL.

## Setup

1. App registration in Entra: single tenant, platform *Web*, redirect URI `https://example.com/wp-login.php?action=lgmw-sso` (shown on the settings page; on multisite one per site).
2. Client secret. Either in the settings (stored encrypted, no autoload) or in `wp-config.php`:
   ```php
   define( 'LGMW_SSO_CLIENT_SECRET', '...' );
   ```
3. Settings > Microsoft Entra ID: tenant ID, client ID, secret, switch on.
4. Optional for the group search: delegated Graph permission `GroupMember.Read.All` with admin consent. Sign-in and the group check itself only need `User.Read`.

## How it works

- Start: `wp-login.php?action=lgmw-sso-start`, state + nonce + PKCE, state bound to a cookie (10 min, single use).
- Callback: `wp-login.php?action=lgmw-sso`. Code is redeemed server side, ID token is checked: RS256 signature against the tenant's JWKS, `iss`, `tid`, `aud`, `exp`/`nbf`/`iat` (5 min leeway), `nonce`.
- Groups: `POST /me/checkMemberGroups` with the configured group IDs only. First matching row in the table wins.
- Failed callbacks are counted per IP (hashed, filter `lgmw_sso_client_ip`); 20 within a fixed 15-minute window block further attempts. Callbacks without a valid state are counted but not logged.
- Guests (claim `idp` from another issuer, or `acct` = 1) are refused unless allowed per site, and never linked by e-mail.
- Linking by e-mail (`link_email`): UPN, plus the `email` claim only with `xms_edov` = true. Only members of the site; administrators only with `link_email_admins` and never super admins or admins of another site. Only after the role check passed. The old `transition_until` date is still honoured until it expires or the settings are saved.
- Before the auth cookie is set: `wp_authenticate_spam_check()` and the filter `lgmw_sso_allow_login`.
- Password lock: for a locked account the login form gives the same answer for right and wrong passwords.
- Roles: custom roles with `manage_options`, `promote_users`, `edit_users`, `create_users`, `delete_users` or `manage_network` count as administrator roles. Only roles the plugin manages are replaced, other roles stay. The last administrator of a site is never demoted.
- Linking in the profile needs the current password; the person gets an e-mail with the Microsoft user name.

## Data

User meta `lgmw_sso_oid`, `lgmw_sso_tid`, `lgmw_sso_linked` (time, how, Microsoft user name, site). Options `lgmw_sso_app`, `lgmw_sso_secret` (site options when network-activated), `lgmw_sso_site`, `lgmw_sso_log`. Uninstall removes the options; user meta only with `define( 'LGMW_SSO_REMOVE_DATA', true );`.

## Changes

### 0.3.0 (20.12.2026)
Neuer Haken „Administratoren“: Konten mit Administratorrechten auf dieser Website werden auf Wunsch ebenfalls über die E-Mail-Adresse verknüpft (Standard aus, nie Super-Admins oder Admins anderer Websites). Protokoll zeigt „–“ statt „(gelöscht)“, wenn es keinen Benutzer gibt.

### 0.2.0 (20.12.2026)
Verknüpfung über die E-Mail-Adresse als dauerhafter Schalter statt Übergangsdatum. Die E-Mail-Adresse aus Microsoft zählt zusätzlich, wenn `xms_edov` die Domain bestätigt. Verständliche Meldung, wenn es schon ein Konto mit derselben Adresse gibt.

### 0.1.1 (20.12.2026)
Plugin URI auf das GitHub-Repo, readme.txt: vollständige Angaben zu gespeicherten Daten, Hinweis auf SECURITY.md. Funde des Plugin Checks behoben (Text Domain als Zeichenkette, „Tested up to“ nur in readme.txt, Code-Parameter bereinigt).

### 0.1.0 (20.12.2026)
First version.

## License

GPLv2 or later. © Leon Götz Media Works
