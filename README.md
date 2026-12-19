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
- Failed callbacks are counted per IP (hashed); 20 within 15 minutes block further attempts.

## Data

User meta `lgmw_sso_oid`, `lgmw_sso_tid`, `lgmw_sso_linked`. Options `lgmw_sso_app`, `lgmw_sso_secret` (site options when network-activated), `lgmw_sso_site`, `lgmw_sso_log`. Uninstall removes the options; user meta only with `define( 'LGMW_SSO_REMOVE_DATA', true );`.

## Changes

### 0.1.0
First version.

## License

GPLv2 or later. © Leon Götz Media Works
