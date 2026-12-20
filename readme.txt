=== LGMW SSO for Microsoft Entra ID ===
Contributors: lgmw
Tags: sso, microsoft, entra id, azure ad, login
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 8.0
Stable tag: 0.3.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Sign in to WordPress with Microsoft Entra ID. Accounts are linked by object ID, roles can follow Entra groups.

== Description ==

Adds a "Sign in with Microsoft" button to the WordPress login page. Uses OpenID Connect (authorization code flow with PKCE) against a single Microsoft Entra tenant.

* Accounts are linked by the user's object ID and tenant ID, not by e-mail address.
* Optional: create accounts on first sign-in.
* Optional: roles from Entra groups, checked on every sign-in. Works without Entra ID P1 and without a groups claim in the token.
* Optional: linked accounts may only sign in with Microsoft. Administrators and protected emergency accounts keep their password.
* Optional: existing accounts are linked once by e-mail address on the first Microsoft sign-in (handy when moving from another SSO plugin).
* Single sites and multisite networks (one app registration for the whole network).
* The client secret is stored encrypted, or set as a constant in wp-config.php.

Not included: personal Microsoft accounts, more than one tenant, SAML, user provisioning.

== External services ==

This plugin connects to Microsoft to sign people in. Nothing is sent before someone clicks the sign-in button or an administrator searches for groups.

* login.microsoftonline.com: the browser is sent to Microsoft to sign in. The site exchanges the returned code for tokens and downloads Microsoft's public signing keys. Sent: the app's client ID and secret, the redirect address of the site, the one-time code.
* graph.microsoft.com: if groups are configured, the site asks which of these groups the signing-in user belongs to (only the configured group IDs are sent). On the settings page, administrators can search groups by name.

Microsoft services agreement: https://www.microsoft.com/servicesagreement
Microsoft privacy statement: https://privacy.microsoft.com/privacystatement

The plugin stores per user: Microsoft object ID, tenant ID, the Microsoft user name (preferred_username), the time and way of linking and the site where it happened. When an account is linked, the person gets an e-mail at the address of their WordPress account (sent through the site's normal mail setup). The log keeps time, event, user ID and a short code for 90 days, without names, e-mail addresses, IP addresses or tokens. Failed sign-ins are counted per IP address for up to 15 minutes; the address is stored only as a keyed hash. Tokens from Microsoft and group memberships are not stored. During sign-in a cookie (lgmw_sso_state) holds a random value for up to 10 minutes.

== Installation ==

1. Install and activate the plugin (network-activate on multisite).
2. In the Microsoft Entra admin center, create an app registration: "Accounts in this organizational directory only", platform "Web", redirect URI as shown on the plugin's settings page.
3. Create a client secret.
4. Enter tenant ID, client ID and secret under Settings > Microsoft Entra ID (on multisite: Network Admin > Settings > Microsoft Entra ID).
5. Switch sign-in on for the site.

For group search on the settings page, add the delegated Microsoft Graph permission GroupMember.Read.All and grant admin consent. Signing in and checking groups only needs User.Read.

== Frequently Asked Questions ==

= How are Microsoft accounts matched to WordPress users? =

By object ID (oid) and tenant ID (tid). These never change. A user links their account on their profile page (current password required, an e-mail confirms the link), an administrator turns on account creation, or "Link by e-mail address" links existing accounts once on the first sign-in. That uses the Microsoft user name, whose domain is always verified in the tenant, and the e-mail address only if the optional claim xms_edov confirms its domain. It never links guests or accounts that are not members of the site. Administrators of the site are linked this way only if "Administrators" is switched on as well; super admins and administrators of other sites of the network never.

= Someone gets "There is already an account with your e-mail address" =

Account creation is on and an account with that address exists, but it was not linked: linking by e-mail address is off, or the account is an administrator and "Administrators" is off. The person signs in once with their password and clicks "Link with Microsoft" in their profile.

= Can guests from other organizations sign in? =

Not by default. Guests are recognised by the idp claim (and acct, if configured) and refused unless "Guests" is switched on for the site. Even then they are never linked by e-mail address.

= Can I lock myself out? =

Administrators and accounts marked as protected can always use their password. Roles of protected accounts are never changed. When groups may change administrators, saving the settings adds you to the protected accounts if none of them is an administrator, and the last administrator of a site is never demoted.

= What happens when someone leaves the organization? =

Roles are checked when the person signs in with Microsoft. Disabling the account in Entra stops new Microsoft sign-ins, but it does not end WordPress sessions that already exist, and accounts that may still use a password (administrators, protected accounts, or all accounts while the password lock is off) keep that way in. Remove or downgrade the WordPress account as well. When a sign-in takes the administrator role away, all other sessions of that account are ended.

= Does it work behind a proxy or CDN? =

Failed sign-ins are counted per IP address (REMOTE_ADDR). If that is the proxy's address, return the real visitor address with the filter lgmw_sso_client_ip. The settings page warns when it sees a private address.

= Can other plugins refuse a sign-in? =

Yes, with the filter lgmw_sso_allow_login: return a WP_Error to refuse. Accounts marked as spam on a network are always refused.

= What happens if Microsoft cannot be reached? =

Sign-in with Microsoft fails with a message. If groups are configured and cannot be checked, sign-in is refused rather than guessing a role.

= How do I report a security issue? =

Please do not post it in the support forum. Report it privately as described in SECURITY.md in the GitHub repository: https://github.com/Leon-Gotz-Media-Works/lgmw-sso-for-microsoft-entra/security

== Changelog ==

= 0.3.0 =
* New option: link administrators by e-mail address as well (off by default, never super admins or administrators of other sites).
* Log shows "-" instead of "(deleted)" for entries without a user.

= 0.2.0 =
* "Link by e-mail address" is now a setting without end date and replaces the transition date. A date set before keeps working until it expires or the settings are saved.
* The e-mail address from Microsoft is used for linking too, if the optional claim xms_edov confirms its domain.
* Clearer message when an account with the same e-mail address exists.

= 0.1.1 =
* Plugin URI points to the GitHub repository.
* readme: complete list of stored data, security contact, contributor.
* Text domain as a plain string everywhere, "Tested up to" only in readme.txt, sign-in code sanitized (Plugin Check).

= 0.1.0 =
* First version.
