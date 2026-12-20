# Security Policy

## Supported versions

Only the latest release of LGMW SSO for Microsoft Entra ID receives security fixes. Please update before reporting.

| Version | Supported |
| ------- | --------- |
| latest  | yes       |
| older   | no        |

## Reporting a vulnerability

Please do not open a public issue, pull request or support forum topic for security problems.

Report privately through one of these channels:

- GitHub: "Report a vulnerability" on the Security tab of this repository (private vulnerability reporting)
- E-mail: security@leon-goetz.media

Please include:

- affected version and, if relevant, WordPress and PHP version, single site or multisite
- what an attacker needs (anonymous, logged-in user with which role, member of the Entra tenant, guest)
- steps to reproduce or a proof of concept
- the impact you see

You can write in English or German.

## What happens next

- We confirm receipt within 10 working days.
- We assess the report and tell you whether we accept it, usually within 30 days.
- We aim to release a fix within 60 days, faster for severe issues. If it takes longer, we tell you why.
- We publish the fix as a new release. The changelog says "Security fix" without describing how to exploit it. Details follow once sites have had time to update, at the latest 90 days after the report, coordinated with you.
- If you wish, we credit you in the changelog.

## Scope

In scope: the code in this repository and its releases (GitHub, later WordPress.org).

Out of scope:

- vulnerabilities in WordPress core, other plugins, themes or the server
- Microsoft Entra ID or Microsoft Graph themselves (report those to Microsoft)
- problems that require an administrator to misconfigure the plugin on purpose, or that need full administrator access already
- denial of service by sheer traffic volume
- social engineering, phishing, physical attacks

## Testing

Test only on WordPress installations and Entra tenants you own or are allowed to test. Do not attack other people's websites or Microsoft's production services, and do not access or keep data that is not yours. If you follow these rules and report in good faith, we will not take legal action against you.
