# Security policy

Baffao handles OAuth tokens and user sessions. We take vulnerability reports seriously and appreciate coordinated
disclosure.

## Supported versions

| Version | Supported |
|---|---|
| `main` | Yes |
| Latest `0.x` release | Yes |
| Older releases | No: upgrade to the latest release |

Fixes are released as a new patch version of the latest release. Before 1.0, a fix may ship in a new minor version
when it cannot be made without a breaking change.

## Reporting a vulnerability

Do **not** open a public issue, pull request or discussion for a vulnerability.

Report it privately through GitHub private vulnerability reporting:
<https://github.com/cerberauth/baffao/security/advisories/new>.

Include:

- the affected version or commit, and the configuration involved (mode, session mode, storage, …);
- a description of the issue and its impact;
- steps or a proof of concept to reproduce it;
- any suggested fix.

Never include real tokens, secrets or personal data in a report.

## Response targets

| Step | Target |
|---|---|
| Acknowledgement | 3 business days |
| Initial assessment and severity (CVSS) | 7 days |
| Fix for critical and high severity issues | 30 days |
| Fix for medium and low severity issues | 90 days |

We keep you informed of progress, agree on a disclosure date with you, publish a GitHub security advisory (with a
CVE when applicable) together with the fixed release, and credit you unless you prefer otherwise.

## Scope

In scope: the `baffao-core`, `baffao-backend` and `baffao-server` crates, the container image, and the example
configurations in this repository.

Out of scope: vulnerabilities of the authorization server or resource servers, issues that need a compromised host or
configuration file, `dev_mode`, and the limits that no BFF can remove (malicious JavaScript running in the
application can use the session, see [https://www.cerberauth.com/docs/open-source/baffao/threat-model/](https://www.cerberauth.com/docs/open-source/baffao/threat-model/)).

## Hardening in this repository

- Dependencies are checked on every pull request by `cargo deny` (advisories, licenses, sources) and `cargo audit`.
- Input-parsing code paths are fuzzed weekly (see [fuzz/](fuzz/README.md)), and the threat-model invariants are
  covered by property tests.
