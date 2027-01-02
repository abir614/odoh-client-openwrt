# Security Policy

## Supported versions

Security fixes are developed against the latest maintained release and the current
default branch. Older releases are not guaranteed to receive security fixes; users
should upgrade to the latest verified release when practical.

## Reporting a vulnerability

Please do not publish suspected vulnerabilities in public issues or pull requests.

Use GitHub's **Report a vulnerability** / private security advisory feature for this
repository if it is available. If private reporting is unavailable, contact the
repository maintainer privately through their GitHub profile and ask for a secure
reporting channel.

A useful report includes:
- The affected release, commit, platform and architecture.
- A concise description of the security impact.
- Reproduction steps or a minimal proof of concept.
- Relevant logs with DNS names, IP addresses, tokens, private keys and other
  identifying or secret data removed.

Do not include live private keys, signing keys, access tokens or unredacted user DNS
queries in a report.

## Maintainer response

The maintainer should acknowledge receipt, assess impact and affected versions,
reproduce the issue where practical, and coordinate a fix and disclosure with the
reporter. A security advisory should be published when a fix or mitigation is ready.
No fixed response-time guarantee is currently offered.

## Privacy considerations

ODoH protects DNS query contents from the relay when the protocol and service
operators are configured correctly. It does not hide all metadata: bootstrap DNS
resolvers can observe hostname lookups, and this client currently retrieves
`ObliviousDoHConfigs` directly from the target, exposing the client's network
address to that target during configuration discovery. These limitations are
documented in the README and should be considered when assessing reports.
