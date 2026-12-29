# Security policy

This is an early-stage offline analysis tool. It is not an endpoint agent, SIEM or account-protection service.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting option if it is enabled for the repository. Otherwise, contact the maintainer through the professional contact links on the GitHub profile and request a private channel. Do not publish real logs, credentials or exploitable personal data in a public issue.

Provide the affected version, a minimal synthetic input, expected behavior and impact. There is no published security-response SLA.

## Handling logs

- Analyze only exports you are authorized to access.
- Reports contain account names, source IPs and event IDs. Protect them like the original logs.
- Keep private inputs in an ignored directory and review `git diff` before committing.
- The parser caps input size and rejects malformed records by default. This is not a complete defense against resource exhaustion from every possible input.
- A report with no findings does not establish that an account is safe or that all logs were collected.

The tool does not send data to a network service, execute input content or take containment actions. The optional package installation and CI setup may access package and action registries.
