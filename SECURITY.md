# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report privately through GitHub: **Security → Report a vulnerability** on this repository
(private vulnerability reporting). Include:

- what you found and where (endpoint, file, commit)
- steps to reproduce or a proof of concept
- the impact you expect

You will get an acknowledgement within 3 business days. Please give a reasonable window to fix the
issue before disclosing it publicly.

## Scope

In scope: the AegisID API, its authentication and authorization logic, the CI/CD pipeline and the
container images built from this repository.

Out of scope: denial-of-service volume testing, social engineering, and findings in third-party
dependencies that are already publicly known (please report those upstream).

## Supported versions

Only the latest commit on `main` receives security fixes.
