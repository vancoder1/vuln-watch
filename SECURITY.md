# Security policy

## Reporting a vulnerability in vuln-watch

Please report it privately through GitHub: **Security → Report a vulnerability** on this repository
([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).
Don't open a public issue. You should get a first answer within a week.

Useful details: the version or commit you use, what an attacker could do, and the steps or input
that show it.

## Scope

In scope: vuln-watch's own code and workflows. For example, a way for feed text or inventory content
to run code, leak the workflow token, mention or notify people, or make vuln-watch close an issue
for a problem that still exists.

Out of scope: vulnerabilities that vuln-watch reports in *other* software. Those belong to that
software's maintainers.

## Supported versions

Only the latest release of the current major version (`v1`) gets fixes.
