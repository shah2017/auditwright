# Security policy

## Supported versions

Security fixes are released for the latest minor version on PyPI.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue.

Include the version (`auditwright --version`), the steps or input that trigger the problem, and the
impact you observed. You can expect an acknowledgement within 3 business days and a fix or mitigation
plan within 14 days for confirmed issues.

## Scope

Auditwright reads untrusted repositories and talks to untrusted web servers, so these are in scope:

- Code execution or command execution caused by scanning a crafted repository (outside `auditwright test`,
  which runs the project's own tests by design)
- Script execution or data exfiltration when a generated HTML report is opened
- Terminal escape injection, CSV formula injection, or malformed SARIF/JUnit output caused by scanned content
- Reports that reveal full secret values (they must always be redacted)
- The pen-test module sending requests outside the named origin, following redirects off-host, or
  exceeding its request budget
- Denial of service through crafted files (catastrophic regex backtracking, unbounded memory)

Findings that Auditwright reports in *your* code are not vulnerabilities in Auditwright; open a
"Wrong result" issue for false positives or missed detections.
