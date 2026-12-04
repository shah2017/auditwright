# FAQ

**Does it upload my code anywhere?**
No. The only network call during a scan sends package names and versions from your lockfiles to the OSV
vulnerability database. `--offline` turns that off too.

**Does it run my code?**
`scan` and `full` without `--run-tests` never execute project code. `auditwright test` and
`--run-tests` run your test suites, on purpose.

**How is this different from running Bandit, Semgrep, Gitleaks, pip-audit and Trivy?**
Those are excellent and go deeper in their own lanes. Auditwright covers code, secrets, dependencies,
CI/IaC, AI risks, cryptography, tests and a live pen test in one zero-dependency tool, with one report
that non-specialists can read. Its SARIF output combines cleanly with other tools in code scanning.

**I got a false positive.**
Suppress it inline (`# auditwright: ignore[RULE]`) or in `auditwright.json`, and please open a
"Wrong result" issue with a minimal example so the rule improves for everyone.

**Why is a Firebase or Google Maps key only "low"?**
Those client keys are designed to ship inside apps and web pages. The real risk is an unrestricted key,
so the finding asks you to restrict it to your app IDs or referrers and APIs.

**Why does it flag RSA and elliptic-curve keys as "info"?**
They are secure today but will be broken by large quantum computers. The post-quantum inventory helps you
plan migration; disable `AW-PQ-001` if you do not need it.

**Can I fail the build only on new problems?**
Yes: `auditwright baseline`, then scan with `--baseline .auditwright-baseline.json`.

**Which Python versions?** 3.11 to 3.14, on Linux, macOS and Windows.

**Is a clean report proof that my project is secure?**
No. Automated analysis finds many weaknesses but not all, and cannot judge business logic. Combine it
with code review, threat modelling and, for high-risk systems, a professional penetration test.
