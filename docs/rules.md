# Rules

Every rule Auditwright ships, generated with `auditwright rules --format md`. Severity is the default; some findings adjust it (for example by CVSS score, or lower in test fixtures and on loopback).

| ID | Severity | Area | Title | CWE | OWASP |
|---|---|---|---|---|---|
| AW-AI-001 | critical | ai | LLM output reaches a code, command or SQL sink | CWE-94 | LLM05:2025 Improper Output Handling |
| AW-AI-002 | medium | ai | Untrusted input placed in the system prompt | CWE-1427 | LLM01:2025 Prompt Injection |
| AW-AI-003 | high | ai | LLM output rendered as HTML without escaping | CWE-79 | LLM05:2025 Improper Output Handling |
| AW-AI-004 | high | ai | LLM output controls a URL, file path or redirect | CWE-918 | LLM05:2025 Improper Output Handling |
| AW-AI-005 | high | ai | Model loading executes remote code | CWE-829 | LLM03:2025 Supply Chain |
| AW-AI-006 | medium | ai | Model file loaded with pickle | CWE-502 | LLM03:2025 Supply Chain |
| AW-AI-010 | critical | ai | LLM output evaluated or executed | CWE-94 | LLM05:2025 Improper Output Handling |
| AW-AI-011 | high | ai | LLM output rendered as raw HTML | CWE-79 | LLM05:2025 Improper Output Handling |
| AW-AI-012 | medium | ai | Request data placed in a system prompt | CWE-1427 | LLM01:2025 Prompt Injection |
| AW-CFG-001 | critical | secrets | Registry token committed in a config file | CWE-798 | A02:2021 Cryptographic Failures |
| AW-CFG-002 | medium | config | Directory listing enabled | CWE-548 | A05:2021 Security Misconfiguration |
| AW-CFG-003 | medium | crypto | Obsolete TLS protocol enabled | CWE-326 | A02:2021 Cryptographic Failures |
| AW-CFG-004 | medium | config | Django/Flask debug or insecure settings | CWE-16 | A05:2021 Security Misconfiguration |
| AW-CFG-005 | high | config | CSRF protection disabled | CWE-352 | A01:2021 Broken Access Control |
| AW-CHAIN-001 | critical | chain | Prompt injection to remote code execution |  |  |
| AW-CHAIN-002 | critical | chain | SSRF to cloud credential theft |  |  |
| AW-CHAIN-003 | critical | chain | Fork pull request to repository takeover |  |  |
| AW-CHAIN-004 | critical | chain | Leaked secret to account takeover |  |  |
| AW-CHAIN-005 | critical | chain | Forged session to admin access |  |  |
| AW-CHAIN-006 | high | chain | Supply chain to code execution in CI and production |  |  |
| AW-CHAIN-007 | critical | chain | Injection to full data breach |  |  |
| AW-CHAIN-008 | critical | chain | Upload to web shell |  |  |
| AW-CHAIN-009 | critical | chain | Exposed services to network takeover |  |  |
| AW-CRY-001 | high | crypto | Broken or weak cipher | CWE-327 | A02:2021 Cryptographic Failures |
| AW-CRY-002 | medium | crypto | ECB block cipher mode | CWE-327 | A02:2021 Cryptographic Failures |
| AW-CRY-003 | high | crypto | RSA key shorter than 2048 bits | CWE-326 | A02:2021 Cryptographic Failures |
| AW-CRY-004 | medium | crypto | Hard-coded IV or nonce | CWE-329 | A02:2021 Cryptographic Failures |
| AW-CS-001 | critical | code | SQL injection | CWE-89 | A03:2021 Injection |
| AW-CS-002 | high | code | BinaryFormatter deserialisation | CWE-502 | A08:2021 Software and Data Integrity Failures |
| AW-CS-003 | high | code | Certificate validation disabled | CWE-295 | A02:2021 Cryptographic Failures |
| AW-CS-004 | high | code | Process started with concatenated input | CWE-78 | A03:2021 Injection |
| AW-DEP-001 | high | deps | Dependency with a known vulnerability | CWE-1395 | A06:2021 Vulnerable and Outdated Components |
| AW-DEP-002 | critical | deps | Known malicious package | CWE-506 | A08:2021 Software and Data Integrity Failures |
| AW-DEP-101 | low | supply-chain | Dependencies without a lockfile | CWE-1357 | A08:2021 Software and Data Integrity Failures |
| AW-DEP-102 | high | supply-chain | Dependency downloaded over plain HTTP | CWE-494 | A08:2021 Software and Data Integrity Failures |
| AW-DEP-103 | medium | supply-chain | Dependency from a mutable URL | CWE-829 | A08:2021 Software and Data Integrity Failures |
| AW-DEP-104 | medium | supply-chain | Lockfile entry without an integrity hash | CWE-353 | A08:2021 Software and Data Integrity Failures |
| AW-DEP-105 | low | supply-chain | Unpinned dependency | CWE-1357 | A08:2021 Software and Data Integrity Failures |
| AW-DOCKER-001 | medium | config | Container runs as root | CWE-250 | A05:2021 Security Misconfiguration |
| AW-DOCKER-002 | medium | supply-chain | Base image not pinned | CWE-1357 | A08:2021 Software and Data Integrity Failures |
| AW-DOCKER-003 | high | secrets | Secret baked into an image layer | CWE-538 | A02:2021 Cryptographic Failures |
| AW-DOCKER-004 | medium | supply-chain | ADD downloads from a URL | CWE-494 | A08:2021 Software and Data Integrity Failures |
| AW-GHA-001 | critical | config | Script injection in a workflow | CWE-78 | A03:2021 Injection |
| AW-GHA-002 | critical | config | pull_request_target checks out untrusted code | CWE-829 | A08:2021 Software and Data Integrity Failures |
| AW-GHA-003 | medium | supply-chain | Third-party action not pinned to a commit SHA | CWE-829 | A08:2021 Software and Data Integrity Failures |
| AW-GHA-004 | high | config | Workflow token has write-all permissions | CWE-250 | A01:2021 Broken Access Control |
| AW-GHA-005 | low | config | Workflow without explicit token permissions | CWE-250 | A01:2021 Broken Access Control |
| AW-GHA-006 | high | config | Secret printed or passed on a command line | CWE-532 | A05:2021 Security Misconfiguration |
| AW-GHA-007 | high | config | Self-hosted runner on a public trigger | CWE-250 | A05:2021 Security Misconfiguration |
| AW-GHA-008 | low | config | Checkout persists credentials | CWE-522 | A05:2021 Security Misconfiguration |
| AW-GHA-009 | high | config | workflow_run trusts artifacts from untrusted runs | CWE-829 | A08:2021 Software and Data Integrity Failures |
| AW-GHA-010 | high | config | Untrusted data written to GITHUB_ENV or GITHUB_PATH | CWE-94 | A03:2021 Injection |
| AW-GO-001 | high | code | Command run through a shell | CWE-78 | A03:2021 Injection |
| AW-GO-002 | critical | code | SQL injection | CWE-89 | A03:2021 Injection |
| AW-GO-003 | high | code | TLS certificate verification disabled | CWE-295 | A02:2021 Cryptographic Failures |
| AW-GO-004 | low | crypto | Weak cryptographic primitive | CWE-327 | A02:2021 Cryptographic Failures |
| AW-GO-005 | medium | code | Unescaped HTML in templates | CWE-79 | A03:2021 Injection |
| AW-GO-006 | medium | crypto | math/rand used for a secret | CWE-338 | A02:2021 Cryptographic Failures |
| AW-JS-001 | high | code | Dynamic code evaluation | CWE-95 | A03:2021 Injection |
| AW-JS-002 | critical | code | Command injection | CWE-78 | A03:2021 Injection |
| AW-JS-003 | medium | code | Shell enabled for a child process | CWE-78 | A03:2021 Injection |
| AW-JS-004 | medium | code | Unescaped HTML assignment | CWE-79 | A03:2021 Injection |
| AW-JS-005 | medium | code | dangerouslySetInnerHTML | CWE-79 | A03:2021 Injection |
| AW-JS-006 | critical | code | SQL injection | CWE-89 | A03:2021 Injection |
| AW-JS-007 | high | code | TLS certificate verification disabled | CWE-295 | A02:2021 Cryptographic Failures |
| AW-JS-008 | medium | crypto | Predictable randomness for a secret | CWE-338 | A02:2021 Cryptographic Failures |
| AW-JS-009 | critical | code | JWT accepts the 'none' algorithm | CWE-347 | A07:2021 Identification and Authentication Failures |
| AW-JS-010 | medium | code | JWT decoded without verification | CWE-347 | A07:2021 Identification and Authentication Failures |
| AW-JS-011 | medium | code | Open redirect | CWE-601 | A01:2021 Broken Access Control |
| AW-JS-012 | high | code | Path traversal | CWE-22 | A01:2021 Broken Access Control |
| AW-JS-013 | high | code | Server-side request forgery | CWE-918 | A10:2021 Server-Side Request Forgery |
| AW-JS-014 | high | code | NoSQL injection | CWE-943 | A03:2021 Injection |
| AW-JS-015 | medium | code | Prototype pollution via deep merge | CWE-1321 | A08:2021 Software and Data Integrity Failures |
| AW-JS-016 | medium | code | vm module used as a sandbox | CWE-94 | A03:2021 Injection |
| AW-JS-017 | medium | code | postMessage to any origin | CWE-345 | A01:2021 Broken Access Control |
| AW-JS-018 | low | code | Auth token stored in localStorage | CWE-922 | A07:2021 Identification and Authentication Failures |
| AW-JS-019 | medium | code | Insecure cookie flags | CWE-614 | A05:2021 Security Misconfiguration |
| AW-JS-020 | medium | config | CORS reflects any origin | CWE-942 | A05:2021 Security Misconfiguration |
| AW-JS-021 | medium | code | Vue v-html binding | CWE-79 | A03:2021 Injection |
| AW-JS-022 | high | code | Mass assignment | CWE-915 | A01:2021 Broken Access Control |
| AW-JS-023 | medium | code | HTTP header injection | CWE-113 | A03:2021 Injection |
| AW-JS-024 | medium | code | User-controlled regular expression | CWE-1333 | A03:2021 Injection |
| AW-JS-025 | critical | supply-chain | Downloaded code is executed | CWE-494 | A08:2021 Software and Data Integrity Failures |
| AW-JV-001 | high | code | Command execution with concatenation | CWE-78 | A03:2021 Injection |
| AW-JV-002 | critical | code | SQL injection | CWE-89 | A03:2021 Injection |
| AW-JV-003 | high | code | Java deserialisation | CWE-502 | A08:2021 Software and Data Integrity Failures |
| AW-JV-004 | high | code | Trust-all TLS | CWE-295 | A02:2021 Cryptographic Failures |
| AW-JV-005 | low | crypto | Weak hash or cipher | CWE-327 | A02:2021 Cryptographic Failures |
| AW-JV-006 | medium | code | XML parser without XXE protection | CWE-611 | A05:2021 Security Misconfiguration |
| AW-K8S-001 | high | config | Privileged container or host namespace | CWE-250 | A05:2021 Security Misconfiguration |
| AW-K8S-002 | critical | config | Container runtime socket mounted | CWE-250 | A05:2021 Security Misconfiguration |
| AW-K8S-003 | medium | config | Container may run as root or escalate | CWE-250 | A05:2021 Security Misconfiguration |
| AW-K8S-004 | medium | config | hostPath volume | CWE-668 | A05:2021 Security Misconfiguration |
| AW-NET-001 | high | network | Telnet service exposed | CWE-319 | A02:2021 Cryptographic Failures |
| AW-NET-002 | high | network | Anonymous FTP login allowed | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-003 | medium | network | Cleartext FTP service | CWE-319 | A02:2021 Cryptographic Failures |
| AW-NET-004 | critical | network | Redis without authentication | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-005 | critical | network | MongoDB without authentication | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-006 | critical | network | Elasticsearch/OpenSearch without authentication | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-007 | critical | network | Docker API exposed without TLS | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-008 | critical | network | Kubelet or Kubernetes API answers anonymously | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-009 | high | network | Memcached without authentication | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-010 | critical | network | CouchDB lists databases anonymously | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-011 | high | network | MQTT broker accepts anonymous clients | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-012 | medium | network | Database port reachable | CWE-668 | A05:2021 Security Misconfiguration |
| AW-NET-013 | medium | network | Remote administration port reachable | CWE-668 | A05:2021 Security Misconfiguration |
| AW-NET-014 | medium | network | Outdated or legacy SSH server | CWE-1104 | A06:2021 Vulnerable and Outdated Components |
| AW-NET-015 | low | network | Web service without TLS | CWE-319 | A02:2021 Cryptographic Failures |
| AW-NET-016 | low | network | Untrusted or expiring TLS certificate | CWE-295 | A02:2021 Cryptographic Failures |
| AW-NET-017 | medium | network | Monitoring or admin console exposed | CWE-200 | A05:2021 Security Misconfiguration |
| AW-NET-018 | medium | network | Web server lists directory contents | CWE-548 | A05:2021 Security Misconfiguration |
| AW-NET-019 | high | network | rsync modules listed anonymously | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-NET-020 | medium | network | SMB file sharing reachable | CWE-668 | A05:2021 Security Misconfiguration |
| AW-PHP-001 | critical | code | Command injection | CWE-78 | A03:2021 Injection |
| AW-PHP-002 | critical | code | SQL injection | CWE-89 | A03:2021 Injection |
| AW-PHP-003 | critical | code | File inclusion from request data | CWE-98 | A03:2021 Injection |
| AW-PHP-004 | high | code | Reflected cross-site scripting | CWE-79 | A03:2021 Injection |
| AW-PHP-005 | critical | code | Unsafe deserialisation | CWE-502 | A08:2021 Software and Data Integrity Failures |
| AW-PHP-006 | high | code | Code evaluation | CWE-95 | A03:2021 Injection |
| AW-PQ-001 | info | crypto | Quantum-vulnerable public-key cryptography | CWE-327 | A02:2021 Cryptographic Failures |
| AW-PY-001 | critical | code | Command injection | CWE-78 | A03:2021 Injection |
| AW-PY-002 | critical | code | Code injection | CWE-94 | A03:2021 Injection |
| AW-PY-003 | critical | code | SQL injection | CWE-89 | A03:2021 Injection |
| AW-PY-004 | medium | code | SQL built with string formatting | CWE-89 | A03:2021 Injection |
| AW-PY-005 | high | code | Path traversal | CWE-22 | A01:2021 Broken Access Control |
| AW-PY-006 | high | code | Server-side request forgery | CWE-918 | A10:2021 Server-Side Request Forgery |
| AW-PY-007 | critical | code | Server-side template injection | CWE-1336 | A03:2021 Injection |
| AW-PY-008 | high | code | Cross-site scripting via unescaped markup | CWE-79 | A03:2021 Injection |
| AW-PY-009 | medium | code | Open redirect | CWE-601 | A01:2021 Broken Access Control |
| AW-PY-010 | high | code | Unsafe deserialisation | CWE-502 | A08:2021 Software and Data Integrity Failures |
| AW-PY-011 | high | code | Unsafe YAML load | CWE-502 | A08:2021 Software and Data Integrity Failures |
| AW-PY-012 | high | code | TLS certificate verification disabled | CWE-295 | A02:2021 Cryptographic Failures |
| AW-PY-013 | low | crypto | Weak hash algorithm | CWE-328 | A02:2021 Cryptographic Failures |
| AW-PY-014 | medium | crypto | Predictable randomness for a secret | CWE-338 | A02:2021 Cryptographic Failures |
| AW-PY-015 | medium | config | Debug mode enabled | CWE-489 | A05:2021 Security Misconfiguration |
| AW-PY-016 | medium | code | Insecure temporary file | CWE-377 | A05:2021 Security Misconfiguration |
| AW-PY-017 | critical | code | JWT signature verification disabled | CWE-347 | A07:2021 Identification and Authentication Failures |
| AW-PY-018 | medium | code | World-writable file permissions | CWE-732 | A01:2021 Broken Access Control |
| AW-PY-019 | high | code | XML external entity processing | CWE-611 | A05:2021 Security Misconfiguration |
| AW-PY-020 | medium | code | Regular expression with catastrophic backtracking | CWE-1333 | A05:2021 Security Misconfiguration |
| AW-PY-021 | low | crypto | Timing-unsafe secret comparison | CWE-208 | A02:2021 Cryptographic Failures |
| AW-PY-022 | low | config | Service bound to all interfaces | CWE-1327 | A05:2021 Security Misconfiguration |
| AW-PY-023 | medium | code | Dynamic code evaluation | CWE-95 | A03:2021 Injection |
| AW-PY-024 | medium | code | Shell command built at run time | CWE-78 | A03:2021 Injection |
| AW-PY-025 | high | secrets | Hard-coded application secret | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-PY-026 | high | config | CORS allows any origin with credentials | CWE-942 | A05:2021 Security Misconfiguration |
| AW-PY-027 | medium | code | Archive extraction without path filtering | CWE-22 | A01:2021 Broken Access Control |
| AW-PY-028 | high | code | Untrusted dynamic attribute dispatch | CWE-470 | A03:2021 Injection |
| AW-PY-029 | high | code | Mass assignment | CWE-915 | A01:2021 Broken Access Control |
| AW-PY-030 | medium | code | HTTP header injection | CWE-113 | A03:2021 Injection |
| AW-PY-031 | high | code | User-controlled format string | CWE-134 | A03:2021 Injection |
| AW-PY-032 | medium | code | User-controlled regular expression | CWE-1333 | A03:2021 Injection |
| AW-PY-033 | critical | supply-chain | Downloaded code is executed | CWE-494 | A08:2021 Software and Data Integrity Failures |
| AW-PY-034 | medium | code | Sensitive route without an authentication check | CWE-306 | A07:2021 Identification and Authentication Failures |
| AW-PY-035 | high | secrets | Weak or hard-coded JWT signing key | CWE-321 | A07:2021 Identification and Authentication Failures |
| AW-PY-036 | high | code | Unrestricted file upload | CWE-434 | A01:2021 Broken Access Control |
| AW-PY-037 | medium | config | Cookie without security flags | CWE-614 | A05:2021 Security Misconfiguration |
| AW-RB-001 | critical | code | Command injection | CWE-78 | A03:2021 Injection |
| AW-RB-002 | critical | code | SQL injection | CWE-89 | A03:2021 Injection |
| AW-RB-003 | high | code | Unsafe deserialisation | CWE-502 | A08:2021 Software and Data Integrity Failures |
| AW-RB-004 | high | code | Dynamic dispatch from request data | CWE-470 | A03:2021 Injection |
| AW-RB-005 | medium | code | Unescaped output | CWE-79 | A03:2021 Injection |
| AW-RB-006 | high | code | TLS certificate verification disabled | CWE-295 | A02:2021 Cryptographic Failures |
| AW-SEC-001 | high | secrets | Exposed secret: AWS access key ID | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-002 | critical | secrets | Exposed secret: AWS secret access key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-003 | critical | secrets | Exposed secret: GitHub token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-004 | critical | secrets | Exposed secret: GitLab token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-005 | high | secrets | Exposed secret: Slack token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-006 | medium | secrets | Exposed secret: Slack webhook | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-007 | critical | secrets | Exposed secret: Stripe secret key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-008 | high | secrets | Exposed secret: Google API key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-009 | high | secrets | Exposed secret: Google OAuth client secret | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-010 | critical | secrets | Exposed secret: LLM provider API key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-011 | high | secrets | Exposed secret: Generic sk- API key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-012 | high | secrets | Exposed secret: Hugging Face token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-013 | critical | secrets | Exposed secret: Private key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-014 | medium | secrets | Exposed secret: JSON Web Token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-015 | high | secrets | Exposed secret: Password in URL | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-016 | medium | secrets | Exposed secret: Twilio API key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-017 | high | secrets | Exposed secret: SendGrid API key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-018 | critical | secrets | Exposed secret: npm access token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-019 | critical | secrets | Exposed secret: PyPI API token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-020 | high | secrets | Exposed secret: Discord bot token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-021 | high | secrets | Exposed secret: Telegram bot token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-022 | critical | secrets | Exposed secret: Azure storage account key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-023 | medium | secrets | Exposed secret: Mailgun API key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-024 | high | secrets | Exposed secret: Shopify access token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-025 | high | secrets | Exposed secret: Square access token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-026 | critical | secrets | Exposed secret: DigitalOcean token | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-027 | critical | secrets | Exposed secret: Supabase service key | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-028 | critical | secrets | Exposed secret: Database connection string with password | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SEC-029 | medium | secrets | Exposed secret: Generic secret assignment | CWE-798 | A07:2021 Identification and Authentication Failures |
| AW-SH-001 | high | supply-chain | Remote script piped to a shell | CWE-494 | A08:2021 Software and Data Integrity Failures |
| AW-SH-002 | medium | supply-chain | TLS verification disabled in a download | CWE-295 | A08:2021 Software and Data Integrity Failures |
| AW-SH-003 | medium | config | World-writable permissions | CWE-732 | A01:2021 Broken Access Control |
| AW-SH-004 | medium | code | eval of a variable | CWE-95 | A03:2021 Injection |
| AW-TF-001 | high | config | Network open to the whole internet | CWE-284 | A01:2021 Broken Access Control |
| AW-TF-002 | high | config | Publicly readable storage | CWE-284 | A01:2021 Broken Access Control |
| AW-TF-003 | medium | config | Encryption at rest disabled | CWE-311 | A02:2021 Cryptographic Failures |
| AW-TF-004 | high | config | IAM policy grants every action or resource | CWE-269 | A01:2021 Broken Access Control |
| AW-TF-005 | high | secrets | Secret value hard-coded in infrastructure code | CWE-798 | A02:2021 Cryptographic Failures |
| AW-UNI-001 | high | unicode | Bidirectional control character (Trojan Source) | CWE-1007 | A03:2021 Injection |
| AW-UNI-002 | high | ai | Invisible Unicode tag characters (hidden prompt) | CWE-1427 | LLM01:2025 Prompt Injection |
| AW-UNI-003 | medium | unicode | Zero-width character | CWE-1007 | A03:2021 Injection |
| AW-UNI-004 | high | unicode | Identifier mixes scripts (homoglyph) | CWE-1007 | A03:2021 Injection |
| AW-UNI-005 | high | ai | Hidden data in variation selectors | CWE-1427 | LLM01:2025 Prompt Injection |
| AW-WEB-001 | high | pentest | Invalid TLS certificate | CWE-295 | A02:2021 Cryptographic Failures |
| AW-WEB-002 | medium | pentest | TLS certificate expires soon | CWE-298 | A02:2021 Cryptographic Failures |
| AW-WEB-003 | medium | pentest | Legacy TLS protocol accepted | CWE-326 | A02:2021 Cryptographic Failures |
| AW-WEB-004 | medium | pentest | HTTP is not redirected to HTTPS | CWE-319 | A02:2021 Cryptographic Failures |
| AW-WEB-005 | medium | pentest | Missing or weak HSTS | CWE-523 | A05:2021 Security Misconfiguration |
| AW-WEB-006 | medium | pentest | No Content-Security-Policy | CWE-1021 | A05:2021 Security Misconfiguration |
| AW-WEB-007 | medium | pentest | Weak Content-Security-Policy | CWE-1021 | A05:2021 Security Misconfiguration |
| AW-WEB-008 | medium | pentest | Page can be framed (clickjacking) | CWE-1021 | A05:2021 Security Misconfiguration |
| AW-WEB-009 | low | pentest | Missing X-Content-Type-Options | CWE-693 | A05:2021 Security Misconfiguration |
| AW-WEB-010 | low | pentest | Missing Referrer-Policy | CWE-200 | A05:2021 Security Misconfiguration |
| AW-WEB-011 | info | pentest | Missing Permissions-Policy | CWE-693 | A05:2021 Security Misconfiguration |
| AW-WEB-012 | low | pentest | Server software version disclosed | CWE-200 | A05:2021 Security Misconfiguration |
| AW-WEB-013 | medium | pentest | Cookie without security flags | CWE-614 | A05:2021 Security Misconfiguration |
| AW-WEB-014 | high | pentest | CORS reflects arbitrary origins | CWE-942 | A05:2021 Security Misconfiguration |
| AW-WEB-015 | low | pentest | TRACE method enabled | CWE-693 | A05:2021 Security Misconfiguration |
| AW-WEB-016 | high | pentest | Sensitive file or endpoint exposed | CWE-538 | A05:2021 Security Misconfiguration |
| AW-WEB-017 | medium | pentest | Directory listing enabled | CWE-548 | A05:2021 Security Misconfiguration |
| AW-WEB-018 | medium | pentest | Verbose error page | CWE-209 | A05:2021 Security Misconfiguration |
| AW-WEB-019 | medium | pentest | Open redirect | CWE-601 | A01:2021 Broken Access Control |
| AW-WEB-020 | medium | pentest | Input reflected without encoding | CWE-79 | A03:2021 Injection |
| AW-WEB-021 | low | pentest | GraphQL introspection enabled | CWE-200 | A05:2021 Security Misconfiguration |
| AW-WEB-022 | info | pentest | No security.txt |  | A05:2021 Security Misconfiguration |
| AW-WEB-023 | critical | pentest | Interactive debugger exposed | CWE-489 | A05:2021 Security Misconfiguration |
