from __future__ import annotations

from auditwright._util import redact, safe_term

from .conftest import rules_of, run_scan


def test_registry_tokens_and_server_configs(project):
    root = project(
        {
            ".npmrc": "//registry.npmjs.org/:_authToken=abcd1234efgh5678\n",
            "nginx.conf": "server {\n  autoindex on;\n  ssl_protocols TLSv1 TLSv1.2;\n}\n",
            "settings.py": "ALLOWED_HOSTS = ['*']\nSESSION_COOKIE_SECURE = False\n",
            "views.py": "from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef pay(request):\n    pass\n",
        }
    )
    rules = rules_of(run_scan(root, "config", "code"))
    assert {"AW-CFG-001", "AW-CFG-002", "AW-CFG-003", "AW-CFG-004", "AW-CFG-005"} <= rules


def test_npmrc_env_reference_is_fine(project):
    root = project({".npmrc": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"})
    assert "AW-CFG-001" not in rules_of(run_scan(root, "config"))


def test_compose_and_capabilities(project):
    compose = "services:\n  app:\n    privileged: true\n    network_mode: host\n    cap_add: [SYS_ADMIN]\n"
    rules = rules_of(run_scan(project({"docker-compose.yml": compose}), "config"))
    assert "AW-K8S-001" in rules


def test_redaction_and_terminal_safety():
    assert redact("abcd") == "****"
    secret = "sk_live_0123456789abcdefghij"
    shown = redact(secret)
    assert shown.startswith("sk_l") and shown.endswith("ij") and secret not in shown
    hostile = "ok" + chr(27) + "[2J" + chr(10) + "next" + chr(7)
    out = safe_term(hostile)
    assert chr(27) not in out and chr(7) not in out and "\\x1b" in out and "\n" not in out
    assert safe_term("x" * 500, 10).endswith("...")


def test_dockerfile_secret_is_masked_in_snippet(project):
    report = run_scan(project({"Dockerfile": "FROM alpine:3.20\nENV DB_PASSWORD=hunter2hunter2\nUSER app\n"}), "config")
    f = next(x for x in report.findings if x.rule_id == "AW-DOCKER-003")
    assert "hunter2" not in f.snippet and "****" in f.snippet
