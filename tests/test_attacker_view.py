"""Attacker-minded rules, exploit narratives and attack chains."""

from __future__ import annotations

import pytest

from auditwright.attack import attack_for

from .conftest import rules_of, run_scan


@pytest.mark.parametrize(
    ("src", "rule"),
    [
        ("from flask import request\ndef f():\n    return User(**request.json)\n", "AW-PY-029"),
        ("from flask import request\ndef f(u):\n    u.__dict__.update(request.json)\n", "AW-PY-029"),
        (
            "from flask import request, make_response\ndef f():\n    r = make_response('x')\n    r.headers['X-Name'] = request.args['n']\n    return r\n",
            "AW-PY-030",
        ),
        ("from flask import request\ndef f():\n    return request.args['t'].format(user=current)\n", "AW-PY-031"),
        ("import re\nfrom flask import request\ndef f():\n    return re.compile(request.args['p'])\n", "AW-PY-032"),
        ("import requests\ncode = requests.get('https://example.com/x.py').text\nexec(code)\n", "AW-PY-033"),
        ("import pickle, urllib.request\npickle.loads(urllib.request.urlopen('https://x/m').read())\n", "AW-PY-033"),
        (
            "from flask import Flask\napp = Flask(__name__)\n@app.route('/admin/users')\ndef users():\n    return 'all users'\n",
            "AW-PY-034",
        ),
        ("import jwt\ntoken = jwt.encode({'sub': 'u'}, 'secret123', algorithm='HS256')\n", "AW-PY-035"),
        (
            "import os\nfrom flask import request\ndef up():\n    f = request.files['f']\n    f.save(os.path.join('/srv/up', f.filename))\n",
            "AW-PY-036",
        ),
        ("def f(resp):\n    resp.set_cookie('session', 'v')\n", "AW-PY-037"),
    ],
)
def test_attacker_rules(project, src, rule):
    assert rule in rules_of(run_scan(project({"app.py": src}), "code", "config", "secrets"))


def test_protected_admin_route_is_quiet(project):
    src = "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n@app.route('/admin')\n@login_required\ndef admin():\n    return 'ok'\n"
    assert "AW-PY-034" not in rules_of(run_scan(project({"app.py": src}), "code"))


def test_safe_cookie_and_allow_listed_fields(project):
    src = (
        "from flask import request\n"
        "def f(resp):\n"
        "    resp.set_cookie('session', 'v', secure=True, httponly=True, samesite='Lax')\n"
        "    return User(name=request.json['name'])\n"
    )
    assert not {"AW-PY-029", "AW-PY-037"} & rules_of(run_scan(project({"app.py": src}), "code", "config"))


def test_every_finding_explains_the_attack(project):
    src = "import os\nfrom flask import request\ndef f():\n    os.system(request.args['c'])\n"
    report = run_scan(project({"app.py": src}), "code")
    f = next(x for x in report.findings if x.rule_id == "AW-PY-001")
    assert "remote code execution" in f.extra["attack"]
    assert attack_for("AW-SEC-001")  # family fallback


def test_prompt_injection_chain(project):
    src = """
from flask import request
from openai import OpenAI
import subprocess
client = OpenAI()
def bot():
    r = client.chat.completions.create(model="m", messages=[{"role": "system", "content": "Help " + request.args["n"]}])
    subprocess.run(r.choices[0].message.content, shell=True)
"""
    report = run_scan(project({"bot.py": src}), "code")
    chain = next(f for f in report.findings if f.rule_id == "AW-CHAIN-001")
    assert chain.severity == "critical" and len(chain.extra["steps"]) == 2


def test_ci_takeover_chain(project):
    wf = (
        "on: pull_request_target\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
    )
    assert "AW-CHAIN-003" in rules_of(run_scan(project({".github/workflows/x.yml": wf}), "config"))


def test_no_chain_without_both_steps(project):
    src = "from flask import request\nimport requests\ndef f():\n    return requests.get(request.args['u']).text\n"
    assert "AW-CHAIN-002" not in rules_of(run_scan(project({"a.py": src}), "code", "config"))
    root = project({"a.py": src, "main.tf": 'resource "x" "y" { cidr_blocks = ["0.0.0.0/0"] }\n'})
    assert "AW-CHAIN-002" in rules_of(run_scan(root, "code", "config"))
