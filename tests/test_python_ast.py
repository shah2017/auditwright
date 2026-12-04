from __future__ import annotations

import pytest

from .conftest import rules_of, run_scan

VULN_APP = """
import os, pickle, subprocess, yaml, hashlib, random, sqlite3, requests, jwt
from flask import Flask, request, redirect, render_template_string
from markupsafe import Markup

app = Flask(__name__)

@app.route("/run")
def run():
    cmd = request.args.get("cmd")
    os.system("ls " + cmd)
    subprocess.run(cmd, shell=True)
    return "ok"

@app.route("/calc")
def calc():
    expr = request.form["expr"]
    return str(eval(expr))

@app.route("/user")
def user():
    uid = request.args["id"]
    conn = sqlite3.connect("db")
    conn.execute(f"SELECT * FROM users WHERE id = {uid}")
    return "x"

@app.route("/file")
def file():
    name = request.args.get("name")
    with open("/srv/" + name) as fh:
        return fh.read()

@app.route("/fetch")
def fetch():
    url = request.args["url"]
    return requests.get(url).text

@app.route("/hello")
def hello():
    return render_template_string("Hello " + request.args["name"])

@app.route("/go")
def go():
    return redirect(request.args.get("next"))

@app.route("/load", methods=["POST"])
def load():
    return pickle.loads(request.data)

def misc():
    yaml.load(open("c.yml"))
    requests.get("https://x", verify=False)
    hashlib.md5(b"x")
    reset_token = random.randint(0, 999999)
    jwt.decode(tok, key, options={"verify_signature": False})
    app.run(debug=True, host="0.0.0.0")
    return Markup(request.args["bio"])

SECRET_KEY = "s3cr3t-pr0d-k3y-9f8e7d6c"
"""


def test_detects_every_class_of_bug(project):
    rules = rules_of(run_scan(project({"app.py": VULN_APP}), "code", "config", "crypto", "secrets"))
    expected = {
        "AW-PY-001", "AW-PY-002", "AW-PY-003", "AW-PY-005", "AW-PY-006", "AW-PY-007", "AW-PY-008", "AW-PY-009",
        "AW-PY-010", "AW-PY-011", "AW-PY-012", "AW-PY-013", "AW-PY-014", "AW-PY-015", "AW-PY-017", "AW-PY-022",
        "AW-PY-025",
    }  # fmt: skip
    assert expected <= rules, expected - rules


SAFE_APP = """
import shlex, subprocess, sqlite3, html, yaml, secrets
from flask import Flask, request, render_template
from werkzeug.utils import secure_filename

app = Flask(__name__)

@app.route("/a")
def a():
    n = int(request.args["n"])
    subprocess.run(["ls", "-l"], check=True)
    sqlite3.connect("db").execute("SELECT * FROM t WHERE id = ?", (n,))
    name = secure_filename(request.args["f"])
    with open("/srv/" + name) as fh:
        data = fh.read()
    yaml.safe_load(data)
    token = secrets.token_urlsafe(32)
    return render_template("x.html", q=html.escape(request.args["q"]), t=token)

@app.get("/items/{item_id}")
def item(item_id: int):
    return open(f"/data/{item_id}.json").read()
"""


def test_sanitised_code_is_clean(project):
    report = run_scan(project({"app.py": SAFE_APP}), "code")
    assert [f for f in report.findings if f.severity in ("high", "critical")] == []


def test_route_parameters_are_tainted(project):
    src = """
    from fastapi import FastAPI
    import subprocess
    app = FastAPI()
    @app.get("/ping")
    def ping(host: str):
        return subprocess.check_output("ping -c1 " + host, shell=True)
    """
    assert "AW-PY-001" in rules_of(run_scan(project({"api.py": src}), "code"))


def test_lambda_event_is_tainted(project):
    src = """
    import os
    def handler(event, context):
        os.system(event["cmd"])
    """
    assert "AW-PY-001" in rules_of(run_scan(project({"fn.py": src}), "code"))


def test_cli_arguments_are_not_attacks(project):
    src = """
    import sys, os
    from pathlib import Path
    out = Path(sys.argv[1])
    os.makedirs(sys.argv[2], exist_ok=True)
    """
    report = run_scan(project({"tool.py": src}), "code")
    assert not {"AW-PY-005", "AW-PY-006"} & rules_of(report)


def test_cli_input_to_shell_is_still_reported_as_dynamic(project):
    src = """
    import sys, os
    os.system("convert " + sys.argv[1])
    """
    rules = rules_of(run_scan(project({"tool.py": src}), "code"))
    assert "AW-PY-024" in rules and "AW-PY-001" not in rules


def test_taint_through_loops_and_containers(project):
    src = """
    import os
    from flask import request
    def f():
        parts = []
        for p in request.args.getlist("p"):
            parts.append(p)
        cmd = " ".join(parts)
        os.system(cmd)
    """
    assert "AW-PY-001" in rules_of(run_scan(project({"a.py": src}), "code"))


LLM_APP = """
import subprocess, sqlite3, requests
from openai import OpenAI
from flask import request
from markupsafe import Markup

client = OpenAI()

def agent():
    resp = client.chat.completions.create(model="m", messages=[
        {"role": "system", "content": "You are a helper. User profile: " + request.args["bio"]},
        {"role": "user", "content": "list files"},
    ])
    text = resp.choices[0].message.content
    subprocess.run(text, shell=True)
    sqlite3.connect("d").execute(text)
    requests.get(text)
    exec(text)
    return Markup(text)

def tools(result):
    fn = getattr(toolbox, client.responses.create(model="m", input="x").output_text)
"""


def test_llm_output_to_sinks(project):
    rules = rules_of(run_scan(project({"agent.py": LLM_APP}), "code"))
    assert {"AW-AI-001", "AW-AI-002", "AW-AI-003", "AW-AI-004"} <= rules


def test_model_supply_chain(project):
    src = """
    import torch
    from transformers import AutoModel
    m = AutoModel.from_pretrained("someone/model", trust_remote_code=True)
    w = torch.load("model.bin")
    safe = torch.load("model.bin", weights_only=True)
    """
    report = run_scan(project({"m.py": src}), "code")
    assert {"AW-AI-005", "AW-AI-006"} <= rules_of(report)
    assert sum(f.rule_id == "AW-AI-006" for f in report.findings) == 1


@pytest.mark.parametrize(
    ("src", "rule"),
    [
        ("import re\nre.compile(r'(a+)+$')\n", "AW-PY-020"),
        ("import tempfile\ntempfile.mktemp()\n", "AW-PY-016"),
        ("import os\nos.chmod('f', 0o777)\n", "AW-PY-018"),
        ("from lxml import etree\netree.XMLParser(resolve_entities=True)\n", "AW-PY-019"),
        ("import tarfile\ntarfile.open('a.tar').extractall('out')\n", "AW-PY-027"),
        ("def check(token, expected_token):\n    return token == expected_token\n", "AW-PY-021"),
        ("import jwt\njwt.decode(t, k, algorithms=['none'])\n", "AW-PY-017"),
        (
            "from fastapi.middleware.cors import CORSMiddleware\n"
            "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n",
            "AW-PY-026",
        ),
    ],
)
def test_structural_rules(project, src, rule):
    assert rule in rules_of(run_scan(project({"x.py": src}), "code", "config", "crypto"))


def test_inline_suppression(project):
    src = "import os\nfrom flask import request\ndef f():\n    os.system(request.args['c'])  # auditwright: ignore[AW-PY-001]\n"
    assert "AW-PY-001" not in rules_of(run_scan(project({"x.py": src}), "code"))


def test_syntax_errors_are_skipped(project):
    report = run_scan(project({"broken.py": "def (:\n", "ok.py": "x = 1\n"}), "code")
    assert report.errors == []
