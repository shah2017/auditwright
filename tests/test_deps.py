from __future__ import annotations

import json

import pytest

from auditwright import cvss
from auditwright import deps as d
from auditwright.net import Response
from auditwright.walk import Project

LOCKS = {
    "requirements.txt": "requests==2.19.0\nflask>=2\ngit+https://github.com/x/y.git@main#egg=y\n",
    "poetry.lock": '[[package]]\nname = "Jinja2"\nversion = "2.10"\n',
    "package-lock.json": json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "node_modules/lodash": {"version": "4.17.4", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz", "integrity": "sha512-x"},
            "node_modules/noint": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/noint/-/noint-1.0.0.tgz"},
            "node_modules/a/node_modules/minimist": {"version": "0.0.8", "resolved": "http://registry.npmjs.org/minimist/-/minimist-0.0.8.tgz"},
        },
    }),
    "web/yarn.lock": '"left-pad@^1.0.0":\n  version "1.1.3"\n  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.1.3.tgz"\n',
    "web2/pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  axios@0.21.0:\n    resolution: {integrity: sha512-x}\n  '@babel/core@7.0.0':\n    resolution: {}\n",
    "Cargo.lock": '[[package]]\nname = "smallvec"\nversion = "1.6.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    "go.sum": "golang.org/x/text v0.3.5 h1:abc=\ngolang.org/x/text v0.3.5/go.mod h1:def=\n",
    "Gemfile.lock": "GEM\n  specs:\n    rack (2.0.1)\n      foo (>= 1)\n\nPLATFORMS\n",
    "composer.lock": json.dumps({"packages": [{"name": "guzzlehttp/guzzle", "version": "v6.5.0"}]}),
    "svc/package.json": '{"dependencies": {"express": "^4"}}',
}  # fmt: skip


def test_parsers(project):
    deps, findings = d.collect(Project(project(LOCKS)))
    got = {(x.ecosystem, x.name, x.version) for x in deps}
    assert {
        ("PyPI", "requests", "2.19.0"), ("PyPI", "jinja2", "2.10"), ("npm", "lodash", "4.17.4"), ("npm", "minimist", "0.0.8"),
        ("npm", "left-pad", "1.1.3"), ("npm", "axios", "0.21.0"), ("npm", "@babel/core", "7.0.0"), ("crates.io", "smallvec", "1.6.0"),
        ("Go", "golang.org/x/text", "v0.3.5"), ("RubyGems", "rack", "2.0.1"), ("Packagist", "guzzlehttp/guzzle", "6.5.0"),
    } <= got  # fmt: skip
    rules = {f.rule_id for f in findings}
    assert {"AW-DEP-101", "AW-DEP-102", "AW-DEP-103", "AW-DEP-104", "AW-DEP-105"} <= rules


class FakeOSV:
    def __init__(self):
        self.calls = []

    def post_json(self, url, payload):
        self.calls.append(url)
        results = []
        for q in payload["queries"]:
            if q["package"]["name"] == "requests":
                results.append({"vulns": [{"id": "GHSA-x84v-xcm2-53pg"}, {"id": "PYSEC-2018-28"}]})
            elif q["package"]["name"] == "evil-pkg":
                results.append({"vulns": [{"id": "MAL-2025-1"}]})
            else:
                results.append({})
        return Response(200, {}, json.dumps({"results": results}).encode(), url)

    def get(self, url, **kw):
        vid = url.rsplit("/", 1)[1]
        data = {
            "GHSA-x84v-xcm2-53pg": {"id": "GHSA-x84v-xcm2-53pg", "aliases": ["CVE-2018-18074", "PYSEC-2018-28"], "summary": "Credentials leak on redirect",
                                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                                    "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}]},
            "PYSEC-2018-28": {"id": "PYSEC-2018-28", "aliases": ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"]},
            "MAL-2025-1": {"id": "MAL-2025-1", "summary": "Malicious code in evil-pkg"},
        }[vid]  # fmt: skip
        return Response(200, {}, json.dumps(data).encode(), url)


def test_osv_lookup_dedupes_aliases_and_flags_malware():
    deps = [d.Dep("PyPI", "requests", "2.19.0", "requirements.txt", 1), d.Dep("npm", "evil-pkg", "1.0.0", "package-lock.json"),
            d.Dep("npm", "fine", "1.0.0", "package-lock.json")]  # fmt: skip
    findings, errors = d.query_osv(deps, FakeOSV())
    assert errors == []
    vuln = [f for f in findings if f.rule_id == "AW-DEP-001"]
    assert (
        len(vuln) == 1
        and vuln[0].severity == "high"
        and "2.20.0" in vuln[0].message
        and "CVE-2018-18074" in vuln[0].message
    )
    assert [f.severity for f in findings if f.rule_id == "AW-DEP-002"] == ["critical"]


def test_osv_failure_is_reported_not_raised():
    class Down:
        def post_json(self, url, payload):
            raise OSError("offline")

    findings, errors = d.query_osv([d.Dep("PyPI", "x", "1", "r.txt")], Down())
    assert findings == [] and errors and "OSV query failed" in errors[0]


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss(vector, score):
    assert cvss.base_score(vector) == score


def test_cvss_invalid():
    assert cvss.base_score("CVSS:4.0/AV:N") is None and cvss.base_score("CVSS:3.1/AV:X") is None
