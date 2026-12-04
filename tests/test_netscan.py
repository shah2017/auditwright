"""Network scanner against real local fake services, plus scope safety."""

from __future__ import annotations

import socketserver
import threading

import pytest

from auditwright import netscan
from auditwright.cli import main


class _Handler(socketserver.BaseRequestHandler):
    kind = ""

    def handle(self):
        s = self.request
        s.settimeout(2)
        k = self.server.kind  # type: ignore[attr-defined]
        try:
            if k == "redis":
                while True:
                    data = s.recv(1024)
                    if not data:
                        return
                    if data.startswith(b"PING"):
                        s.sendall(b"+PONG\r\n")
                    elif data.startswith(b"INFO"):
                        s.sendall(b"$30\r\n# Server\r\nredis_version:7.2.4\r\n")
            elif k == "redis-auth":
                s.recv(1024)
                s.sendall(b"-NOAUTH Authentication required.\r\n")
            elif k == "ftp":
                s.sendall(b"220 FakeFTP ready\r\n")
                buf = b""
                while b"QUIT" not in buf:
                    chunk = s.recv(1024)
                    if not chunk:
                        return
                    buf += chunk
                    if b"PASS" in buf and b"230" not in buf:
                        s.sendall(b"331 ok\r\n230 Login successful.\r\n")
                        buf += b"230"
            elif k == "memcached":
                s.recv(1024)
                s.sendall(b"STAT pid 4242\r\nEND\r\n")
            elif k == "mqtt":
                s.recv(1024)
                s.sendall(b"\x20\x02\x00\x00")
            elif k == "mongodb":
                s.recv(4096)
                s.sendall(b"\x40\x00\x00\x00" + b"\x00" * 12 + b"databases\x00\x02name\x00\x06\x00\x00\x00shop\x00")
            elif k == "http":
                s.recv(4096)
                body = b"<html><title>Grafana</title><h1>Index of /</h1></html>"
                s.sendall(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html\r\nContent-Length: "
                          + str(len(body)).encode() + b"\r\n\r\n" + body)  # fmt: skip
            elif k == "telnet":
                s.sendall(b"Welcome to router\r\nlogin: ")
        except OSError:
            pass


def _server(kind):
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    srv.kind = kind  # type: ignore[attr-defined]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def services():
    kinds = ["redis", "redis-auth", "ftp", "memcached", "mqtt", "mongodb", "http", "telnet"]
    servers = {k: _server(k) for k in kinds}
    yield {srv.server_address[1]: (k if k != "redis-auth" else "redis") for k, srv in servers.items()}, servers
    for srv in servers.values():
        srv.shutdown()
        srv.server_close()


def test_finds_unauthenticated_services(services):
    portmap, servers = services
    findings, facts = netscan.NetScan(["127.0.0.1"], ports=portmap, timeout=1.0).run()
    rules = {f.rule_id for f in findings}
    assert {
        "AW-NET-001",
        "AW-NET-002",
        "AW-NET-004",
        "AW-NET-005",
        "AW-NET-009",
        "AW-NET-011",
        "AW-NET-015",
        "AW-NET-017",
        "AW-NET-018",
    } <= rules
    auth_port = servers["redis-auth"].server_address[1]
    assert not any(f.rule_id == "AW-NET-004" and f.file.endswith(f":{auth_port}") for f in findings)
    (host,) = facts["hosts"]
    assert host["host"] == "127.0.0.1" and len(host["services"]) == len(portmap)
    redis = next(s for s in host["services"] if s["port"] == servers["redis"].server_address[1])
    assert redis["banner"] == "Redis 7.2.4"


def test_closed_ports_are_not_reported():
    findings, facts = netscan.NetScan(["127.0.0.1"], ports={1: "unknown"}, timeout=0.3).run()
    assert findings == [] and facts["live_hosts"] == 0


def test_scope_rules():
    assert netscan.expand_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]
    assert netscan.expand_targets("10.0.0.5, 127.0.0.1") == ["10.0.0.5", "127.0.0.1"]
    with pytest.raises(netscan.ScopeError, match="public"):
        netscan.expand_targets("8.8.8.8")
    assert netscan.expand_targets("8.8.8.8", allow_public=True) == ["8.8.8.8"]
    with pytest.raises(netscan.ScopeError, match="limit"):
        netscan.expand_targets("10.0.0.0/16")


def test_port_parsing():
    assert netscan.parse_ports("22,80,6380=redis") == {22: "ssh", 80: "http", 6380: "redis"}
    assert len(netscan.parse_ports("8000-8010")) == 11
    assert netscan.parse_ports("top") == netscan.PORTS
    with pytest.raises(netscan.ScopeError):
        netscan.parse_ports("0")


def test_cli_requires_authorisation_and_scope(capsys):
    assert main(["netscan", "127.0.0.1"]) == 2
    assert main(["netscan", "8.8.8.8", "--i-am-authorized"]) == 2
    assert "public address" in capsys.readouterr().err


def test_cli_netscan_end_to_end(services, tmp_path):
    portmap, servers = services
    spec = ",".join(f"{p}={k}" for p, k in portmap.items())
    code = main(
        ["netscan", "127.0.0.1", "--i-am-authorized", "--ports", spec, "-q", "-f", "html,json", "-o", str(tmp_path)]
    )
    assert code == 1
    html = (tmp_path / "auditwright.html").read_text(encoding="utf-8")
    assert "Network (1 live hosts)" in html and "Redis without authentication" in html
    assert "AW-CHAIN-009" in (tmp_path / "auditwright.json").read_text(encoding="utf-8")
