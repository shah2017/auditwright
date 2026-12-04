"""Authorised network exposure scan.

Finds live hosts and open TCP ports on networks you own, identifies services
from their banners, and checks the classic ways networks get breached without a
single exploit: databases, caches, container and cluster APIs that answer
without authentication; cleartext protocols; old SSH; exposed remote-desktop and
file-sharing ports; web consoles; weak TLS.

Only read-only protocol handshakes are used (PING, version and status queries,
an anonymous FTP login attempt, an MQTT connect without credentials). Nothing is
written, no passwords are guessed and no exploits are sent. By default only
private, loopback and link-local addresses may be scanned.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import struct
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

from .model import Finding, RuleMeta
from .rules.base import register

A01 = "A01:2021 Broken Access Control"
A02 = "A02:2021 Cryptographic Failures"
A05 = "A05:2021 Security Misconfiguration"
A06 = "A06:2021 Vulnerable and Outdated Components"
A07 = "A07:2021 Identification and Authentication Failures"


def _r(id_, title, sev, cwe, owasp, fix) -> RuleMeta:
    return register(RuleMeta(id_, title, "network", sev, cwe, owasp, fix))


R = {
    "telnet": _r("AW-NET-001", "Telnet service exposed", "high", "CWE-319", A02, "Disable Telnet and use SSH with key authentication."),
    "ftp_anon": _r("AW-NET-002", "Anonymous FTP login allowed", "high", "CWE-306", A07, "Disable anonymous FTP; prefer SFTP."),
    "ftp": _r("AW-NET-003", "Cleartext FTP service", "medium", "CWE-319", A02, "Replace FTP with SFTP or FTPS."),
    "redis": _r("AW-NET-004", "Redis without authentication", "critical", "CWE-306", A07, "Enable requirepass/ACLs, bind to localhost or a private interface, and enable protected-mode."),
    "mongo": _r("AW-NET-005", "MongoDB without authentication", "critical", "CWE-306", A07, "Enable authorization (security.authorization: enabled) and bind to private interfaces."),
    "elastic": _r("AW-NET-006", "Elasticsearch/OpenSearch without authentication", "critical", "CWE-306", A07, "Enable the security plugin with TLS and users; never expose port 9200 broadly."),
    "docker": _r("AW-NET-007", "Docker API exposed without TLS", "critical", "CWE-306", A07, "Never expose dockerd over TCP without mutual TLS; it grants root on the host."),
    "kubelet": _r("AW-NET-008", "Kubelet or Kubernetes API answers anonymously", "critical", "CWE-306", A07, "Disable anonymous auth and require webhook authorization."),
    "memcached": _r("AW-NET-009", "Memcached without authentication", "high", "CWE-306", A07, "Bind memcached to localhost, enable SASL, and disable UDP (amplification attacks)."),
    "couch": _r("AW-NET-010", "CouchDB lists databases anonymously", "critical", "CWE-306", A07, "Require authentication and remove admin party mode."),
    "mqtt": _r("AW-NET-011", "MQTT broker accepts anonymous clients", "high", "CWE-306", A07, "Disable anonymous access and require TLS with client credentials."),
    "db_exposed": _r("AW-NET-012", "Database port reachable", "medium", "CWE-668", A05, "Restrict database ports to application hosts with a firewall."),
    "remote_admin": _r("AW-NET-013", "Remote administration port reachable", "medium", "CWE-668", A05, "Put RDP, VNC and SMB behind a VPN; enable NLA and strong authentication."),
    "ssh_old": _r("AW-NET-014", "Outdated or legacy SSH server", "medium", "CWE-1104", A06, "Update the SSH server and disable protocol 1 and legacy algorithms."),
    "http_cleartext": _r("AW-NET-015", "Web service without TLS", "low", "CWE-319", A02, "Serve over HTTPS, or restrict the service to localhost."),
    "tls_cert": _r("AW-NET-016", "Untrusted or expiring TLS certificate", "low", "CWE-295", A02, "Use certificates from a trusted (or internal, distributed) CA and renew before expiry."),
    "console": _r("AW-NET-017", "Monitoring or admin console exposed", "medium", "CWE-200", A05, "Require authentication for dashboards (Prometheus, Kibana, Grafana, router admin) and restrict access."),
    "listing": _r("AW-NET-018", "Web server lists directory contents", "medium", "CWE-548", A05, "Disable directory indexes."),
    "rsync": _r("AW-NET-019", "rsync modules listed anonymously", "high", "CWE-306", A07, "Require authentication for rsync modules or close the port."),
    "smb": _r("AW-NET-020", "SMB file sharing reachable", "medium", "CWE-668", A05, "Restrict SMB (445) to trusted hosts; disable SMBv1."),
}  # fmt: skip

PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "submission", 631: "ipp",
    873: "rsync", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2375: "docker",
    2376: "docker-tls", 3000: "http", 3306: "mysql", 3389: "rdp", 5000: "http", 5432: "postgresql", 5601: "kibana",
    5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kubernetes", 8000: "http", 8080: "http", 8081: "http",
    8443: "https", 8888: "http", 9000: "http", 9090: "prometheus", 9200: "elasticsearch", 10250: "kubelet",
    11211: "memcached", 27017: "mongodb", 50000: "http",
}  # fmt: skip
WEB_SERVICES = {"http", "https", "kibana", "prometheus", "kubernetes"}


_REACHABILITY = {"db_exposed", "remote_admin", "smb", "http_cleartext", "console"}


class ScopeError(ValueError):
    pass


def expand_targets(spec: str, *, allow_public: bool = False, max_hosts: int = 1024) -> list[str]:
    """Turn '192.168.1.0/24, 10.0.0.5, nas.local' into a list of IP addresses, enforcing scope."""
    hosts: list[str] = []
    for part in [p.strip() for p in spec.split(",") if p.strip()]:
        try:
            if "/" in part:
                net = ipaddress.ip_network(part, strict=False)
                if net.num_addresses > max_hosts + 2:
                    raise ScopeError(
                        f"{part} has {net.num_addresses} addresses; the limit is {max_hosts} (raise --max-hosts)"
                    )
                addrs = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
            else:
                addrs = [str(ipaddress.ip_address(part))]
        except ValueError as exc:
            if isinstance(exc, ScopeError):
                raise
            try:
                addrs = sorted({ai[4][0] for ai in socket.getaddrinfo(part, None, proto=socket.IPPROTO_TCP)})
            except OSError as err:
                raise ScopeError(f"cannot resolve {part}") from err
        for a in addrs:
            ip = ipaddress.ip_address(a)
            if not allow_public and not (ip.is_private or ip.is_loopback or ip.is_link_local):
                raise ScopeError(f"{a} is a public address; scanning it needs --allow-public and written permission")
            hosts.append(a)
    unique = list(dict.fromkeys(hosts))
    if len(unique) > max_hosts:
        raise ScopeError(f"{len(unique)} hosts exceed the limit of {max_hosts} (raise --max-hosts)")
    return unique


def _connect(host: str, port: int, timeout: float) -> socket.socket | None:
    try:
        return socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None


def _exchange(host: str, port: int, payload: bytes | None, timeout: float, *, read: int = 4096) -> bytes:
    s = _connect(host, port, timeout)
    if s is None:
        return b""
    try:
        s.settimeout(timeout)
        if payload:
            s.sendall(payload)
        data = b""
        deadline = time.monotonic() + timeout
        while len(data) < read and time.monotonic() < deadline:
            try:
                chunk = s.recv(read - len(data))
            except (TimeoutError, OSError):
                break
            if not chunk:
                break
            data += chunk
            if payload is None and b"\n" in data:
                break
        return data
    finally:
        s.close()


def _http(host: str, port: int, path: str, timeout: float, *, tls: bool = False) -> tuple[int, dict[str, str], bytes]:
    s = _connect(host, port, timeout)
    if s is None:
        return 0, {}, b""
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
        s.settimeout(timeout)
        s.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: auditwright-netscan\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode()
        )
        data = b""
        while len(data) < 262_144:
            try:
                chunk = s.recv(65536)
            except (TimeoutError, OSError):
                break
            if not chunk:
                break
            data += chunk
    except (OSError, ssl.SSLError):
        return 0, {}, b""
    finally:
        s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0] if lines else "")
    headers = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:]) if k}
    return (int(m.group(1)) if m else 0), headers, body


def _bson_cmd() -> bytes:
    """OP_MSG {listDatabases: 1, nameOnly: true, $db: "admin"}."""

    def elem_int(name: str, v: int) -> bytes:
        return b"\x10" + name.encode() + b"\x00" + struct.pack("<i", v)

    def elem_bool(name: str, v: bool) -> bytes:
        return b"\x08" + name.encode() + b"\x00" + (b"\x01" if v else b"\x00")

    def elem_str(name: str, v: str) -> bytes:
        raw = v.encode() + b"\x00"
        return b"\x02" + name.encode() + b"\x00" + struct.pack("<i", len(raw)) + raw

    body = elem_int("listDatabases", 1) + elem_bool("nameOnly", True) + elem_str("$db", "admin")
    doc = struct.pack("<i", len(body) + 5) + body + b"\x00"
    msg = struct.pack("<I", 0) + b"\x00" + doc
    header = struct.pack("<iiii", 16 + len(msg), 1, 0, 2013)
    return header + msg


def _mqtt_connect() -> bytes:
    var = b"\x00\x04MQTT\x04\x02\x00\x3c"
    payload = b"\x00\x0aauditwright"
    rest = var + payload
    return b"\x10" + bytes([len(rest)]) + rest


class NetScan:
    def __init__(self, hosts: list[str], *, ports: dict[int, str] | None = None, timeout: float = 0.8, workers: int = 64,
                 progress: Callable[[str], None] | None = None) -> None:  # fmt: skip
        self.hosts = hosts
        self.portmap = ports or PORTS
        self.ports = sorted(self.portmap)
        self.timeout = timeout
        self.workers = max(1, min(workers, 256))
        self.say = progress or (lambda _m: None)
        self.findings: list[Finding] = []
        self.services: dict[str, list[dict[str, Any]]] = {}

    def add(self, key: str, host: str, port: int, msg: str, evidence: str = "", **kw) -> None:
        if key in _REACHABILITY and ipaddress.ip_address(host).is_loopback:
            # Reachable on loopback means "this machine only": informational, not an exposure.
            kw["severity"] = "info"
            msg += " (loopback only: reachable from this machine, not the network)"
        self.findings.append(
            Finding.from_rule(
                R[key],
                msg,
                file=f"{host}:{port}",
                snippet=evidence[:240],
                confidence=kw.pop("confidence", "high"),
                **kw,
            )
        )

    def run(self) -> tuple[list[Finding], dict[str, Any]]:
        started = time.monotonic()
        pairs = [(h, p) for h in self.hosts for p in self.ports]
        self.say(f"probing {len(self.hosts)} hosts x {len(self.ports)} ports")
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            results = list(pool.map(lambda hp: (hp, self._is_open(*hp)), pairs))
        open_ports = [hp for hp, ok in results if ok]
        self.say(f"{len(open_ports)} open ports; identifying services")
        with ThreadPoolExecutor(max_workers=min(self.workers, 32)) as pool:
            for (host, _port), svc in zip(open_ports, pool.map(lambda hp: self._inspect(*hp), open_ports), strict=True):
                self.services.setdefault(host, []).append(svc)
        hosts = [
            {"host": h, "services": sorted(v, key=lambda s: s["port"])}
            for h, v in sorted(self.services.items(), key=lambda kv: ipaddress.ip_address(kv[0]))
        ]
        facts = {
            "scanned_hosts": len(self.hosts),
            "live_hosts": len(hosts),
            "open_ports": len(open_ports),
            "ports_checked": len(self.ports),
            "duration_s": round(time.monotonic() - started, 1),
            "hosts": hosts,
        }
        return self.findings, facts

    def _is_open(self, host: str, port: int) -> bool:
        s = _connect(host, port, self.timeout)
        if s is None:
            return False
        s.close()
        return True

    def _inspect(self, host: str, port: int) -> dict[str, Any]:  # noqa: C901 - one probe per service
        name = self.portmap.get(port, "unknown")
        svc: dict[str, Any] = {"port": port, "service": name, "banner": ""}
        t = max(self.timeout, 1.5)
        try:
            if name in WEB_SERVICES:
                self._web(host, port, svc, t)
            elif name == "ftp":
                banner = _exchange(host, port, None, t).decode("latin-1", "replace").strip()
                svc["banner"] = banner[:120]
                reply = _exchange(
                    host, port, b"USER anonymous\r\nPASS auditwright@example.com\r\nQUIT\r\n", t + 1
                ).decode("latin-1", "replace")
                if re.search(r"(?m)^230", reply):
                    self.add("ftp_anon", host, port, "The FTP server accepts anonymous logins.", banner)
                else:
                    self.add(
                        "ftp", host, port, "FTP sends credentials and data in cleartext.", banner, confidence="medium"
                    )
            elif name == "ssh":
                banner = _exchange(host, port, None, t).decode("latin-1", "replace").strip()
                svc["banner"] = banner[:120]
                m = re.search(r"OpenSSH_(\d+)\.(\d+)", banner)
                if banner.startswith("SSH-1.") or (m and (int(m.group(1)), int(m.group(2))) < (8, 0)):
                    self.add("ssh_old", host, port, f"The SSH server is outdated: {banner[:60]}.", banner)
            elif name == "telnet":
                svc["banner"] = _exchange(host, port, None, t).decode("latin-1", "replace").strip()[:120]
                self.add(
                    "telnet",
                    host,
                    port,
                    "Telnet transmits logins in cleartext and is a top target of IoT botnets.",
                    svc["banner"],
                )
            elif name == "redis":
                reply = _exchange(host, port, b"PING\r\n", t).decode("latin-1", "replace")
                svc["banner"] = reply.strip()[:80]
                if reply.startswith("+PONG"):
                    info = _exchange(host, port, b"INFO server\r\n", t).decode("latin-1", "replace")
                    ver = re.search(r"redis_version:([\d.]+)", info)
                    svc["banner"] = f"Redis {ver.group(1)}" if ver else "Redis"
                    self.add(
                        "redis",
                        host,
                        port,
                        "Redis answers commands without a password. Attackers write SSH keys or cron jobs through it to take over the host.",
                        svc["banner"],
                    )
            elif name == "mongodb":
                reply = _exchange(host, port, _bson_cmd(), t, read=65536)
                svc["banner"] = "MongoDB" if reply else ""
                if b"databases" in reply and b"Unauthorized" not in reply and b"requires authentication" not in reply:
                    names = re.findall(rb"\x02name\x00.{4}([^\x00]{1,40})\x00", reply)[:8]
                    shown = ", ".join(n.decode("latin-1") for n in names)
                    self.add(
                        "mongo",
                        host,
                        port,
                        f"MongoDB lists databases without authentication ({shown or 'databases visible'}).",
                        "listDatabases succeeded",
                    )
            elif name == "elasticsearch":
                code, _, body = _http(host, port, "/", t)
                if code == 200 and b"cluster_name" in body:
                    svc["banner"] = "Elasticsearch"
                    code2, _, body2 = _http(host, port, "/_cat/indices?h=index", t)
                    if code2 == 200:
                        n = len([x for x in body2.decode("latin-1").splitlines() if x.strip()])
                        self.add(
                            "elastic",
                            host,
                            port,
                            f"The search cluster answers anonymously ({n} indices readable).",
                            "GET /_cat/indices -> 200",
                        )
            elif name in ("docker", "docker-tls"):
                code, _, body = _http(host, port, "/version", t, tls=name == "docker-tls")
                if code == 200 and b"ApiVersion" in body:
                    svc["banner"] = "Docker Engine API"
                    self.add(
                        "docker",
                        host,
                        port,
                        "The Docker API answers without client authentication: anyone reaching it gets root on the host.",
                        "GET /version -> 200",
                    )
            elif name == "kubelet":
                code, _, body = _http(host, port, "/pods", t, tls=True)
                svc["banner"] = "kubelet"
                if code == 200 and b"items" in body:
                    self.add(
                        "kubelet",
                        host,
                        port,
                        "The kubelet lists pods anonymously; anonymous exec is often possible too.",
                        "GET /pods -> 200",
                    )
            elif name == "memcached":
                reply = _exchange(host, port, b"stats\r\n", t).decode("latin-1", "replace")
                if "STAT pid" in reply:
                    svc["banner"] = "memcached"
                    self.add(
                        "memcached",
                        host,
                        port,
                        "Memcached answers without authentication; cached data (often sessions) can be read and altered.",
                        "stats -> STAT pid",
                    )
            elif name == "couchdb":
                code, _, body = _http(host, port, "/_all_dbs", t)
                svc["banner"] = "CouchDB"
                if code == 200 and body.strip().startswith(b"["):
                    self.add(
                        "couch", host, port, "CouchDB lists all databases to anonymous users.", "GET /_all_dbs -> 200"
                    )
            elif name == "mqtt":
                reply = _exchange(host, port, _mqtt_connect(), t, read=4)
                svc["banner"] = "MQTT"
                if reply[:1] == b"\x20" and len(reply) >= 4 and reply[3] == 0:
                    self.add(
                        "mqtt",
                        host,
                        port,
                        "The MQTT broker accepts clients without credentials; attackers can read and publish device messages.",
                        "CONNACK 0",
                    )
            elif name == "rsync":
                reply = _exchange(host, port, b"@RSYNCD: 31.0\n\n", t + 1, read=8192).decode("latin-1", "replace")
                svc["banner"] = reply.splitlines()[0][:80] if reply else "rsync"
                modules = [
                    ln.split()[0] for ln in reply.splitlines()[1:] if ln.strip() and not ln.startswith("@RSYNCD")
                ]
                if modules:
                    self.add(
                        "rsync",
                        host,
                        port,
                        f"rsync lists modules without authentication: {', '.join(modules[:6])}.",
                        "module list",
                    )
            elif name in ("mssql", "oracle", "mysql", "postgresql"):
                banner = _exchange(host, port, None, t).decode("latin-1", "replace")
                svc["banner"] = re.sub(r"[^\x20-\x7e]", " ", banner)[:80].strip()
                self.add(
                    "db_exposed",
                    host,
                    port,
                    f"{name} accepts network connections from this scanner's network.",
                    svc["banner"],
                    confidence="medium",
                )
            elif name in ("rdp", "vnc", "msrpc", "netbios"):
                if name == "vnc":
                    svc["banner"] = _exchange(host, port, None, t).decode("latin-1", "replace").strip()[:40]
                self.add(
                    "remote_admin",
                    host,
                    port,
                    f"{name.upper()} is reachable; it is a common ransomware entry point.",
                    svc["banner"],
                    confidence="medium",
                )
            elif name == "smb":
                self.add("smb", host, port, "SMB file sharing is reachable from this network.", "", confidence="medium")
            else:
                svc["banner"] = _exchange(host, port, None, min(t, 1.0)).decode("latin-1", "replace").strip()[:120]
        except (OSError, ValueError, struct.error) as exc:  # a misbehaving service must not stop the scan
            svc["error"] = type(exc).__name__
        return svc

    def _web(self, host: str, port: int, svc: dict[str, Any], t: float) -> None:
        tls = self.portmap.get(port) in ("https", "kubernetes")
        code, headers, body = _http(host, port, "/", t, tls=tls)
        if not code and not tls:
            code, headers, body = _http(host, port, "/", t, tls=True)
            tls = bool(code)
        title = re.search(rb"(?is)<title[^>]*>(.{0,120}?)</title>", body)
        svc["service"] = "https" if tls else "http"
        svc["banner"] = " | ".join(
            x for x in (headers.get("server", ""), title.group(1).decode("latin-1").strip() if title else "") if x
        )[:120]
        svc["status"] = code
        if tls:
            self._tls(host, port)
        elif code:
            self.add(
                "http_cleartext", host, port, "A web service is served without TLS.", svc["banner"], confidence="medium"
            )
        text = body[:200_000].decode("latin-1", "replace")
        if re.search(r"(?:<title>|<h1>)Index of /|Directory listing for /", text):
            self.add("listing", host, port, "The web root lists files.", "Index of /")
        if code == 200 and re.search(
            r"(?i)prometheus|kibana|grafana|jenkins|portainer|phpmyadmin|adminer|rabbitmq|traefik|router|routeros|openwrt|pfsense",
            text[:20000] + svc["banner"],
        ):
            self.add(
                "console",
                host,
                port,
                f"An admin or monitoring console is reachable: {svc['banner'] or 'web console'}.",
                svc["banner"],
                confidence="medium",
            )

    def _tls(self, host: str, port: int) -> None:
        try:
            raw = socket.create_connection((host, port), timeout=3)
        except OSError:
            return
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            try:
                with ctx.wrap_socket(raw, server_hostname=host) as s:
                    cert = s.getpeercert() or {}
                    if cert.get("notAfter"):
                        days = (
                            datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC) - datetime.now(UTC)
                        ).days
                        if days < 21:
                            self.add("tls_cert", host, port, f"The certificate expires in {days} days.", "")
            except ssl.SSLCertVerificationError as exc:
                self.add(
                    "tls_cert",
                    host,
                    port,
                    f"The certificate is not trusted: {exc.verify_message or exc}.",
                    "",
                    confidence="medium",
                )
        except (OSError, ssl.SSLError):
            pass
        finally:
            raw.close()


def parse_ports(spec: str) -> dict[int, str]:
    """'22,80,6380=redis' -> {22: 'ssh', 80: 'http', 6380: 'redis'}; 'top' or '' -> the default set."""
    if not spec or spec == "top":
        return dict(PORTS)
    out: dict[int, str] = {}
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        num, _, svc = part.partition("=")
        if "-" in num:
            lo, hi = (int(x) for x in num.split("-", 1))
            if not (0 < lo <= hi < 65536) or hi - lo > 5000:
                raise ScopeError(f"bad port range {num}")
            for n in range(lo, hi + 1):
                out[n] = PORTS.get(n, "unknown")
            continue
        n = int(num)
        if not 0 < n < 65536:
            raise ScopeError(f"bad port {num}")
        out[n] = svc or PORTS.get(n, "unknown")
    return out


def run(targets: str, *, allow_public: bool = False, max_hosts: int = 1024, ports: dict[int, str] | None = None,
        timeout: float = 0.8, workers: int = 64, progress: Callable[[str], None] | None = None) -> tuple[list[Finding], dict[str, Any]]:  # fmt: skip
    hosts = expand_targets(targets, allow_public=allow_public, max_hosts=max_hosts)
    return NetScan(hosts, ports=ports, timeout=timeout, workers=workers, progress=progress).run()
