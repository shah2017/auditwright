# Network scanning

```bash
auditwright netscan 192.168.1.0/24 --i-am-authorized            # your home or office network
auditwright netscan 10.0.0.0/24,db.internal --i-am-authorized --web -f html -o net-report
auditwright full --netscan 192.168.1.0/24 --i-am-authorized     # combined with a project audit
```

**Only scan networks you own or have written permission to test.** The command refuses to run without
`--i-am-authorized`, and refuses public IP addresses unless you also pass `--allow-public`.

## What it finds

Most network breaches need no exploit at all: a service simply answers without a password. Auditwright
checks for exactly that, using the services' own read-only handshakes.

| Finding | How it is checked | Rule |
|---|---|---|
| Telnet | Port open and banner | AW-NET-001 |
| Anonymous FTP / cleartext FTP | `USER anonymous` login attempt | AW-NET-002, 003 |
| Redis without a password | `PING` / `INFO server` | AW-NET-004 |
| MongoDB without authentication | `listDatabases` (read-only) | AW-NET-005 |
| Elasticsearch / OpenSearch open | `GET /`, `GET /_cat/indices` | AW-NET-006 |
| Docker Engine API | `GET /version` | AW-NET-007 |
| Kubelet / Kubernetes anonymous | `GET /pods` | AW-NET-008 |
| memcached open | `stats` | AW-NET-009 |
| CouchDB open | `GET /_all_dbs` | AW-NET-010 |
| MQTT anonymous | CONNECT without credentials | AW-NET-011 |
| Database ports reachable (MySQL, PostgreSQL, MSSQL, Oracle) | Port open and banner | AW-NET-012 |
| RDP, VNC, MSRPC, NetBIOS, SMB reachable | Port open | AW-NET-013, 020 |
| Outdated SSH (protocol 1, OpenSSH < 8.0) | Banner | AW-NET-014 |
| Web services without TLS, untrusted or expiring certificates | HTTP request, TLS handshake | AW-NET-015, 016 |
| Admin and monitoring consoles (Grafana, Kibana, Prometheus, Jenkins, router admin, ...) | Page title and server header | AW-NET-017 |
| Directory listings | Page content | AW-NET-018 |
| rsync modules listed anonymously | Module list request | AW-NET-019 |

With `--web`, every web service found also gets the full [web pen test](pentest.md). When several
unauthenticated services are found, the report adds an **exposed services to network takeover** attack path.

Services reachable only on loopback (`127.0.0.1`) are reported as information, since only the machine
itself can reach them.

## How it works and what it does not do

- TCP connect scan of the chosen ports (about 50 well-known ports by default, or `--ports`), with bounded
  parallelism (`--workers`, default 64) and a per-port time-out (`--timeout`, default 0.8 s).
- No ICMP, no UDP, no OS fingerprinting, no password guessing, no exploitation, nothing written.
- Up to `--max-hosts` (default 1,024) addresses per run.

The report's Network section lists every live host with its open ports, identified services, banners and findings.
