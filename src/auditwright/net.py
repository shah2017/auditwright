"""A small, defensive HTTP client on the standard library.

* HTTPS only unless a caller explicitly allows plain HTTP (the pen-test module
  does, for targets the operator names).
* Redirects are never followed automatically; callers see them.
* Response bodies are capped; time-outs apply to connect and every read.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from ._version import __version__

USER_AGENT = f"auditwright/{__version__} (+https://github.com/shah2017/auditwright)"


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    header_list: list[tuple[str, str]] = field(default_factory=list)
    truncated: bool = False

    def json(self) -> Any:
        return json.loads(self.body)

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Http:
    def __init__(
        self,
        *,
        timeout: float = 15.0,
        max_bytes: int = 20 * 1024 * 1024,
        allow_http: bool = False,
        verify_tls: bool = True,
    ) -> None:
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.allow_http = allow_http
        ctx = ssl.create_default_context()
        if not verify_tls:  # only used to *report* certificate problems on a pen-test target
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))

    def request(
        self, method: str, url: str, *, headers: dict[str, str] | None = None, data: bytes | None = None
    ) -> Response:
        if not (url.startswith("https://") or (self.allow_http and url.startswith("http://"))):
            raise ValueError(f"refusing to fetch {url.split(':', 1)[0]}:// URL")
        hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)  # noqa: S310 - scheme checked above
        try:
            resp = self._opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as exc:  # non-2xx, including unfollowed redirects
            resp = exc
        with resp:
            body = resp.read(self.max_bytes + 1) if method != "HEAD" else b""
            raw_headers = list(resp.headers.items()) if resp.headers else []
            return Response(
                status=resp.status if hasattr(resp, "status") and resp.status else resp.code,
                headers={k.lower(): v for k, v in raw_headers},
                body=body[: self.max_bytes],
                url=url,
                header_list=raw_headers,
                truncated=len(body) > self.max_bytes,
            )

    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)

    def post_json(self, url: str, payload: Any) -> Response:
        return self.request(
            "POST", url, headers={"Content-Type": "application/json"}, data=json.dumps(payload).encode("utf-8")
        )
