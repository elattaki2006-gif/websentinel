"""Client HTTP du scanner (timeout, taille max, redirections verifiees une par une)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from http.cookiejar import DefaultCookiePolicy
from urllib.parse import urljoin

import requests
import urllib3
from requests.structures import CaseInsensitiveDict

from .target import check_url_allowed

# pas de warning pour verify=False (utilise quand le certificat du site est invalide)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = "WebSentinel/1.0 (projet universitaire; analyse passive)"
REDIRECT_CODES = (301, 302, 303, 307, 308)


@dataclass
class HttpResult:
    url: str
    status: int
    headers: CaseInsensitiveDict = field(default_factory=CaseInsensitiveDict)
    set_cookies: list[str] = field(default_factory=list)
    body: bytes = b""
    redirects: list[dict] = field(default_factory=list)
    elapsed_ms: int = 0
    tls_verified: bool = True

    @property
    def text(self) -> str:
        charset = None
        content_type = self.headers.get("Content-Type", "")
        if "charset=" in content_type.lower():
            charset = content_type.lower().split("charset=")[-1].split(";")[0].strip()
        try:
            return self.body.decode(charset or "utf-8", errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    @property
    def is_html(self) -> bool:
        content_type = self.headers.get("Content-Type", "").lower()
        if "html" in content_type:
            return True
        return not content_type and self.body.lstrip()[:15].lower().startswith((b"<!doctype", b"<html"))


class HttpClient:
    def __init__(
        self,
        allow_private: bool = False,
        timeout: float = 8.0,
        max_bytes: int = 2_000_000,
        max_redirects: int = 5,
    ) -> None:
        self.allow_private = allow_private
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        # mis a False par le moteur si le certificat est invalide
        self.verify = True
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.7",
            }
        )
        # on ne garde pas les cookies entre les requetes
        self.session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))

    def request(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        follow_redirects: bool = True,
        verify: bool | None = None,
        max_bytes: int | None = None,
    ) -> HttpResult:
        limit = max_bytes or self.max_bytes
        verify = self.verify if verify is None else verify
        chain: list[dict] = []
        current = url
        start = time.perf_counter()

        for _ in range(self.max_redirects + 1):
            check_url_allowed(current, self.allow_private)
            response = self.session.request(
                method,
                current,
                headers=headers,
                allow_redirects=False,
                timeout=self.timeout,
                stream=True,
                verify=verify,
            )
            try:
                location = response.headers.get("Location")
                if follow_redirects and response.status_code in REDIRECT_CODES and location:
                    target = urljoin(current, location)
                    chain.append({"status": response.status_code, "from": current, "to": target})
                    current = target
                    if response.status_code == 303:
                        method = "GET"
                    continue

                body = self._read_limited(response, limit)
                raw_headers = getattr(response.raw, "headers", None)
                cookies = raw_headers.getlist("Set-Cookie") if hasattr(raw_headers, "getlist") else []
                return HttpResult(
                    url=current,
                    status=response.status_code,
                    headers=CaseInsensitiveDict(response.headers),
                    set_cookies=list(cookies),
                    body=body,
                    redirects=chain,
                    elapsed_ms=int((time.perf_counter() - start) * 1000),
                    tls_verified=verify,
                )
            finally:
                response.close()

        raise requests.TooManyRedirects(f"Plus de {self.max_redirects} redirections.")

    def get(self, url: str, **kwargs) -> HttpResult:
        return self.request("GET", url, **kwargs)

    @staticmethod
    def _read_limited(response: requests.Response, limit: int) -> bytes:
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_content(chunk_size=65536):
            if not chunk:
                continue
            chunks.append(chunk)
            size += len(chunk)
            if size >= limit:
                break
        return b"".join(chunks)[:limit]

    def close(self) -> None:
        self.session.close()
