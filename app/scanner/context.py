"""Donnees partagees entre les modules pendant un scan."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from .http_client import HttpClient, HttpResult
from .target import Target


@dataclass
class ScanContext:
    target: Target
    page: HttpResult
    client: HttpClient | None = None
    baseline_404: HttpResult | None = None
    profile: str = "full"
    timeout: float = 8.0
    info: dict = field(default_factory=dict)
    _soup: BeautifulSoup | None = field(default=None, repr=False)

    @property
    def final_url(self) -> str:
        return self.page.url

    @property
    def is_https(self) -> bool:
        return urlsplit(self.page.url).scheme == "https"

    @property
    def base_url(self) -> str:
        parts = urlsplit(self.page.url)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def soup(self) -> BeautifulSoup | None:
        if self._soup is None and self.page.is_html:
            self._soup = BeautifulSoup(self.page.text, "html.parser")
        return self._soup

    def add_technology(self, name: str, source: str) -> None:
        techs = self.info.setdefault("technologies", [])
        if not any(t["name"].lower() == name.lower() for t in techs):
            techs.append({"name": name, "source": source})
