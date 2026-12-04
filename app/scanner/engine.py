"""Moteur principal : lance les modules un par un et construit le rapport."""

from __future__ import annotations

import datetime as dt
import secrets
import time
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

import requests

from .checks import checks_for
from .context import ScanContext
from .http_client import HttpClient, HttpResult
from .models import Category, Finding, ScanError, Severity, SkipCheck
from .scoring import compute_score, summarize
from .target import TargetError, validate_target

REPORT_VERSION = "1.0"
SECURITY_HEADERS = {
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
}

ProgressCallback = Callable[[dict], None]


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class ScanEngine:
    def __init__(self, allow_private: bool = False, timeout: float = 8.0, progress: ProgressCallback | None = None):
        self.allow_private = allow_private
        self.timeout = timeout
        self._progress = progress

    # progression
    def _emit(self, **event) -> None:
        if self._progress:
            try:
                self._progress(event)
            except Exception:
                pass

    def _log(self, message: str) -> None:
        self._emit(type="log", message=message)

    # analyse
    def run(self, raw_url: str, profile: str = "full") -> dict:
        profile = profile if profile in ("quick", "full") else "full"
        specs = checks_for(profile)
        started = time.perf_counter()
        started_at = _now()

        self._emit(type="step", step="prepare", status="running")
        try:
            target = validate_target(raw_url, self.allow_private)
        except TargetError as exc:
            raise ScanError(str(exc)) from exc
        self._log(f"Cible : {target.url} ({', '.join(target.ips)})")

        client = HttpClient(allow_private=self.allow_private, timeout=self.timeout)
        try:
            page = self._fetch_main_page(client, target)
            self._log(f"Page principale : HTTP {page.status} en {page.elapsed_ms} ms ({len(page.body)} octets)")
            if page.redirects:
                self._log(f"{len(page.redirects)} redirection(s) suivie(s) jusqu'à {page.url}")

            client.verify = page.tls_verified
            baseline = self._fetch_baseline(client, page)
            ctx = ScanContext(target=target, page=page, client=client, baseline_404=baseline, profile=profile, timeout=self.timeout)
            self._emit(type="step", step="prepare", status="done")

            findings: list[Finding] = []
            skipped: list[dict] = []
            if not page.tls_verified:
                self._log("Certificat non vérifiable : analyse poursuivie sans validation TLS")

            for spec in specs:
                self._emit(type="step", step=spec.id, status="running")
                self._log(f"Module : {spec.label}")
                try:
                    results = spec.run(ctx)
                    findings.extend(results)
                    problems = sum(1 for f in results if not f.passed)
                    self._emit(type="step", step=spec.id, status="done", count=problems)
                    self._log(f"  -> {problems} alerte(s), {len(results) - problems} OK")
                except SkipCheck as exc:
                    skipped.append({"id": spec.id, "label": spec.label, "reason": str(exc)})
                    self._emit(type="step", step=spec.id, status="skipped")
                    self._log(f"  -> ignoré : {exc}")
                except Exception as exc:  # un controle defaillant ne bloque pas l'analyse
                    skipped.append({"id": spec.id, "label": spec.label, "reason": f"erreur interne ({exc.__class__.__name__})"})
                    self._emit(type="step", step=spec.id, status="error")
                    self._log(f"  -> erreur : {exc.__class__.__name__}")
        finally:
            client.close()

        return self._build_report(raw_url, target, page, ctx, findings, skipped, profile, started_at, time.perf_counter() - started, specs)

    def _fetch_main_page(self, client: HttpClient, target) -> HttpResult:
        candidates = [target.url]
        if not target.explicit_scheme:
            parts = urlsplit(target.url)
            candidates.append(urlunsplit(("http",) + tuple(parts[1:])))
        last_error = "connexion impossible"
        for url in candidates:
            try:
                return client.get(url)
            except requests.exceptions.SSLError:
                self._log("Erreur de certificat : nouvelle tentative sans vérification pour poursuivre l'analyse")
                try:
                    return client.get(url, verify=False)
                except requests.RequestException as exc:
                    last_error = _describe_error(exc)
            except TargetError as exc:
                raise ScanError(str(exc)) from exc
            except requests.RequestException as exc:
                last_error = _describe_error(exc)
                self._log(f"Échec sur {url} : {last_error}")
        raise ScanError(f"Le site ne répond pas : {last_error}.")

    def _fetch_baseline(self, client: HttpClient, page: HttpResult) -> HttpResult | None:
        parts = urlsplit(page.url)
        url = f"{parts.scheme}://{parts.netloc}/websentinel-{secrets.token_hex(5)}"
        try:
            return client.get(url, follow_redirects=False, max_bytes=300_000)
        except (requests.RequestException, TargetError):
            return None

    # rapport
    def _build_report(self, raw_url, target, page, ctx, findings, skipped, profile, started_at, duration, specs) -> dict:
        findings.sort(key=lambda f: (Severity.ORDER[f.severity], f.category))
        problems = [f for f in findings if not f.passed]
        passed_list = [f for f in findings if f.passed]
        score = compute_score(findings)

        categories = []
        for spec in specs:
            cat_findings = [f for f in findings if f.category == spec.id]
            failed = [f for f in cat_findings if not f.passed]
            worst = min((f.severity for f in failed), key=lambda s: Severity.ORDER[s], default=None)
            categories.append(
                {
                    "id": spec.id,
                    "label": Category.LABELS.get(spec.id, spec.label),
                    "passed": len(cat_findings) - len(failed),
                    "failed": len(failed),
                    "worst": worst,
                    "skipped": any(s["id"] == spec.id for s in skipped),
                }
            )

        headers = [[k, v] for k, v in page.headers.items()]
        return {
            "version": REPORT_VERSION,
            "target": {
                "input": raw_url,
                "url": target.url,
                "final_url": page.url,
                "host": target.host,
                "ips": target.ips,
            },
            "profile": profile,
            "started_at": started_at,
            "finished_at": _now(),
            "duration": round(duration, 2),
            "score": score,
            "counts": summarize(findings),
            "categories": categories,
            "findings": [f.to_dict() for f in problems],
            "passed": [f.to_dict() for f in passed_list],
            "skipped": skipped,
            "info": {
                "status": page.status,
                "response_time_ms": page.elapsed_ms,
                "tls_verified": page.tls_verified,
                "redirects": page.redirects,
                "headers": headers,
                "security_headers": sorted(SECURITY_HEADERS),
                "tls": ctx.info.get("tls"),
                "technologies": ctx.info.get("technologies", []),
                "cookies": ctx.info.get("cookies", []),
                "allowed_methods": ctx.info.get("allowed_methods"),
            },
        }


def _describe_error(exc: Exception) -> str:
    if isinstance(exc, requests.exceptions.ConnectTimeout) or isinstance(exc, requests.exceptions.ReadTimeout):
        return "délai d'attente dépassé"
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "trop de redirections"
    if isinstance(exc, requests.exceptions.SSLError):
        return "négociation TLS impossible"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "connexion refusée ou serveur injoignable"
    return exc.__class__.__name__
