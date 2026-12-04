import threading

import pytest
from requests.structures import CaseInsensitiveDict
from werkzeug.serving import make_server

from app.scanner.context import ScanContext
from app.scanner.http_client import HttpResult
from app.scanner.target import Target


def build_ctx(headers=None, body="", url="https://exemple.ma/", cookies=None):
    """Construit un contexte d'analyse sans aucune requete reseau."""
    scheme = url.split("://")[0]
    page = HttpResult(
        url=url,
        status=200,
        headers=CaseInsensitiveDict(headers if headers is not None else {"Content-Type": "text/html; charset=utf-8"}),
        set_cookies=cookies or [],
        body=body.encode("utf-8"),
    )
    target = Target(url=url, scheme=scheme, host="exemple.ma", port=443 if scheme == "https" else 80, ips=["203.0.113.10"])
    return ScanContext(target=target, page=page, client=None)


@pytest.fixture
def make_ctx():
    return build_ctx


@pytest.fixture(scope="session")
def demo_server():
    """Lance le site volontairement vulnerable sur un port libre."""
    from demo.vulnerable_site import app as demo_app

    server = make_server("127.0.0.1", 0, demo_app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.port}"
    server.shutdown()


def ids(findings, include_passed=False):
    return {f.check_id for f in findings if include_passed or not f.passed}
