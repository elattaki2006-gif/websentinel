import pytest

from app.scanner.target import TargetError, check_url_allowed, is_public_ip, normalize_url, validate_target


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("exemple.ma", "https://exemple.ma/"),
        ("  https://Exemple.MA  ", "https://exemple.ma/"),
        ("http://exemple.ma:8080/page?x=1#ancre", "http://exemple.ma:8080/page?x=1"),
        ("https://café.fr", "https://xn--caf-dma.fr/"),
    ],
)
def test_normalize(raw, expected):
    assert normalize_url(raw)[0] == expected


def test_schema_implicite_signale():
    assert normalize_url("exemple.ma")[1] is False
    assert normalize_url("https://exemple.ma")[1] is True


@pytest.mark.parametrize(
    "raw",
    ["", "ftp://exemple.ma", "javascript:alert(1)", "file:///etc/passwd", "https://user:pass@exemple.ma", "monsite", "https://exemple.ma:99999"],
)
def test_adresses_refusees(raw):
    with pytest.raises(TargetError):
        normalize_url(raw)


@pytest.mark.parametrize(
    "ip, public",
    [
        ("8.8.8.8", True),
        ("127.0.0.1", False),
        ("10.1.2.3", False),
        ("172.16.0.1", False),
        ("192.168.1.10", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("::1", False),
        ("fd00::1", False),
        ("::ffff:127.0.0.1", False),
        ("2001:4860:4860::8888", True),
    ],
)
def test_is_public_ip(ip, public):
    assert is_public_ip(ip) is public


def test_protection_ssrf():
    with pytest.raises(TargetError, match="SSRF"):
        validate_target("http://127.0.0.1:5000/")
    with pytest.raises(TargetError, match="SSRF"):
        validate_target("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(TargetError, match="SSRF"):
        check_url_allowed("http://[::1]/")


def test_mode_local_autorise():
    target = validate_target("http://127.0.0.1:8081", allow_private=True)
    assert target.host == "127.0.0.1"
    assert target.port == 8081
    assert target.is_ip


def test_ip_publique_acceptee_sans_dns():
    target = validate_target("http://8.8.8.8/")
    assert target.ips == ["8.8.8.8"]
