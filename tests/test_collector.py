import pytest

from app.collector import normalize_domain


@pytest.mark.parametrize("raw,expected", [
    ("https://www.innoway.az/", "innoway.az"),
    ("http://www.innoway.az/about?x=1#top", "innoway.az"),
    ("www.innoway.az", "innoway.az"),
    ("  INNOWAY.AZ.  ", "innoway.az"),
    ("innoway.az:443", "innoway.az"),
    ("ceo@www.innoway.az", "innoway.az"),
    ("https://mail.innoway.az/", "mail.innoway.az"),
    ("wwwshop.az", "wwwshop.az"),     # only a real "www." label is stripped
])
def test_normalize(raw, expected):
    assert normalize_domain(raw) == (expected, None)


@pytest.mark.parametrize("raw", ["", "not a domain!", "https://", "localhost", None, "a..b"])
def test_normalize_rejects(raw):
    domain, err = normalize_domain(raw)
    assert domain is None and err
