import io
import json
from urllib.error import HTTPError

import pytest

from app import intelligence


def lookup(kind, value):
    return intelligence.normalize(intelligence.LookupRequest(kind=kind, value=value))


@pytest.mark.parametrize(("kind", "value"), [
    ("ip", "192.0.2.1/24"), ("ip", "fe80::1%eth0"), ("domain", "https://example.test/a"),
    ("domain", "evil.test:443"), ("domain", "127.0.0.1"), ("domain", "x..net"),
    ("hash", "a" * 31), ("hash", "z" * 64),
])
def test_invalid_indicators(kind, value):
    with pytest.raises(ValueError):
        lookup(kind, value)


def test_normalization_and_external_restrictions():
    assert lookup("ip", "::ffff:198.51.100.24").value == "198.51.100.24"
    assert lookup("ip", "198.51.100.24").external is False
    assert lookup("ip", "224.1.2.3").external is False
    assert lookup("ip", "127.0.0.1").external is False
    assert lookup("domain", "BÜCHER.DE.").value == "xn--bcher-kva.de"
    assert lookup("domain", "Foo.Example.Org").external is False
    assert lookup("domain", "id.internal").external is False
    assert lookup("hash", "B" * 40).value == "b" * 40


def test_otx_get_uses_fixed_provider_and_only_reads_pulse_count(monkeypatch):
    class FakeOpener:
        def open(self, request, timeout):
            assert request.full_url == "https://otx.alienvault.com/api/v1/indicators/IPv6/2606%3A4700%3A%3A1111/general"
            assert request.get_method() == "GET"
            assert request.headers["X-otx-api-key"] == "test-key"
            assert timeout == 7
            return io.BytesIO(json.dumps({"pulse_info": {"count": 3}, "extra": "discarded"}).encode())

    monkeypatch.setattr(intelligence, "build_opener", lambda *_: FakeOpener())
    assert intelligence.otx_pulses(lookup("ip", "2606:4700::1111"), "test-key") == 3


def test_provider_not_found_is_a_negative_result(monkeypatch):
    class FakeOpener:
        def open(self, request, timeout):
            raise HTTPError(request.full_url, 404, "not found", None, None)

    monkeypatch.setattr(intelligence, "build_opener", lambda *_: FakeOpener())
    assert intelligence.otx_pulses(lookup("hash", "b" * 64), "test-key") == 0
