import pytest

from app import security


def test_password_hashes_use_random_salts_and_verify(monkeypatch):
    monkeypatch.setattr(security, "SCRYPT_N", 2 ** 10)
    password = "synthetic test passphrase"
    first, second = security.password_hash(password), security.password_hash(password)
    assert first != second
    assert password not in first
    assert security.verify_password(password, first)
    assert not security.verify_password("different-password", first)
    assert not security.verify_password(password, None)
    with pytest.raises(ValueError):
        security.password_hash("too short")


@pytest.mark.parametrize("origin", [
    "http://example.org", "https://example.org/path", "https://example.org?x=y",
    "http://foo@localhost:3000", "https://example.org:99999",
])
def test_origin_configuration_rejects_unsafe_or_nonorigin_values(origin):
    with pytest.raises(ValueError):
        security.origin_policy(origin)


def test_public_https_uses_host_prefixed_cookie():
    policy = security.origin_policy("https://threatlens.example")
    assert policy.secure and policy.cookie == "__Host-threatlens_session"
    assert policy.origins == {"https://threatlens.example"}
    assert not security.origin_policy(None).secure
