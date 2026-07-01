"""Unit tests for ola_gateway_shared.tls."""
import datetime
import os

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ola_gateway_shared import tls


def _write_selfsigned(dirpath, cn="test.local", key=None):
    """Write a self-signed cert+key (EC P-256) into dirpath; return (cert, key, ca) paths."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2040, 1, 1))
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(dirpath, "cert.pem")
    key_path = os.path.join(dirpath, "key.pem")
    ca_path = os.path.join(dirpath, "ca.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    with open(ca_path, "wb") as f:  # self-signed => it is its own CA
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path, ca_path, key


@pytest.fixture(autouse=True)
def _clear_context_cache():
    tls._contexts.clear()
    yield
    tls._contexts.clear()


# ---- peer_cn_allowed ------------------------------------------------------

def _peercert(cn):
    return {"subject": ((("commonName", cn),),)}


def test_peer_cn_allowed_match():
    assert tls.peer_cn_allowed(_peercert("oracle.example.internal"),
                               {"oracle.example.internal"}) is True


def test_peer_cn_allowed_no_match():
    assert tls.peer_cn_allowed(_peercert("evil.example"),
                               {"oracle.example.internal"}) is False


def test_peer_cn_allowed_none_cert():
    assert tls.peer_cn_allowed(None, {"x"}) is False


def test_peer_cn_allowed_empty_subject():
    assert tls.peer_cn_allowed({"subject": ()}, {"x"}) is False


def test_string_allowlist_is_not_a_substring_test():
    """A bare string must be coerced to a set so ``in`` is membership, not substring.
    Otherwise CN 'oracle' would satisfy allowlist 'oracle.example.internal'."""
    assert tls.peer_cn_allowed(_peercert("oracle"), "oracle.example.internal") is False
    assert tls.peer_cn_allowed(_peercert("oracle.example.internal"), "oracle") is False
    # exact single-string still matches
    assert tls.peer_cn_allowed(_peercert("only"), "only") is True


# ---- new_ssl_context ------------------------------------------------------

def test_missing_paths_raise():
    for var in ("GATEWAY_TLS_CERT_FILE", "GATEWAY_TLS_KEY_FILE", "GATEWAY_TLS_CA_FILE"):
        os.environ.pop(var, None)
    with pytest.raises(KeyError):
        tls.new_ssl_context(role="server")


def test_unknown_role_raises(tmp_path):
    cert, key, ca, _ = _write_selfsigned(str(tmp_path))
    with pytest.raises(ValueError):
        tls.new_ssl_context(role="bogus", cert_file=cert, key_file=key, ca_file=ca)


@pytest.mark.parametrize("role", ["server", "client", "mutual"])
def test_build_each_role(tmp_path, role):
    cert, key, ca, _ = _write_selfsigned(str(tmp_path))
    ctx = tls.new_ssl_context(role=role, cert_file=cert, key_file=key, ca_file=ca)
    import ssl
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_context_is_cached_singleton(tmp_path):
    cert, key, ca, _ = _write_selfsigned(str(tmp_path))
    a = tls.new_ssl_context(role="server", cert_file=cert, key_file=key, ca_file=ca)
    b = tls.new_ssl_context(role="server", cert_file=cert, key_file=key, ca_file=ca)
    assert a is b


# ---- _CertReloadHandler (validate-then-load) ------------------------------

def test_reload_keeps_context_object_identity(tmp_path):
    """In-place reload must mutate the SAME SSLContext object so long-lived holders
    serve the rotated cert without re-fetching."""
    cert, key, ca, key_obj = _write_selfsigned(str(tmp_path), cn="a.local")
    ctx = tls.new_ssl_context(role="server", cert_file=cert, key_file=key, ca_file=ca)
    # rotate the cert (same key so cert+key stay consistent)
    _write_selfsigned(str(tmp_path), cn="a.local", key=key_obj)
    handler = tls._CertReloadHandler("server", cert, key, ca)
    handler._reload(cert)  # must not raise
    same = tls.new_ssl_context(role="server", cert_file=cert, key_file=key, ca_file=ca)
    assert same is ctx  # object identity preserved


def test_reload_torn_write_keeps_old_context(tmp_path):
    """A cert file that no longer parses (torn write) must NOT corrupt the live context."""
    cert, key, ca, _ = _write_selfsigned(str(tmp_path))
    ctx = tls.new_ssl_context(role="server", cert_file=cert, key_file=key, ca_file=ca)
    with open(cert, "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\nnonsense\n-----END CERTIFICATE-----\n")
    handler = tls._CertReloadHandler("server", cert, key, ca)
    handler._reload(cert)  # validation fails internally, must swallow and keep old
    assert tls._contexts[f"server:{os.path.abspath(cert)}:{os.path.abspath(key)}:{os.path.abspath(ca)}"] is ctx


def test_watched_path_matches_relative_and_dotslash(tmp_path):
    cert, key, ca, _ = _write_selfsigned(str(tmp_path))
    handler = tls._CertReloadHandler("server", cert, key, ca)
    # a "/./" variant of the same file must still be recognized as watched
    dotslash = os.path.join(os.path.dirname(cert), ".", os.path.basename(cert))
    assert handler._watched_path(dotslash) is True
    assert handler._watched_path(os.path.join(str(tmp_path), "unrelated.pem")) is False
