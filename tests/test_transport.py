"""Unit tests for ola_gateway_shared.transport."""
import pytest
from fastapi import HTTPException

from ola_gateway_shared import transport


def _peercert(cn):
    return {"subject": ((("commonName", cn),),)}


# ---- resolve_caller_cn ----------------------------------------------------

def test_no_cert_is_401():
    with pytest.raises(HTTPException) as ei:
        transport.resolve_caller_cn(None, {"oracle.example.internal"})
    assert ei.value.status_code == 401


def test_unlisted_cn_is_403():
    with pytest.raises(HTTPException) as ei:
        transport.resolve_caller_cn(_peercert("evil.example"), {"oracle.example.internal"})
    assert ei.value.status_code == 403


def test_allowed_cn_returns_cn():
    cn = transport.resolve_caller_cn(_peercert("oracle.example.internal"),
                                     {"oracle.example.internal"})
    assert cn == "oracle.example.internal"


def test_extract_common_name_empty_subject():
    assert transport._extract_common_name({"subject": ()}) == ""


# ---- caller_cn_dependency -------------------------------------------------

class _FakeTransport:
    def __init__(self, peercert):
        self._peercert = peercert

    def get_extra_info(self, key):
        return self._peercert if key == "peercert" else None


class _FakeApp:
    class state:  # noqa: N801 - mimic Starlette app.state attribute access
        allowed_cns = frozenset({"oracle.example.internal"})


class _FakeRequest:
    def __init__(self, peercert, has_transport=True):
        self.scope = {"transport": _FakeTransport(peercert)} if has_transport else {}
        self.app = _FakeApp()


def test_dependency_resolves_allowed_caller():
    assert transport.caller_cn_dependency(
        _FakeRequest(_peercert("oracle.example.internal"))
    ) == "oracle.example.internal"


def test_dependency_no_transport_is_401():
    with pytest.raises(HTTPException) as ei:
        transport.caller_cn_dependency(_FakeRequest(None, has_transport=False))
    assert ei.value.status_code == 401


def test_dependency_unlisted_is_403():
    with pytest.raises(HTTPException) as ei:
        transport.caller_cn_dependency(_FakeRequest(_peercert("nope.example")))
    assert ei.value.status_code == 403


# ---- PeerCertProtocol scope injection -------------------------------------

def test_peercert_protocol_injects_transport_into_http_scope():
    """Assigning an http-type scope must attach the transport so the app can read
    the verified peer cert. Non-http scopes and non-dict values pass through."""
    obj = object.__new__(transport.PeerCertProtocol)
    sentinel = object()
    object.__setattr__(obj, "transport", sentinel)

    obj.scope = {"type": "http"}
    assert obj.scope["transport"] is sentinel

    # lifespan/websocket scope is untouched (no transport key injected)
    obj.scope = {"type": "lifespan"}
    assert "transport" not in obj.scope

    # non-dict values pass straight through without error
    obj.scope = None
    assert obj.scope is None
