"""mTLS transport helpers for FastAPI/uvicorn sidecars.

Peer certificate validation is split between TLS (chain of trust) and the
application layer (commonName allowlist). TLS terminates first; this module
enforces the pinned CN and exposes the verified peer certificate to the ASGI
application so a FastAPI dependency can authorize the caller.
"""

from fastapi import HTTPException, Request
from ola_gateway_shared.tls import peer_cn_allowed
from uvicorn.protocols.http.h11_impl import H11Protocol


def _extract_common_name(peercert: dict) -> str:
    """Return the subject commonName from an ``ssl.SSLSocket.getpeercert()`` dict."""
    subject = peercert.get("subject")
    if not subject:
        return ""
    for rdn in subject:
        for key, value in rdn:
            if key == "commonName":
                return value
    return ""


def resolve_caller_cn(peercert, allowed_cns) -> str:
    """Derive and authorize the caller CN from a verified mTLS peer certificate.

    Args:
        peercert: Dict returned by ``ssl.SSLSocket.getpeercert()`` (or None).
        allowed_cns: Collection of acceptable commonName strings.

    Raises:
        HTTPException: 401 if no peer certificate was presented, 403 if the CN
            is not in the allowlist.

    Returns:
        The verified subject commonName string.
    """
    if not peercert:
        raise HTTPException(status_code=401, detail="client certificate required")

    if not peer_cn_allowed(peercert, allowed_cns):
        raise HTTPException(status_code=403, detail="client CN not authorized")

    return _extract_common_name(peercert)


def caller_cn_dependency(request: Request) -> str:
    """FastAPI dependency that resolves the verified mTLS caller CN.

    Reads the peer certificate from the ASGI transport via Starlette's request
    scope. Uvicorn populates this when serving mTLS (see :class:`PeerCertProtocol`).
    ``request.app.state.allowed_cns`` supplies the CN allowlist.
    """
    transport = request.scope.get("transport")
    peercert = None
    if transport is not None:
        peercert = transport.get_extra_info("peercert")
    return resolve_caller_cn(peercert, request.app.state.allowed_cns)


class PeerCertProtocol(H11Protocol):
    """Uvicorn HTTP protocol that exposes the verified mTLS peer cert to ASGI.

    Uvicorn's default ``H11Protocol`` builds the ASGI ``scope`` dict but never
    includes the underlying transport. The FastAPI dependency
    :func:`caller_cn_dependency` reads ``request.scope["transport"]`` and
    calls ``get_extra_info("peercert")`` to authorize the caller. This
    protocol injects the transport into the scope at the exact point the base
    class assigns ``self.scope`` (the request-line handling block in
    ``H11Protocol.handle_events``).
    """

    def __setattr__(self, name: str, value) -> None:
        if name == "scope" and isinstance(value, dict) and value.get("type") == "http":
            # Make the asyncio transport available so the app layer can read the
            # verified peer certificate via get_extra_info("peercert").
            value["transport"] = self.transport
        super().__setattr__(name, value)
