"""ola-gateway-shared: mTLS peer-CN enforcement for FastAPI/uvicorn sidecars.

A small, dependency-light helper library that provides:

* :func:`ola_gateway_shared.tls.new_ssl_context` — an ``ssl.SSLContext`` with
  fail-closed construction and in-place certificate hot-reload.
* :func:`ola_gateway_shared.tls.peer_cn_allowed` — a commonName allowlist check.
* :class:`ola_gateway_shared.transport.PeerCertProtocol` — a uvicorn HTTP
  protocol that exposes the verified mTLS peer certificate to the ASGI scope.
* :func:`ola_gateway_shared.transport.resolve_caller_cn` /
  :func:`ola_gateway_shared.transport.caller_cn_dependency` — 401/403 caller
  authorization at the application layer.
"""

from ola_gateway_shared.tls import new_ssl_context, peer_cn_allowed
from ola_gateway_shared.transport import (
    PeerCertProtocol,
    caller_cn_dependency,
    resolve_caller_cn,
)

__all__ = [
    "new_ssl_context",
    "peer_cn_allowed",
    "PeerCertProtocol",
    "caller_cn_dependency",
    "resolve_caller_cn",
]

__version__ = "0.1.0"
