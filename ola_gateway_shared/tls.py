"""mTLS helper for FastAPI/uvicorn sidecars.

Provides opinionated ``ssl.SSLContext`` construction with automatic certificate
hot-reload. Cert paths can be supplied explicitly (recommended) or read from
environment variables:

  GATEWAY_TLS_CERT_FILE — service certificate (dual EKU: server + client)
  GATEWAY_TLS_KEY_FILE  — private key
  GATEWAY_TLS_CA_FILE   — trust-anchor CA bundle

Usage:
    from ola_gateway_shared.tls import new_ssl_context
    ctx = new_ssl_context(role="mutual")

    # With explicit paths (overrides env vars)
    ctx = new_ssl_context(
        role="client",
        cert_file="/certs/cert.pem",
        key_file="/certs/key.pem",
        ca_file="/certs/ca.pem",
    )
"""

import logging
import os
import ssl
import threading
from typing import Optional

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

log = logging.getLogger(__name__)

_contexts: dict[str, ssl.SSLContext] = {}
_lock = threading.Lock()


def _build_context(
    role: str,
    cert_file: str,
    key_file: str,
    ca_file: str,
) -> ssl.SSLContext:
    """Build ssl.SSLContext from explicit paths. Fail-closed."""
    if role in ("server", "mutual"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    elif role == "client":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    else:
        raise ValueError(f"tls: unknown role: {role!r}")

    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(ca_file)
    ctx.load_cert_chain(cert_file, key_file)

    log.info("tls: context built for role=%s cert=%s", role, cert_file)
    return ctx


class _CertReloadHandler(FileSystemEventHandler):
    def __init__(self, role: str, cert_file: str, key_file: str, ca_file: str):
        self._role = role
        self._cert_file = os.path.abspath(cert_file)
        self._key_file = os.path.abspath(key_file)
        self._ca_file = os.path.abspath(ca_file)

    def _watched_path(self, path: str) -> bool:
        abs_path = os.path.abspath(path)
        return abs_path in (self._cert_file, self._key_file, self._ca_file)

    def _reload(self, path: str) -> None:
        if not self._watched_path(path):
            return

        cache_key = f"{self._role}:{self._cert_file}:{self._key_file}:{self._ca_file}"
        with _lock:
            ctx = _contexts.get(cache_key)
            if ctx is None:
                # Cache entry may have been cleared; nothing to reload in place.
                return
            # Validate-then-load atomicity. A torn write (cert-new/key-old) would
            # otherwise corrupt the live context because OpenSSL commits the cert before
            # validating the key. Build a throwaway context first; only mutate the live
            # one if the new material is internally consistent.
            try:
                _build_context(self._role, self._cert_file, self._key_file, self._ca_file)
            except Exception as exc:
                log.warning("tls: cert reload validation failed, keeping old context: %s", exc)
                return
            try:
                # Reload in place so long-lived holders of this SSLContext object
                # immediately serve the rotated cert/key.
                ctx.load_cert_chain(self._cert_file, self._key_file)
                # CA is watched too; reload it if it changed.
                # NOTE: load_verify_locations ADDS to the trust store; removing a
                # rotated-out CA requires a process restart. Leaf-cert rotation is
                # unaffected by this limitation.
                if os.path.abspath(path) == self._ca_file:
                    ctx.load_verify_locations(self._ca_file)
                log.info("tls: cert reloaded in place for role=%s", self._role)
            except Exception as exc:
                # Best-effort: the validate step above gates torn writes; a *second* torn
                # write in the tiny window between validate and this load could still corrupt
                # the live context (next handshake fails) — practically unreachable with
                # atomic/monotonic rotation. OpenSSL has no atomic in-place cert+key swap.
                log.warning("tls: cert reload failed, keeping old context: %s", exc)

    def on_modified(self, event):
        self._reload(event.src_path)

    on_created = on_modified  # Handles atomic rename (copy / install)

    def on_moved(self, event):
        # Same-directory atomic rename (watchdog FileMovedEvent) is reported as a
        # move, not a modify. Reuse the reload logic on the destination path.
        self._reload(event.dest_path)


def peer_cn_allowed(peercert, allowed_cns) -> bool:
    """Return True iff peercert's subject commonName is in allowed_cns.

    TLS verifies the certificate chain, not the CN. Servers use this helper at
    the app layer to enforce that only specific peer CNs (e.g.
    ``client.example.internal``) are accepted.

    Args:
        peercert: Dict returned by ``ssl.SSLSocket.getpeercert()`` (or None).
        allowed_cns: Collection of acceptable commonName strings.

    Returns:
        bool: True if a non-empty subject CN is present and in ``allowed_cns``.
    """
    if not peercert:
        return False
    # A bare string makes ``value in allowed_cns`` a substring test, pinning bypass.
    if isinstance(allowed_cns, str):
        allowed_cns = {allowed_cns}
    subject = peercert.get("subject")
    if not subject:
        return False
    for rdn in subject:
        for key, value in rdn:
            if key == "commonName" and value in allowed_cns:
                return True
    return False


def _start_watcher(role: str, cert_file: str, key_file: str, ca_file: str) -> None:
    if not cert_file:
        return
    cert_dir = os.path.dirname(os.path.abspath(cert_file))
    handler = _CertReloadHandler(role, cert_file, key_file, ca_file)
    observer = Observer()
    observer.schedule(handler, cert_dir, recursive=False)
    observer.daemon = True
    observer.start()


def new_ssl_context(
    role: str = "mutual",
    *,
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
    ca_file: Optional[str] = None,
) -> ssl.SSLContext:
    """Return a module-level singleton ssl.SSLContext for the given role.

    Fail-closed: raises on missing env vars or invalid cert files.
    Starts a watchdog observer to rebuild context on cert file change.

    Args:
        role: One of "server", "client", or "mutual".
        cert_file: Path to the service certificate. Defaults to
            ``GATEWAY_TLS_CERT_FILE`` env var.
        key_file: Path to the private key. Defaults to
            ``GATEWAY_TLS_KEY_FILE`` env var.
        ca_file: Path to the CA bundle. Defaults to
            ``GATEWAY_TLS_CA_FILE`` env var.
    """
    # Resolve paths: explicit kwargs override env vars
    _cert = cert_file or os.environ.get("GATEWAY_TLS_CERT_FILE", "")
    _key = key_file or os.environ.get("GATEWAY_TLS_KEY_FILE", "")
    _ca = ca_file or os.environ.get("GATEWAY_TLS_CA_FILE", "")

    if not _cert or not _key or not _ca:
        raise KeyError(
            "tls: missing cert/key/ca path. "
            "Set GATEWAY_TLS_* env vars or pass explicit paths."
        )

    # Canonicalize paths for the cache key so reload handlers (which abspath)
    # always hit the same cached context even for relative/symlinked/"/./" paths.
    _cert = os.path.abspath(_cert)
    _key = os.path.abspath(_key)
    _ca = os.path.abspath(_ca)

    cache_key = f"{role}:{_cert}:{_key}:{_ca}"
    with _lock:
        if cache_key not in _contexts:
            ctx = _build_context(role, _cert, _key, _ca)
            _contexts[cache_key] = ctx
            _start_watcher(role, _cert, _key, _ca)
        return _contexts[cache_key]
