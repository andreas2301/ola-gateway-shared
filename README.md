# ola-gateway-shared

Small, dependency-light **mTLS peer-CN enforcement** helpers for FastAPI/uvicorn
sidecars.

TLS proves the *chain of trust*; it does not, by itself, restrict *which* client
certificate is acceptable. When you run a service behind mutual TLS and want to
accept requests only from a fixed set of client commonNames (CNs), you need an
application-layer allowlist that sees the verified peer certificate. Uvicorn does
not expose that certificate to the ASGI app by default. This library closes that
gap.

## What it provides

| API | Purpose |
| --- | --- |
| `new_ssl_context(role=...)` | Build an `ssl.SSLContext` (`server` / `client` / `mutual`), fail-closed, with in-place certificate hot-reload via `watchdog`. |
| `peer_cn_allowed(peercert, allowed_cns)` | Return `True` iff the peer certificate's subject CN is in `allowed_cns` (string inputs are coerced to a set to avoid substring bypass). |
| `PeerCertProtocol` | A uvicorn `H11Protocol` subclass that injects the transport (and therefore the verified peer cert) into the ASGI `scope`. |
| `resolve_caller_cn(peercert, allowed_cns)` | Return the caller CN, or raise `HTTPException` **401** (no cert) / **403** (CN not allowed). |
| `caller_cn_dependency(request)` | A FastAPI dependency wrapping `resolve_caller_cn`, reading `request.app.state.allowed_cns`. |

## Usage

```python
import uvicorn
from fastapi import Depends, FastAPI
from ola_gateway_shared import (
    PeerCertProtocol,
    caller_cn_dependency,
    new_ssl_context,
)

app = FastAPI()
app.state.allowed_cns = frozenset({"client.example.internal"})
app.state.caller_cn_dep = caller_cn_dependency


@app.get("/whoami")
def whoami(caller_cn: str = Depends(caller_cn_dependency)) -> dict:
    return {"caller_cn": caller_cn}


def run() -> None:
    # `uvicorn==0.49.0` is pinned: PeerCertProtocol depends on the private
    # H11Protocol `scope`-assignment internals and the `ssl_context_factory`
    # keyword. Re-verify on any uvicorn bump.
    assert uvicorn.__version__ == "0.49.0"
    ctx = new_ssl_context(
        role="server",
        cert_file="/certs/cert.pem",
        key_file="/certs/key.pem",
        ca_file="/certs/ca.pem",
    )
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8443,
        http=PeerCertProtocol,
        ssl_context_factory=lambda _config, _default_factory: ctx,
    )
```

Certificate paths may also be supplied via the `GATEWAY_TLS_CERT_FILE` /
`GATEWAY_TLS_KEY_FILE` / `GATEWAY_TLS_CA_FILE` environment variables when not
passed explicitly.

## Compatibility

`PeerCertProtocol` and the `ssl_context_factory` keyword ride uvicorn internals;
this library pins **`uvicorn==0.49.0`** and asserts the version at startup.
Re-verify the scope-injection and factory hooks before bumping.

## License

MIT — see [LICENSE](LICENSE).
