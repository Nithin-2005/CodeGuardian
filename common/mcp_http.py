"""Expose an MCPServer over Streamable HTTP with a /health endpoint for containers."""
from __future__ import annotations

from starlette.requests import Request
from starlette.responses import JSONResponse


def build_http_app(server, name: str):
    try:
        from mcp.server.transport_security import TransportSecuritySettings

        # Ingress is internal-only in Azure Container Apps; host checks are done by the platform.
        security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
        app = server.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0",
                                         transport_security=security)
    except Exception:  # pragma: no cover - older/newer SDK signature
        app = server.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")

    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": name})

    app.add_route("/health", health, methods=["GET"])
    from . import metrics

    metrics.install(app, name)
    from . import tracing

    tracing.install(app, name)
    return app
