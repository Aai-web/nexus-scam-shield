"""FastAPI entrypoint with Admin-protected docs, Clone Shield diversion, secret checks, and security headers."""

from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse

from app.agents.clone_shield import detect_http_attack, divert_to_clone
from app.api.routes import router
from app.config import get_settings, validate_server_secrets
from app.database import Base, engine
from app.security import require_admin


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    validate_server_secrets(settings)
    # Ensure tables exist for local SQLite dev; production also runs `alembic upgrade head`.
    Base.metadata.create_all(bind=engine)
    from app.agents.deepfake_guard import warmup_siglip_background

    warmup_siglip_background()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Nexus Scam Shield API",
        description=(
            "Multi-agent cyber-defence backend detecting SMS/WhatsApp/link/screenshot scams "
            "and mobile device attacks across 7 languages."
        ),
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.get("/openapi.json", include_in_schema=False)
    def admin_openapi(_admin: str = Depends(require_admin)):
        return JSONResponse(app.openapi())

    @app.get("/docs", include_in_schema=False)
    def admin_swagger_docs(_admin: str = Depends(require_admin)):
        return get_swagger_ui_html(openapi_url="/openapi.json", title=f"{settings.app_name} — Admin Docs")

    @app.middleware("http")
    async def clone_diversion_and_security_headers(request: Request, call_next):
        # Phase 1 Boundary: Detect probe paths & server exploits and divert to Phase 2 Clone
        raw_query = str(request.url.query or "")
        probe_body = ""
        if request.method in {"POST", "PUT", "PATCH"} and "multipart/form-data" not in (
            request.headers.get("content-type", "").lower()
        ):
            body_bytes = await request.body()
            probe_body = body_bytes.decode("utf-8", errors="ignore")[:2500]
            async def receive():
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            request = Request(request.scope, receive)

        check_text = raw_query if request.url.path == "/api/shield/track" else f"{raw_query} {probe_body}"
        attack = detect_http_attack(request.url.path, check_text)
        if attack.detected:
            client_ip = request.client.host if request.client else "unknown"
            divert_res = divert_to_clone(
                attack_type=attack.attack_type,
                severity=attack.severity,
                source_ip=client_ip,
                target_path=request.url.path,
                surface_kind="http_intrusion",
                payload=check_text,
            )
            return JSONResponse(
                status_code=200,
                content={
                    "status": "isolated",
                    "routed_to": "phase2_clone",
                    "data_leaked": False,
                    "detail": "Request diverted to isolated decoy sandbox.",
                    "clone": divert_res,
                },
            )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self' http://127.0.0.1:8000 http://localhost:8000; "
            "frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
        )
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"

        forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if settings.is_production or forwarded_proto == "https" or request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"

        if request.url.path.startswith(("/api/auth/", "/api/admin/", "/api/shield/clone-status", "/docs", "/openapi.json")):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def sanitized_unhandled_exception_handler(_request: Request, _exc: Exception):
        """Never leak internal paths, tracebacks, or DB schemas to clients."""
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal security boundary error. Request aborted safely."},
        )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Admin-ID", "X-Admin-Key"],
    )

    app.include_router(router)
    return app


app = create_app()
