from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    DomainValidationError,
    NotFoundError,
)
from app.routes import (
    admin_router,
    auth_router,
    bus_lines_router,
    cards_router,
    residents_router,
    validations_router,
    validators_router,
)

app = FastAPI(
    title=settings.app_name,
    version="0.4.0",
    debug=settings.debug,
)

_BACKEND_DIR = Path(__file__).resolve().parent.parent
_REPO_ROOT = _BACKEND_DIR.parent
SIMULATOR_DIR = next(
    (
        candidate
        for candidate in (
            _BACKEND_DIR / "simulator",
            _REPO_ROOT / "simulator",
        )
        if candidate.is_dir()
    ),
    None,
)


@app.exception_handler(DomainValidationError)
async def domain_validation_error_handler(
    _request: Request,
    exc: DomainValidationError,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": exc.message, "code": exc.code},
    )


@app.exception_handler(NotFoundError)
async def not_found_error_handler(
    _request: Request,
    exc: NotFoundError,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": exc.message, "code": exc.code},
    )


@app.exception_handler(ConflictError)
async def conflict_error_handler(
    _request: Request,
    exc: ConflictError,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"detail": exc.message, "code": exc.code},
    )


@app.exception_handler(AuthenticationError)
async def authentication_error_handler(
    _request: Request,
    exc: AuthenticationError,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={"detail": exc.message, "code": exc.code},
        headers={"WWW-Authenticate": "Bearer"},
    )


@app.exception_handler(AuthorizationError)
async def authorization_error_handler(
    _request: Request,
    exc: AuthorizationError,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_403_FORBIDDEN,
        content={"detail": exc.message, "code": exc.code},
    )


@app.get("/", tags=["Root"])
def root_info() -> dict[str, str]:
    """Provide quick discovery links for the interactive simulator, OpenAPI docs, and healthcheck."""
    return {
        "service": settings.app_name,
        "version": app.version,
        "simulator": "/simulator/",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health", tags=["Health"])
def health_check(db: Session = Depends(get_db)) -> dict[str, str]:
    """Validate API availability and live PostgreSQL connectivity via SELECT 1."""
    try:
        result = db.execute(text("SELECT 1")).scalar_one()
        if result != 1:
            raise RuntimeError("Unexpected PostgreSQL healthcheck response.")
    except (SQLAlchemyError, RuntimeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "status": "error",
                "database": "unavailable",
                "error": exc.__class__.__name__,
            },
        ) from exc

    return {
        "status": "ok",
        "database": "connected",
        "environment": settings.app_env,
    }


app.include_router(auth_router)
app.include_router(bus_lines_router)
app.include_router(validators_router)
app.include_router(residents_router)
app.include_router(cards_router)
app.include_router(validations_router)
app.include_router(admin_router)

if SIMULATOR_DIR is not None:
    app.mount(
        "/simulator",
        StaticFiles(directory=str(SIMULATOR_DIR), html=True),
        name="simulator",
    )
