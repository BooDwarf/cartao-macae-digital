from fastapi import Depends, FastAPI, HTTPException, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db

app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    debug=settings.debug,
)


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
