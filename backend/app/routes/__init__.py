from app.routes.admin import router as admin_router
from app.routes.auth import router as auth_router
from app.routes.bus_lines import router as bus_lines_router
from app.routes.cards import router as cards_router
from app.routes.residents import router as residents_router
from app.routes.validations import router as validations_router
from app.routes.validators import router as validators_router

__all__ = [
    "admin_router",
    "auth_router",
    "bus_lines_router",
    "cards_router",
    "residents_router",
    "validations_router",
    "validators_router",
]
