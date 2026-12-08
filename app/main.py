from fastapi import FastAPI
from app.config import settings
from app.routes.auth import router as auth_router

print(
    f"Loaded config -> APP_NAME={settings.APP_NAME!r}, "
    f"ENVIRONMENT={settings.ENVIRONMENT!r}, "
    f"ACCESS_TOKEN_EXPIRE_MINUTES={settings.ACCESS_TOKEN_EXPIRE_MINUTES}"
)

app = FastAPI(
    title = settings.APP_NAME,
    version = "0.1.0"
)

app.include_router(auth_router)

@app.get("/")
def read_root() -> dict[str, str]:
    return {"message": f"Welcome to {settings.APP_NAME}"}

@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "healthy"}