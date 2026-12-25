from fastapi import FastAPI

from app.routers import auth
from .routers.billing import router as billing_router

app = FastAPI()
app.include_router(auth.router, prefix="/api")
app.include_router(billing_router)


@app.post("/contact")
async def contact():
    return {}
