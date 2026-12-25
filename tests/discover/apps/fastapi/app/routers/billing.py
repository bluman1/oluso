from fastapi import APIRouter

router = APIRouter(prefix="/billing")


@router.post("/checkout")
async def checkout():
    return {}


@router.post("/webhook")
async def webhook():
    return {}


@router.api_route("/export", methods=["GET", "POST"])
async def export():
    return {}


@router.get("/files/{file_path:path}")
async def files(file_path: str):
    return {}
