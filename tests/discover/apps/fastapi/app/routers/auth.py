from fastapi import APIRouter

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login")
async def login():
    return {}


@router.post("/register")
async def register():
    return {}


@router.post("/password-reset")
async def reset():
    return {}


@router.get("/me")
async def me():
    return {}
