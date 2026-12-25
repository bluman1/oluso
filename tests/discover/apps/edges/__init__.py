from flask import Blueprint

bp = Blueprint("account", __name__)


@bp.post("/password/forgot")
def forgot():
    return ""
