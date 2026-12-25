from flask import Blueprint

bp = Blueprint("auth", __name__, url_prefix="/auth")


@bp.route("/login", methods=["GET", "POST"])
def login():
    return ""


@bp.route("/signup")
def signup_page():
    return ""


@bp.post("/forgot-password")
def forgot():
    return ""


@bp.route("/users/<int:user_id>/invite", methods=("POST",))
def invite(user_id):
    return ""
