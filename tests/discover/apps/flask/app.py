from flask import Flask

from auth import bp as auth_bp

app = Flask(__name__)
app.register_blueprint(auth_bp, url_prefix="/account")


@app.route("/comments", methods=["POST"])
def comments():
    return ""


@app.route("/login")
def login_page():
    return ""
