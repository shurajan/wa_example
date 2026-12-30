import secrets
import time
from base64 import urlsafe_b64encode
from hashlib import sha256

from flask import Flask, request, send_file
from webauthn import verify_registration_response, verify_authentication_response
from webauthn.helpers.exceptions import WebAuthnException

ORIGIN = "http://localhost:8000"
users = {}


def challenge(nonce, message):
    return sha256(nonce + message.encode()).digest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def api(path, data):
    name = data["name"].strip()
    if path == "/user":
        require(name and name not in users, "Имя пустое или уже занято")
        users[name] = {"id": secrets.token_hex(16)}
        return {"id": users[name]["id"]}

    user = users[name]
    if path == "/begin":
        registering = "key" not in user
        nonce = secrets.token_bytes(32)
        user["pending"] = (nonce, time.monotonic() + 90, registering)
        digest = challenge(nonce, "" if registering else data["message"])
        return {"challenge": urlsafe_b64encode(digest).decode().rstrip("=")}

    require(path in ("/register", "/verify"), "Неизвестный запрос")
    nonce, deadline, registering = user.pop("pending")
    require(time.monotonic() < deadline, "Время запроса истекло")
    require(registering == (path == "/register"), "Неверная операция")
    checks = dict(
        credential=data["credential"],
        expected_challenge=challenge(nonce, "" if registering else data["message"]),
        expected_rp_id="localhost", expected_origin=ORIGIN, require_user_verification=True,
    )
    if registering:
        result = verify_registration_response(**checks)
        user.update(key=result.credential_public_key, credential=result.credential_id,
                    count=result.sign_count)
        return {"result": "Ключ зарегистрирован"}

    result = verify_authentication_response(
        **checks, credential_public_key=user["key"], credential_current_sign_count=user["count"]
    )
    require(result.credential_id == user["credential"], "Неизвестный ключ")
    user["count"] = result.new_sign_count
    return {"result": "Подпись верна. Сообщение принято"}


app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 65536


@app.get("/")
def index():
    return send_file("index.html")


@app.get("/app.js")
def bundle():
    return send_file("dist/app.js")


@app.post("/<action>")
def handle(action):
    try:
        require(request.origin == ORIGIN, "Откройте " + ORIGIN)
        return api("/" + action, request.get_json())
    except WebAuthnException as error:
        return {"error": f"Отказ — {error}"}, 400
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        return {"error": str(error) if isinstance(error, ValueError) else "Неверный запрос"}, 400


if __name__ == "__main__":
    app.run(port=8000, threaded=False)
