
from flask import Flask, request, jsonify
import bcrypt
import jwt
import datetime
from functools import wraps
import os

app = Flask(__name__)

SECRET_KEY = os.environ.get(
    "SECRET_KEY",
    "my_super_secure_authentication_secret_key_2026!"
)

users = {}

@app.route("/")
def home():
    return jsonify({"message": "Authentication API is running!"})

@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"message": "Username and password required"}), 400

    if username in users:
        return jsonify({"message": "User already exists"}), 409

    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    users[username] = hashed

    return jsonify({"message": "Registration successful!"}), 201

@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = data.get("username")
    password = data.get("password")

    if username not in users:
        return jsonify({"message": "Invalid username or password"}), 401

    if not bcrypt.checkpw(password.encode(), users[username]):
        return jsonify({"message": "Invalid username or password"}), 401

    token = jwt.encode({
        "username": username,
        "exp": datetime.datetime.now(datetime.timezone.utc)
        + datetime.timedelta(hours=1)
    }, SECRET_KEY, algorithm="HS256")

    return jsonify({
        "message": "Login successful!",
        "token": token
    }), 200

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("Authorization")

        if not token or not token.startswith("Bearer "):
            return jsonify({"message": "Token missing"}), 401

        try:
            token = token.split(" ", 1)[1]
            data = jwt.decode(
                token, SECRET_KEY, algorithms=["HS256"]
            )
            request.username = data["username"]
        except jwt.InvalidTokenError:
            return jsonify({"message": "Invalid or expired token"}), 401

        return f(*args, **kwargs)

    return decorated

@app.route("/api/profile", methods=["GET"])
@token_required
def profile():
    return jsonify({
        "message": "Welcome! You accessed a protected route.",
        "username": request.username
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
