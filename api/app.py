"""Intentionally vulnerable education-only REST API.

RUN ONLY on loopback using the supplied docker-compose file.
LAB_MODE=vulnerable intentionally disables multiple fundamental security controls.
LAB_MODE=fixed enables representative mitigations for validation.
"""
import os
import sqlite3
import html
from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import Flask, Response, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
MODE = os.getenv("LAB_MODE", "vulnerable").lower()
if MODE not in {"vulnerable", "fixed"}:
    raise ValueError("LAB_MODE must be 'vulnerable' or 'fixed'")
VULNERABLE = MODE == "vulnerable"
SECRET = os.getenv("DEMO_JWT_SECRET", "local-training-only-secret")
DATABASE = "/tmp/auditlab.sqlite3"


def connect():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db


def initialize():
    with closing(connect()) as db:
        db.executescript("""
          CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT,
            email TEXT, role TEXT);
          CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY, name TEXT, price REAL);
          CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, body TEXT);
        """)
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            for user_id, username, password, role in [
                (1, "alice", "AlicePass123!", "user"),
                (2, "bob", "BobPass123!", "user"),
                (3, "admin", "AdminPass123!", "admin"),
            ]:
                db.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?)", (
                    user_id, username, generate_password_hash(password),
                    f"{username}@example.test", role
                ))
            db.executemany("INSERT INTO products VALUES (?, ?, ?)", [
                (1, "Laptop", 899.00), (2, "Keyboard", 49.00),
                (3, "Mouse", 25.00), (4, "Monitor", 199.00),
            ])
        db.commit()


def auth_claims():
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    try:
        if VULNERABLE:
            # VULNERABILITY: forgery/expiry accepted; NEVER do this in real apps.
            return jwt.decode(token, options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_aud": False,
            })
        return jwt.decode(token, SECRET, algorithms=["HS256"], options={
            "require": ["sub", "role", "exp"]
        })
    except (jwt.PyJWTError, ValueError):
        return None


def must_auth(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        claims = auth_claims()
        if claims is None:
            return jsonify(error="Authentication required or token invalid"), 401
        return fn(claims, *args, **kwargs)
    return wrapped


@app.get("/")
def root():
    return Response("""<!doctype html><html><body>
      <h1>Training API Lab</h1><p>This container is intentionally insecure in vulnerable mode.</p>
      <p><a href='/api'>API inventory</a> · <a href='/comments'>Comments page</a></p>
      <p>Use only on an isolated local machine.</p>
      </body></html>""", mimetype="text/html")


@app.get("/api")
def inventory():
    return jsonify(endpoints=[
        "GET /api/health", "POST /api/login", "GET /api/me",
        "GET /api/profiles/<id>", "GET /api/products?q=",
        "POST /api/comments", "GET /api/comments",
        "GET /comments", "GET /api/admin/stats"
    ], lab_mode=MODE)


@app.get("/api/health")
def health():
    return jsonify(status="ok", lab_mode=MODE)


@app.post("/api/login")
def login():
    body = request.get_json(silent=True) or {}
    username, password = body.get("username"), body.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error="Provide username and password"), 400
    with closing(connect()) as db:
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify(error="Invalid credentials"), 401
    claims = {
        "sub": str(user["id"]),
        "role": user["role"],
        "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
    }
    token = jwt.encode(claims, SECRET, algorithm="HS256")
    return jsonify(access_token=token, token_type="Bearer", expires_in=900)


@app.get("/api/me")
@must_auth
def me(claims):
    return jsonify(identity=claims.get("sub"), role=claims.get("role"))


@app.get("/api/profiles/<int:user_id>")
@must_auth
def profile(claims, user_id):
    if not VULNERABLE and claims.get("role") != "admin" and claims.get("sub") != str(user_id):
        return jsonify(error="Forbidden: not your object"), 403
    with closing(connect()) as db:
        person = db.execute("SELECT id, username, email, role FROM users WHERE id=?", (user_id,)).fetchone()
    if person is None:
        return jsonify(error="Not found"), 404
    return jsonify(dict(person))


@app.get("/api/admin/stats")
@must_auth
def stats(claims):
    if not VULNERABLE and claims.get("role") != "admin":
        return jsonify(error="Forbidden: admin required"), 403
    with closing(connect()) as db:
        count_users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        count_comments = db.execute("SELECT COUNT(*) FROM comments").fetchone()[0]
    return jsonify(users=count_users, comments=count_comments, classification="internal")


@app.get("/api/products")
def products():
    query = request.args.get("q", "")
    with closing(connect()) as db:
        try:
            if VULNERABLE:
                # VULNERABILITY: concatenating untrusted SQL input.
                sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{query}%'"
                records = db.execute(sql).fetchall()
            else:
                records = db.execute(
                    "SELECT id, name, price FROM products WHERE name LIKE ?",
                    (f"%{query}%",)
                ).fetchall()
        except sqlite3.Error:
            return jsonify(error="Invalid query"), 400
    return jsonify(results=[dict(record) for record in records], count=len(records))


@app.post("/api/comments")
@must_auth
def create_comment(claims):
    body = request.get_json(silent=True) or {}
    message = body.get("body")
    if not isinstance(message, str) or not 0 < len(message) <= 500:
        return jsonify(error="body must be 1..500 characters"), 400
    with closing(connect()) as db:
        cursor = db.execute(
            "INSERT INTO comments (user_id, body) VALUES (?, ?)",
            (int(claims.get("sub", 0)), message)
        )
        db.commit()
        comment_id = cursor.lastrowid
    return jsonify(id=comment_id, body=message), 201


@app.get("/api/comments")
def comments_api():
    with closing(connect()) as db:
        rows = db.execute("SELECT id, user_id, body FROM comments ORDER BY id").fetchall()
    return jsonify(results=[dict(row) for row in rows])


@app.get("/comments")
def comments_page():
    with closing(connect()) as db:
        rows = db.execute("SELECT body FROM comments ORDER BY id").fetchall()
    html_comments = "".join(
        f"<li>{row['body'] if VULNERABLE else html.escape(row['body'])}</li>"
        for row in rows
    )
    body = ("<!doctype html><html><head><title>Comments</title></head><body>"
            "<h1>Training comments</h1><ul>" + html_comments + "</ul></body></html>")
    return Response(body, mimetype="text/html")


if __name__ == "__main__":
    initialize()
    app.run(host="0.0.0.0", port=5000, debug=False)
