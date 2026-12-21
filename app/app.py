"""
Deliberately vulnerable backend for waf-edge-defense-lab.

!!! LAB USE ONLY !!!
This app is insecure on purpose (SQL injection and reflected XSS) so that the
WAF in front of it has something to protect. Never deploy it on a real network.
"""
import sqlite3

from flask import Flask, request

app = Flask(__name__)


def make_db():
    """Tiny in-memory database, rebuilt for every request."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (username TEXT, password TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?)",
        [("admin", "S3cret!"), ("alice", "wonderland")],
    )
    return conn


@app.get("/")
def index():
    return "Lab backend is up. Try GET /search?q=hello, POST /login or POST /comment."


@app.get("/search")
def search():
    q = request.args.get("q", "")
    # VULNERABLE: user input is reflected without escaping (reflected XSS)
    return f"<h1>Results for: {q}</h1>"


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # VULNERABLE: the SQL query is built by string concatenation (SQL injection)
    query = (
        "SELECT username FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )
    try:
        row = make_db().execute(query).fetchone()
    except sqlite3.Error as exc:
        return f"Database error: {exc}", 500
    if row:
        return f"Welcome, {row[0]}!"
    return "Invalid credentials."


@app.post("/comment")
def comment():
    text = request.form.get("comment", "")
    # VULNERABLE: the comment is echoed back without escaping (XSS)
    return f"<p>Thanks! Your comment: {text}</p>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
