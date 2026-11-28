"""Account views: redirects, outgoing calls, Mongo lookups and templates done safely."""

from __future__ import annotations

import requests
from flask import Flask, abort, redirect, render_template_string, request, url_for
from jinja2.sandbox import SandboxedEnvironment
from pydantic import BaseModel
from pymongo import MongoClient
from urllib.parse import urlparse

app = Flask(__name__)
db = MongoClient()["shop"]
GITHUB_API = "https://api.github.com"
ALLOWED_HOSTS = {"hooks.example.com", "status.example.com"}
WELCOME = "<h1>Welcome {{ name }}</h1>"
sandbox = SandboxedEnvironment()


class ProfileUpdate(BaseModel):
    name: str
    bio: str = ""


@app.get("/login/done")
def login_done():
    target = request.args.get("next", "/")
    if not target.startswith("/") or target.startswith("//"):
        target = url_for("home")
    return redirect(target)


@app.get("/users/<int:user_id>/repos")
def repos(user_id: int):
    login = request.args["login"]
    resp = requests.get(f"{GITHUB_API}/users/{login}/repos", timeout=5)
    return resp.json()


@app.post("/hooks/test")
def test_hook():
    url = request.json["url"]
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        abort(400)
    return {"status": requests.post(url, json={"ping": True}, timeout=5).status_code}


@app.get("/orders")
def orders():
    status = str(request.args.get("status", "open"))
    limit = int(request.json.get("limit", 20)) if request.is_json else 20
    found = db.orders.find({"status": status, "total": {"$gt": int(request.args.get("min", 0))}})
    return {"orders": list(found.limit(limit))}


@app.post("/login")
def login():
    email = str(request.json["email"])
    user = db.users.find_one({"email": email, "active": True})
    return {"ok": user is not None}


@app.patch("/profile/<int:user_id>")
def update_profile(user_id: int):
    data = ProfileUpdate.model_validate(request.get_json())
    db.users.update_one({"_id": user_id}, {"$set": {"name": data.name, "bio": data.bio}})
    return {"ok": True}


@app.get("/welcome")
def welcome():
    return render_template_string(WELCOME, name=request.args.get("name", "guest"))


def render_snippet(source: str, context: dict[str, object]) -> str:
    return sandbox.from_string(source).render(context)
