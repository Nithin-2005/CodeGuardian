"""HTTP routes. Request parameters flow into the db, services and utils layers."""
from flask import Flask, jsonify, request

from app.db import orders, users
from app.services import session
from app.utils import system

app = Flask(__name__)


@app.get("/users")
def search_users():
    return jsonify(users.find_user_by_name(request.args["name"]))


@app.get("/orders")
def search_orders():
    return jsonify(orders.list_orders(request.args.get("status", "open"), request.args.get("sort", "id")))


@app.get("/admin/ping")
def admin_ping():
    return jsonify({"rc": system.ping_host(request.args["host"])})


@app.get("/admin/dns")
def admin_dns():
    return system.lookup_domain(request.args["domain"])


@app.get("/me")
def me():
    data = session.load_session(request.cookies.get("session", ""))
    return jsonify(data)
