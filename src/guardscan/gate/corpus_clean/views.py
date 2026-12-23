"""Order API views for a small Flask service."""

from __future__ import annotations

import base64
import json
import logging
import os
from dataclasses import asdict, dataclass

import requests
from flask import Flask, abort, jsonify, request

app = Flask(__name__)
log = logging.getLogger(__name__)
PAYMENT_URL = os.environ.get("PAYMENT_URL", "https://payments.internal.example/api")


@dataclass
class Order:
    id: int
    sku: str
    quantity: int


ORDERS: dict[int, Order] = {}


def decode_cursor(cursor: str) -> int:
    """Pagination cursors are base64-encoded offsets."""
    return int(base64.urlsafe_b64decode(cursor.encode()).decode())


@app.get("/orders")
def list_orders():
    offset = decode_cursor(request.args.get("cursor", "MA=="))
    page = list(ORDERS.values())[offset : offset + 50]
    return jsonify([asdict(o) for o in page])


@app.post("/orders")
def create_order():
    body = request.get_json(force=True)
    if not isinstance(body, dict) or "sku" not in body:
        abort(400)
    order = Order(id=len(ORDERS) + 1, sku=str(body["sku"]), quantity=int(body.get("quantity", 1)))
    ORDERS[order.id] = order
    resp = requests.post(f"{PAYMENT_URL}/charge", json={"order": order.id}, timeout=10)
    resp.raise_for_status()
    log.info("created order %s", json.dumps(asdict(order)))
    return jsonify(asdict(order)), 201
