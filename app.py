import os
import ipaddress

import psycopg2
from psycopg2.extras import RealDictCursor
from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, jsonify

load_dotenv()

app = Flask(__name__)

DEVICE_TYPES = ["Router", "Switch", "Access Point", "Server", "Other"]


def get_connection():
    return psycopg2.connect(os.environ["DATABASE_URL"])


def validate_device(name, device_type, ip_address):
    """Return an error message, or None if the data is valid."""
    if not name or not device_type or not ip_address:
        return "Name, device type, and IP address are required."
    if device_type not in DEVICE_TYPES:
        return "Invalid device type."
    try:
        ipaddress.ip_address(ip_address)
    except ValueError:
        return "IP address is not valid."
    return None


def get_devices():
    conn = get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT id, name, device_type, ip_address, location, created_at "
                "FROM devices ORDER BY id DESC;"
            )
            return cur.fetchall()
    finally:
        conn.close()


def add_device(name, device_type, ip_address, location):
    conn = get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "INSERT INTO devices (name, device_type, ip_address, location) "
                "VALUES (%s, %s, %s, %s) "
                "RETURNING id, name, device_type, ip_address, location, created_at;",
                (name, device_type, ip_address, location),
            )
            row = cur.fetchone()
        conn.commit()
        return row
    finally:
        conn.close()


@app.route("/")
def home():
    return render_template(
        "index.html",
        devices=get_devices(),
        device_types=DEVICE_TYPES,
        error=None,
        form={},
    )


@app.route("/add", methods=["POST"])
def add():
    name = request.form.get("name", "").strip()
    device_type = request.form.get("device_type", "").strip()
    ip_address = request.form.get("ip_address", "").strip()
    location = request.form.get("location", "").strip()

    error = validate_device(name, device_type, ip_address)
    if error:
        return render_template(
            "index.html",
            devices=get_devices(),
            device_types=DEVICE_TYPES,
            error=error,
            form=request.form,
        ), 400

    add_device(name, device_type, ip_address, location)
    return redirect(url_for("home"))


def device_to_dict(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "device_type": row["device_type"],
        "ip_address": row["ip_address"],
        "location": row["location"],
        "created_at": row["created_at"].isoformat(),
    }


def clean(value):
    """Return a stripped string, or an empty string if value isn't text."""
    return value.strip() if isinstance(value, str) else ""


@app.route("/api/devices", methods=["GET"])
def api_get_devices():
    devices = [device_to_dict(d) for d in get_devices()]
    return jsonify(devices), 200


@app.route("/api/devices", methods=["POST"])
def api_add_device():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be valid JSON."}), 400

    name = clean(data.get("name"))
    device_type = clean(data.get("device_type"))
    ip_address = clean(data.get("ip_address"))
    location = clean(data.get("location"))

    error = validate_device(name, device_type, ip_address)
    if error:
        return jsonify({"error": error}), 400

    row = add_device(name, device_type, ip_address, location)
    return jsonify(device_to_dict(row)), 201


if __name__ == "__main__":
    app.run(debug=True)
