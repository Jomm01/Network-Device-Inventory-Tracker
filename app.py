import os
import re
import secrets
import ipaddress
from functools import wraps

import psycopg2
from psycopg2 import errors
from psycopg2.extras import RealDictCursor
from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, redirect, url_for, jsonify,
    session, flash, abort, g,
)
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash, check_password_hash

load_dotenv()

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Render sets RENDER=true; only send the cookie over HTTPS there.
    SESSION_COOKIE_SECURE=bool(os.environ.get("RENDER")),
)

DEVICE_TYPES = ["Router", "Switch", "Access Point", "Server", "Other"]
TYPE_PLURALS = {
    "Router": "Routers",
    "Switch": "Switches",
    "Access Point": "Access Points",
    "Server": "Servers",
    "Other": "Others",
}
DEVICE_COLUMNS = "id, name, device_type, ip_address, location, created_at"

# Roles from least to most powerful. A role can do everything the roles before it can.
#   user       -> view devices
#   admin      -> + add and delete devices
#   superadmin -> + create accounts and change roles
ROLES = ["user", "admin", "superadmin"]
ROLE_LEVEL = {role: level for level, role in enumerate(ROLES, start=1)}

USERNAME_PATTERN = re.compile(r"^[a-z0-9._-]{3,50}$")
MIN_PASSWORD_LENGTH = 8


# ---------------------------------------------------------------- database

def get_connection():
    return psycopg2.connect(os.environ["DATABASE_URL"])


def db(sql, params=(), fetch="all"):
    """Run one SQL statement. fetch: "all" (list), "one" (row or None), or None."""
    conn = get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(sql, params or None)
            if fetch == "all":
                result = cur.fetchall()
            elif fetch == "one":
                result = cur.fetchone()
            else:
                result = None
        conn.commit()
        return result
    finally:
        conn.close()


def init_db():
    """Create the users table on startup if it doesn't exist yet."""
    db(
        """
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(20) NOT NULL DEFAULT 'user'
                CHECK (role IN ('user', 'admin', 'superadmin')),
            created_at TIMESTAMP DEFAULT NOW()
        );
        """,
        fetch=None,
    )


init_db()


# ---------------------------------------------------------------- devices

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


# CRUD: Create, Read (all / one), Update, Delete.
# Update and Delete return None when the device id doesn't exist.

def add_device(name, device_type, ip_address, location):
    return db(
        "INSERT INTO devices (name, device_type, ip_address, location) "
        f"VALUES (%s, %s, %s, %s) RETURNING {DEVICE_COLUMNS};",
        (name, device_type, ip_address, location),
        fetch="one",
    )


def get_devices(device_type=None):
    if device_type:
        return db(
            f"SELECT {DEVICE_COLUMNS} FROM devices WHERE device_type = %s ORDER BY id DESC;",
            (device_type,),
        )
    return db(f"SELECT {DEVICE_COLUMNS} FROM devices ORDER BY id DESC;")


def get_device(device_id):
    return db(f"SELECT {DEVICE_COLUMNS} FROM devices WHERE id = %s;", (device_id,), fetch="one")


def update_device(device_id, name, device_type, ip_address, location):
    return db(
        "UPDATE devices SET name = %s, device_type = %s, ip_address = %s, location = %s "
        f"WHERE id = %s RETURNING {DEVICE_COLUMNS};",
        (name, device_type, ip_address, location, device_id),
        fetch="one",
    )


def delete_device(device_id):
    return db(f"DELETE FROM devices WHERE id = %s RETURNING {DEVICE_COLUMNS};", (device_id,), fetch="one")


def selected_type(value):
    """Return value if it's a real device type (used for ?type= filters), else None."""
    return value if value in DEVICE_TYPES else None


def device_from_form(form):
    return tuple(form.get(key, "").strip() for key in ("name", "device_type", "ip_address", "location"))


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


def device_from_json():
    """Read a device from the JSON body. Returns (fields, error)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, "Request body must be valid JSON."
    fields = tuple(clean(data.get(key)) for key in ("name", "device_type", "ip_address", "location"))
    return fields, validate_device(*fields[:3])


# ---------------------------------------------------------------- users

def validate_new_user(username, password, role):
    """Return an error message, or None if the data is valid."""
    if not USERNAME_PATTERN.match(username):
        return "Username must be 3-50 characters: letters, numbers, dots, dashes or underscores."
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if role not in ROLES:
        return "Invalid role."
    return None


def create_user(username, password, role):
    return db(
        "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s) "
        "RETURNING id, username, role, created_at;",
        (username, generate_password_hash(password), role),
        fetch="one",
    )


def get_user_by_id(user_id):
    return db(
        "SELECT id, username, role, created_at FROM users WHERE id = %s;",
        (user_id,),
        fetch="one",
    )


def get_user_by_username(username):
    return db(
        "SELECT id, username, password_hash, role FROM users WHERE username = %s;",
        (username,),
        fetch="one",
    )


def get_users():
    return db("SELECT id, username, role, created_at FROM users ORDER BY id;")


def authenticate(username, password):
    """Return the user if the username and password match, otherwise None."""
    user = get_user_by_username(username.strip().lower())
    if user and check_password_hash(user["password_hash"], password):
        return user
    return None


def has_role(user, minimum):
    return user is not None and ROLE_LEVEL[user["role"]] >= ROLE_LEVEL[minimum]


# ---------------------------------------------------------------- request setup

@app.before_request
def load_logged_in_user():
    g.user = None
    if request.endpoint == "static":
        return
    user_id = session.get("user_id")
    if user_id is not None:
        g.user = get_user_by_id(user_id)
        if g.user is None:  # account was deleted
            session.clear()


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


@app.before_request
def check_csrf():
    """Web forms must carry the session's token, so other sites can't submit them."""
    if request.method == "POST" and not request.path.startswith("/api/"):
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, "Your session expired. Please go back, refresh the page and try again.")


@app.context_processor
def template_helpers():
    return {
        "current_user": g.get("user"),
        "has_role": has_role,
        "csrf_token": csrf_token,
    }


@app.errorhandler(HTTPException)
def handle_http_error(e):
    if request.path.startswith("/api/"):
        return jsonify({"error": e.description}), e.code
    return render_template("error.html", error=e), e.code


def role_required(minimum):
    """Web pages: send guests to the login page, and block roles that are too low."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login", next=request.path))
            if not has_role(g.user, minimum):
                abort(403, f"This page needs the {minimum.capitalize()} role or higher.")
            return view(*args, **kwargs)
        return wrapped
    return decorator


login_required = role_required("user")


def safe_next(target):
    """Only redirect to paths on this site after login."""
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("home")


# ---------------------------------------------------------------- auth pages

@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("home"))

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = authenticate(username, password)
        if user:
            session.clear()
            session["user_id"] = user["id"]
            return redirect(safe_next(request.args.get("next")))
        return render_template(
            "login.html", error="Incorrect username or password.", username=username
        ), 401

    return render_template("login.html", error=None, username="")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- device pages

@app.context_processor
def device_helpers():
    return {"device_types": DEVICE_TYPES, "type_plurals": TYPE_PLURALS}


def render_home(error=None, form=None, status=200):
    all_devices = get_devices()
    active_type = selected_type(request.args.get("type"))
    shown = [d for d in all_devices if d["device_type"] == active_type] if active_type else all_devices
    return render_template(
        "index.html",
        all_devices=all_devices,
        devices=shown,
        active_type=active_type,
        error=error,
        form=form or {},
    ), status


@app.route("/")
@login_required
def home():
    return render_home()


@app.route("/add", methods=["POST"])
@role_required("admin")
def add():
    name, device_type, ip_address, location = device_from_form(request.form)
    error = validate_device(name, device_type, ip_address)
    if error:
        return render_home(error=error, form=request.form, status=400)

    add_device(name, device_type, ip_address, location)
    flash(f"Added {name}.", "success")
    return redirect(url_for("home"))


@app.route("/devices/<int:device_id>/edit", methods=["GET", "POST"])
@role_required("admin")
def edit(device_id):
    device = get_device(device_id)
    if device is None:
        abort(404, "That device doesn't exist.")
    back_type = selected_type(request.values.get("type"))

    if request.method == "POST":
        name, device_type, ip_address, location = device_from_form(request.form)
        error = validate_device(name, device_type, ip_address)
        if error:
            return render_template(
                "edit.html", device=device, form=request.form, error=error, back_type=back_type
            ), 400
        update_device(device_id, name, device_type, ip_address, location)
        flash(f"Updated {name}.", "success")
        return redirect(url_for("home", type=back_type))

    return render_template("edit.html", device=device, form=device, error=None, back_type=back_type)


@app.route("/devices/<int:device_id>/delete", methods=["POST"])
@role_required("admin")
def delete(device_id):
    deleted = delete_device(device_id)
    if deleted is None:
        abort(404, "That device doesn't exist.")
    flash(f"Deleted {deleted['name']}.", "success")
    return redirect(url_for("home", type=selected_type(request.form.get("type"))))


# ---------------------------------------------------------------- user management

def render_users(error=None, form=None, status=200):
    return render_template(
        "users.html", users=get_users(), roles=ROLES, error=error, form=form or {}
    ), status


@app.route("/users")
@role_required("superadmin")
def users():
    return render_users()


@app.route("/users/add", methods=["POST"])
@role_required("superadmin")
def users_add():
    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    role = request.form.get("role", "").strip()

    error = validate_new_user(username, password, role)
    if error:
        return render_users(error=error, form=request.form, status=400)

    try:
        create_user(username, password, role)
    except errors.UniqueViolation:
        return render_users(
            error=f"The username '{username}' is already taken.", form=request.form, status=400
        )

    flash(f"Created {role} account '{username}'.", "success")
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/role", methods=["POST"])
@role_required("superadmin")
def users_role(user_id):
    role = request.form.get("role", "").strip()
    if role not in ROLES:
        abort(400, "Invalid role.")
    if user_id == g.user["id"]:
        flash("You can't change your own role.", "error")
        return redirect(url_for("users"))

    updated = db(
        "UPDATE users SET role = %s WHERE id = %s RETURNING username;",
        (role, user_id),
        fetch="one",
    )
    if updated is None:
        abort(404, "That account doesn't exist.")
    flash(f"'{updated['username']}' is now {role}.", "success")
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/delete", methods=["POST"])
@role_required("superadmin")
def users_delete(user_id):
    if user_id == g.user["id"]:
        flash("You can't delete your own account.", "error")
        return redirect(url_for("users"))

    deleted = db(
        "DELETE FROM users WHERE id = %s RETURNING username;", (user_id,), fetch="one"
    )
    if deleted is None:
        abort(404, "That account doesn't exist.")
    flash(f"Deleted account '{deleted['username']}'.", "success")
    return redirect(url_for("users"))


# ---------------------------------------------------------------- JSON API

def api_role_required(minimum):
    """API: accept a logged-in browser session or HTTP Basic Auth (e.g. from Postman)."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = g.user
            auth = request.authorization
            if user is None and auth and auth.type == "basic":
                user = authenticate(auth.username or "", auth.password or "")

            if user is None:
                response = jsonify({"error": "Authentication required. Send a valid username and password."})
                response.status_code = 401
                response.headers["WWW-Authenticate"] = 'Basic realm="NetTrack API"'
                return response
            if not has_role(user, minimum):
                return jsonify({"error": f"Forbidden. This action needs the {minimum} role or higher."}), 403

            g.api_user = user
            return view(*args, **kwargs)
        return wrapped
    return decorator


#   GET    /api/devices          list (optional ?type=Router)   user+   200 / 400
#   POST   /api/devices          create                         admin+  201 / 400
#   GET    /api/devices/<id>     read one                       user+   200 / 404
#   PUT    /api/devices/<id>     update (all fields)            admin+  200 / 400 / 404
#   DELETE /api/devices/<id>     delete                         admin+  200 / 404
# Missing or wrong login -> 401, role too low -> 403.

def device_not_found():
    return jsonify({"error": "Device not found."}), 404


@app.route("/api/devices", methods=["GET"])
@api_role_required("user")
def api_get_devices():
    device_type = request.args.get("type")
    if device_type is not None and device_type not in DEVICE_TYPES:
        return jsonify({"error": f"Unknown device type. Use one of: {', '.join(DEVICE_TYPES)}."}), 400
    devices = [device_to_dict(d) for d in get_devices(device_type)]
    return jsonify(devices), 200


@app.route("/api/devices", methods=["POST"])
@api_role_required("admin")
def api_add_device():
    fields, error = device_from_json()
    if error:
        return jsonify({"error": error}), 400
    row = add_device(*fields)
    return jsonify(device_to_dict(row)), 201


@app.route("/api/devices/<int:device_id>", methods=["GET"])
@api_role_required("user")
def api_get_device(device_id):
    device = get_device(device_id)
    if device is None:
        return device_not_found()
    return jsonify(device_to_dict(device)), 200


@app.route("/api/devices/<int:device_id>", methods=["PUT"])
@api_role_required("admin")
def api_update_device(device_id):
    if get_device(device_id) is None:
        return device_not_found()
    fields, error = device_from_json()
    if error:
        return jsonify({"error": error}), 400
    row = update_device(device_id, *fields)
    if row is None:  # deleted in the meantime
        return device_not_found()
    return jsonify(device_to_dict(row)), 200


@app.route("/api/devices/<int:device_id>", methods=["DELETE"])
@api_role_required("admin")
def api_delete_device(device_id):
    row = delete_device(device_id)
    if row is None:
        return device_not_found()
    return jsonify({"message": "Device deleted.", "device": device_to_dict(row)}), 200


if __name__ == "__main__":
    app.run(debug=True)
