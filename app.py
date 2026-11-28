import hmac
import io
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from PIL import Image, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash


ALLOWED_OBSERVATIONS = {
    "Floating litter",
    "Algae or surface growth",
    "Oil sheen",
    "Unusual water color",
    "Other concern",
}
REPORT_STATUSES = {"New", "Reviewing", "Resolved"}
MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_IMAGE_PIXELS = 32_000_000
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

app = Flask(__name__, instance_relative_config=True)
app.config.update(
    SECRET_KEY=os.environ.get("AQUAWATCH_SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=MAX_IMAGE_BYTES + 128 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("AQUAWATCH_HTTPS", "").lower() == "true",
    DATABASE=os.environ.get(
        "AQUAWATCH_DATABASE", str(Path(app.instance_path) / "aquawatch.sqlite3")
    ),
    UPLOAD_FOLDER=str(Path(app.instance_path) / "uploads"),
)
Path(app.instance_path).mkdir(parents=True, exist_ok=True)
Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    database = g.pop("db", None)
    if database is not None:
        database.close()


def initialize_database():
    database = sqlite3.connect(app.config["DATABASE"])
    database.execute("PRAGMA foreign_keys = ON")
    database.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
            active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            location TEXT NOT NULL,
            observation TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            image_filename TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'New'
                CHECK (status IN ('New', 'Reviewing', 'Resolved')),
            admin_note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS reports_user_created
            ON reports(user_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS reports_status_created
            ON reports(status, created_at DESC);
        """
    )
    database.commit()
    database.close()


initialize_database()


@app.before_request
def load_user_and_check_csrf():
    user_id = session.get("user_id")
    g.user = None
    if user_id is not None:
        g.user = get_db().execute(
            "SELECT id, name, email, role, active FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if g.user is None or not g.user["active"]:
            session.clear()
            g.user = None

    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        submitted = request.form.get("_csrf_token") or request.headers.get(
            "X-CSRF-Token", ""
        )
        expected = session.get("_csrf_token", "")
        if not expected or not hmac.compare_digest(expected, submitted):
            abort(400, description="Your session token expired. Refresh and try again.")


@app.context_processor
def inject_template_helpers():
    def csrf_token():
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_urlsafe(32)
        return session["_csrf_token"]

    return {
        "csrf_token": csrf_token,
        "current_user": getattr(g, "user", None),
        "current_year": datetime.now().year,
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("index"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def process_image(upload):
    if upload is None or not upload.filename:
        raise ValueError("Choose a lake or water image to upload.")
    raw = upload.read(MAX_IMAGE_BYTES + 1)
    if len(raw) > MAX_IMAGE_BYTES:
        raise ValueError("Images must be 8 MB or smaller.")
    try:
        with Image.open(io.BytesIO(raw)) as image:
            if image.format not in {"JPEG", "PNG", "WEBP"}:
                raise ValueError("Use a JPG, PNG, or WebP image.")
            if image.width * image.height > MAX_IMAGE_PIXELS:
                raise ValueError("This image is too large to process.")
            image.verify()
        with Image.open(io.BytesIO(raw)) as image:
            image.thumbnail((2000, 2000), Image.Resampling.LANCZOS)
            safe_image = image.convert("RGB")
            output = io.BytesIO()
            safe_image.save(output, format="JPEG", quality=88, optimize=True)
            return output.getvalue()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as error:
        raise ValueError("That file could not be read as a valid image.") from error


def get_report(report_id):
    return get_db().execute(
        """
        SELECT reports.*, users.name AS reporter_name, users.email AS reporter_email
        FROM reports JOIN users ON users.id = reports.user_id
        WHERE reports.id = ?
        """,
        (report_id,),
    ).fetchone()


@app.route("/", methods=["GET", "POST"])
def index():
    if g.user:
        return redirect(url_for("admin_dashboard" if g.user["role"] == "admin" else "dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        if user and user["active"] and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            return redirect(
                url_for("admin_dashboard" if user["role"] == "admin" else "dashboard")
            )
        flash("Email or password is incorrect.", "error")
    return render_template("index.html", page="login")


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(name) < 2 or len(name) > 80:
            flash("Enter a name between 2 and 80 characters.", "error")
        elif not EMAIL_RE.fullmatch(email) or len(email) > 254:
            flash("Enter a valid email address.", "error")
        elif len(password) < 10:
            flash("Choose a password with at least 10 characters.", "error")
        else:
            try:
                database = get_db()
                database.execute(
                    """
                    INSERT INTO users (name, email, password_hash, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (name, email, generate_password_hash(password), now_utc()),
                )
                database.commit()
                user = database.execute(
                    "SELECT id FROM users WHERE email = ?", (email,)
                ).fetchone()
                session.clear()
                session["user_id"] = user["id"]
                flash("Your account is ready. Add your first water report below.", "success")
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                flash("An account with that email already exists.", "error")
    return render_template("index.html", page="register")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("index"))


@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    if g.user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    if request.method == "POST":
        location = request.form.get("location", "").strip()
        observation = request.form.get("observation", "").strip()
        notes = request.form.get("notes", "").strip()
        if not 2 <= len(location) <= 120:
            flash("Enter a location between 2 and 120 characters.", "error")
        elif observation not in ALLOWED_OBSERVATIONS:
            flash("Choose one of the listed water observations.", "error")
        elif len(notes) > 1000:
            flash("Keep additional notes under 1,000 characters.", "error")
        else:
            try:
                image_data = process_image(request.files.get("image"))
            except ValueError as error:
                flash(str(error), "error")
            else:
                filename = f"{uuid.uuid4().hex}.jpg"
                image_path = Path(app.config["UPLOAD_FOLDER"]) / filename
                image_path.write_bytes(image_data)
                try:
                    database = get_db()
                    database.execute(
                        """
                        INSERT INTO reports
                            (user_id, location, observation, notes, image_filename, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (g.user["id"], location, observation, notes, filename, now_utc()),
                    )
                    database.commit()
                except sqlite3.Error:
                    image_path.unlink(missing_ok=True)
                    raise
                flash("Your water report has been submitted for review.", "success")
                return redirect(url_for("dashboard"))
    reports = get_db().execute(
        "SELECT * FROM reports WHERE user_id = ? ORDER BY created_at DESC",
        (g.user["id"],),
    ).fetchall()
    return render_template("index.html", page="dashboard", reports=reports)


@app.route("/admin")
@admin_required
def admin_dashboard():
    database = get_db()
    reports = database.execute(
        """
        SELECT reports.*, users.name AS reporter_name, users.email AS reporter_email
        FROM reports JOIN users ON users.id = reports.user_id
        ORDER BY CASE reports.status WHEN 'New' THEN 0 WHEN 'Reviewing' THEN 1 ELSE 2 END,
                 reports.created_at DESC
        """
    ).fetchall()
    users = database.execute(
        """
        SELECT users.id, users.name, users.email, users.active, users.created_at,
               COUNT(reports.id) AS report_count
        FROM users LEFT JOIN reports ON reports.user_id = users.id
        WHERE users.role = 'user'
        GROUP BY users.id
        ORDER BY users.created_at DESC
        """
    ).fetchall()
    stats = {
        "reports": len(reports),
        "new": sum(report["status"] == "New" for report in reports),
        "users": len(users),
    }
    return render_template(
        "index.html", page="admin", reports=reports, users=users, stats=stats
    )


@app.post("/admin/reports/<int:report_id>/review")
@admin_required
def review_report(report_id):
    report = get_report(report_id)
    if report is None:
        abort(404)
    status = request.form.get("status", "")
    admin_note = request.form.get("admin_note", "").strip()
    if status not in REPORT_STATUSES or len(admin_note) > 1000:
        flash("Choose a valid status and keep the review note under 1,000 characters.", "error")
    else:
        database = get_db()
        database.execute(
            "UPDATE reports SET status = ?, admin_note = ? WHERE id = ?",
            (status, admin_note, report_id),
        )
        database.commit()
        flash(f"Report #{report_id} has been updated.", "success")
    return redirect(url_for("admin_dashboard") + "#reports")


@app.post("/admin/reports/<int:report_id>/delete")
@admin_required
def delete_report(report_id):
    report = get_report(report_id)
    if report is None:
        abort(404)
    database = get_db()
    database.execute("DELETE FROM reports WHERE id = ?", (report_id,))
    database.commit()
    (Path(app.config["UPLOAD_FOLDER"]) / report["image_filename"]).unlink(missing_ok=True)
    flash(f"Report #{report_id} has been deleted.", "success")
    return redirect(url_for("admin_dashboard") + "#reports")


@app.post("/admin/users/<int:user_id>/toggle")
@admin_required
def toggle_user(user_id):
    user = get_db().execute(
        "SELECT id, name, active, role FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if user is None or user["role"] != "user":
        abort(404)
    database = get_db()
    database.execute(
        "UPDATE users SET active = ? WHERE id = ?",
        (0 if user["active"] else 1, user_id),
    )
    database.commit()
    action = "paused" if user["active"] else "reactivated"
    flash(f"{user['name']}'s account has been {action}.", "success")
    return redirect(url_for("admin_dashboard") + "#users")


@app.post("/admin/users/<int:user_id>/delete")
@admin_required
def delete_user(user_id):
    user = get_db().execute(
        "SELECT id, name, role FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if user is None or user["role"] != "user":
        abort(404)
    database = get_db()
    images = database.execute(
        "SELECT image_filename FROM reports WHERE user_id = ?", (user_id,)
    ).fetchall()
    database.execute("DELETE FROM users WHERE id = ?", (user_id,))
    database.commit()
    for image in images:
        (Path(app.config["UPLOAD_FOLDER"]) / image["image_filename"]).unlink(
            missing_ok=True
        )
    flash(f"{user['name']}'s account and reports have been deleted.", "success")
    return redirect(url_for("admin_dashboard") + "#users")


@app.route("/uploads/<filename>")
@login_required
def uploaded_image(filename):
    report = get_db().execute(
        "SELECT user_id FROM reports WHERE image_filename = ?", (filename,)
    ).fetchone()
    if report is None:
        abort(404)
    if g.user["role"] != "admin" and report["user_id"] != g.user["id"]:
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename, max_age=3600)


@app.cli.command("create-admin")
def create_admin():
    """Create an administrator account from an interactive prompt."""
    import click

    email = click.prompt("Admin email").strip().lower()
    name = click.prompt("Admin name").strip()
    password = click.prompt("Admin password", hide_input=True, confirmation_prompt=True)
    if not EMAIL_RE.fullmatch(email) or len(name) < 2 or len(password) < 10:
        raise click.ClickException(
            "Use a valid email, a name of at least 2 characters, and a password of at least 10 characters."
        )
    try:
        database = sqlite3.connect(app.config["DATABASE"])
        database.execute(
            """
            INSERT INTO users (name, email, password_hash, role, created_at)
            VALUES (?, ?, ?, 'admin', ?)
            """,
            (name, email, generate_password_hash(password), now_utc()),
        )
        database.commit()
        database.close()
    except sqlite3.IntegrityError as error:
        raise click.ClickException("An account with that email already exists.") from error
    click.echo(f"Administrator account created for {email}.")


@app.errorhandler(413)
def request_too_large(_error):
    flash("That upload is too large. Images must be 8 MB or smaller.", "error")
    return redirect(url_for("dashboard") if g.user else url_for("index"))


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "").lower() == "true")
