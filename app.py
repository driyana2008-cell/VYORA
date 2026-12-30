from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, send_file, abort
)

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

import uuid
import os
import hashlib
import json


# --------------------------------
# TIMEZONE CONFIGURATION
# --------------------------------

IST = timezone(timedelta(hours=5, minutes=30))


def get_ist_time():
    return datetime.now(IST).replace(tzinfo=None)


# --------------------------------
# FLASK APPLICATION
# --------------------------------

app = Flask(__name__)


# --------------------------------
# CONFIGURATION
# --------------------------------

ALLOWED_EXTENSIONS = {
    "png", "jpg", "jpeg", "pdf", "txt"
}


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "vyora-local-development-key"
)

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///vyora.db"

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

app.config["UPLOAD_FOLDER"] = os.path.join(
    app.root_path, "uploads"
)

app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

db = SQLAlchemy(app)


# --------------------------------
# LOGIN PROTECTION
# --------------------------------

def login_required(route_function):

    @wraps(route_function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in to access this page.")
            return redirect(url_for("login"))

        return route_function(*args, **kwargs)

    return wrapper


# --------------------------------
# USER DATABASE TABLE
# --------------------------------

class User(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    username = db.Column(db.String(80), nullable=False)

    email = db.Column(
        db.String(120),
        unique=True,
        nullable=False
    )

    password = db.Column(db.String(255), nullable=False)

    role = db.Column(
        db.String(30),
        nullable=False,
        default="victim"
    )

    is_verified = db.Column(
        db.Boolean,
        default=False
    )


# --------------------------------
# CYBERCRIME INCIDENT DATABASE TABLE
# --------------------------------

class Incident(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    title = db.Column(db.String(150), nullable=False)

    category = db.Column(db.String(100), nullable=False)

    description = db.Column(db.Text, nullable=False)

    incident_date = db.Column(db.Date, nullable=False)

    created_at = db.Column(
        db.DateTime,
        default=get_ist_time
    )

    status = db.Column(
        db.String(50),
        default="Submitted"
    )


# --------------------------------
# DIGITAL EVIDENCE DATABASE TABLE
# --------------------------------

class Evidence(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    incident_id = db.Column(
        db.Integer,
        db.ForeignKey("incident.id"),
        nullable=False
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    original_filename = db.Column(
        db.String(255),
        nullable=False
    )

    stored_filename = db.Column(
        db.String(255),
        nullable=False,
        unique=True
    )

    file_hash = db.Column(
        db.String(64),
        nullable=False
    )

    uploaded_at = db.Column(
        db.DateTime,
        default=get_ist_time
    )


# --------------------------------
# EVIDENCE ACTIVITY LOG TABLE
# --------------------------------

class EvidenceActivity(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    evidence_id = db.Column(
        db.Integer,
        db.ForeignKey("evidence.id"),
        nullable=False
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    actor_username = db.Column(
        db.String(80)
    )

    action = db.Column(
        db.String(100),
        nullable=False
    )

    details = db.Column(
        db.Text
    )

    timestamp = db.Column(
        db.DateTime,
        default=get_ist_time,
        nullable=False
    )

    previous_hash = db.Column(
        db.String(64)
    )

    record_hash = db.Column(
        db.String(64)
    )


# --------------------------------
# DATABASE MIGRATION
# --------------------------------

def migrate_activity_table():

    with db.engine.begin() as connection:

        columns = [
            row[1]
            for row in connection.exec_driver_sql(
                "PRAGMA table_info(evidence_activity)"
            ).fetchall()
        ]

        if "actor_username" not in columns:

            connection.exec_driver_sql(
                "ALTER TABLE evidence_activity "
                "ADD COLUMN actor_username VARCHAR(80)"
            )

        if "previous_hash" not in columns:

            connection.exec_driver_sql(
                "ALTER TABLE evidence_activity "
                "ADD COLUMN previous_hash VARCHAR(64)"
            )

        if "record_hash" not in columns:

            connection.exec_driver_sql(
                "ALTER TABLE evidence_activity "
                "ADD COLUMN record_hash VARCHAR(64)"
            )


# --------------------------------
# CHAIN OF CUSTODY HASH GENERATOR
# --------------------------------

def generate_activity_hash(
    evidence_id,
    user_id,
    actor_username,
    action,
    details,
    timestamp,
    previous_hash
):

    record_data = {
        "evidence_id": evidence_id,
        "user_id": user_id,
        "actor_username": actor_username,
        "action": action,
        "details": details or "",
        "timestamp": timestamp.isoformat(),
        "previous_hash": previous_hash
    }

    record_string = json.dumps(
        record_data,
        sort_keys=True
    )

    return hashlib.sha256(
        record_string.encode("utf-8")
    ).hexdigest()


# --------------------------------
# ACTIVITY RECORDING FUNCTION
# --------------------------------

def record_activity(evidence_id, user_id, action, details=""):

    evidence = db.session.get(Evidence, evidence_id)

    user = db.session.get(User, user_id)

    if not evidence or not user:
        raise ValueError("Evidence or user not found.")

    previous_activity = EvidenceActivity.query.filter_by(
        evidence_id=evidence_id
    ).filter(
        EvidenceActivity.record_hash.isnot(None)
    ).order_by(
        EvidenceActivity.id.desc()
    ).first()

    if previous_activity:
        previous_hash = previous_activity.record_hash
    else:
        previous_hash = evidence.file_hash

    timestamp = get_ist_time()

    actor_username = user.username

    record_hash = generate_activity_hash(
        evidence_id,
        user_id,
        actor_username,
        action,
        details,
        timestamp,
        previous_hash
    )

    activity = EvidenceActivity(
        evidence_id=evidence_id,
        user_id=user_id,
        actor_username=actor_username,
        action=action,
        details=details,
        timestamp=timestamp,
        previous_hash=previous_hash,
        record_hash=record_hash
    )

    db.session.add(activity)
    db.session.commit()


# --------------------------------
# HOME
# --------------------------------

@app.route("/")
def home():

    return render_template("home.html")


# --------------------------------
# DASHBOARD
# --------------------------------

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template("dashboard.html")


# --------------------------------
# ADMIN DASHBOARD
# --------------------------------

@app.route("/admin")
@login_required
def admin_dashboard():

    if session.get("role") != "admin":
        abort(403)

    users = User.query.order_by(
        User.id.desc()
    ).all()

    incidents = Incident.query.order_by(
        Incident.created_at.desc()
    ).all()

    return render_template(
        "admin_dashboard.html",
        users=users,
        incidents=incidents
    )


# --------------------------------
# ADMIN USER VERIFICATION
# --------------------------------

@app.route(
    "/admin/verify-user/<int:user_id>",
    methods=["POST"]
)
@login_required
def verify_user(user_id):

    if session.get("role") != "admin":
        abort(403)

    user = User.query.filter_by(
        id=user_id,
        role="victim"
    ).first_or_404()

    if user.is_verified:

        flash("This user is already verified.")

    else:

        user.is_verified = True

        db.session.commit()

        flash(
            f"User {user.username} has been verified successfully!"
        )

    return redirect(url_for("admin_dashboard"))


# --------------------------------
# ADMIN CASE STATUS MANAGEMENT
# --------------------------------

@app.route(
    "/admin/update-case/<int:case_id>",
    methods=["POST"]
)
@login_required
def update_case_status(case_id):

    if session.get("role") != "admin":
        abort(403)

    incident = db.session.get(Incident, case_id)

    if not incident:
        abort(404)

    allowed_statuses = [
        "Submitted",
        "Under Review",
        "Investigation in Progress",
        "Resolved"
    ]

    new_status = request.form.get("status")

    if new_status not in allowed_statuses:

        flash("Invalid case status.")

        return redirect(url_for("admin_dashboard"))

    incident.status = new_status

    db.session.commit()

    flash(
        f"Case #{case_id} status updated successfully!"
    )

    return redirect(url_for("admin_dashboard"))


# --------------------------------
# REPORT CYBERCRIME INCIDENT
# --------------------------------

@app.route("/report-incident", methods=["GET", "POST"])
@login_required
def report_incident():

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        category = request.form.get("category", "")
        description = request.form.get("description", "").strip()
        incident_date = request.form.get("incident_date", "")

        if not title or not category or not description or not incident_date:

            flash("Please complete all incident details.")

            return redirect(url_for("report_incident"))

        try:

            incident_date = datetime.strptime(
                incident_date, "%Y-%m-%d"
            ).date()

        except ValueError:

            flash("Invalid incident date.")

            return redirect(url_for("report_incident"))

        new_incident = Incident(
            user_id=session["user_id"],
            title=title,
            category=category,
            description=description,
            incident_date=incident_date
        )

        db.session.add(new_incident)
        db.session.commit()

        flash("Incident submitted successfully!")

        return redirect(url_for("dashboard"))

    return render_template("report_incident.html")


# --------------------------------
# MY CASES
# --------------------------------

@app.route("/my-cases")
@login_required
def my_cases():

    incidents = Incident.query.filter_by(
        user_id=session["user_id"]
    ).order_by(
        Incident.created_at.desc()
    ).all()

    evidences = Evidence.query.filter_by(
        user_id=session["user_id"]
    ).order_by(
        Evidence.uploaded_at.desc()
    ).all()

    return render_template(
        "my_cases.html",
        incidents=incidents,
        evidences=evidences
    )


# --------------------------------
# UPLOAD DIGITAL EVIDENCE
# --------------------------------

@app.route("/upload-evidence", methods=["GET", "POST"])
@login_required
def upload_evidence():

    incidents = Incident.query.filter_by(
        user_id=session["user_id"]
    ).all()

    if request.method == "POST":

        incident_id = request.form.get("incident_id")
        file = request.files.get("evidence_file")

        if not incident_id or not file or file.filename == "":

            flash("Please select a case and an evidence file.")

            return redirect(url_for("upload_evidence"))

        if not allowed_file(file.filename):

            flash("Unsupported file format.")

            return redirect(url_for("upload_evidence"))

        incident = Incident.query.filter_by(
            id=incident_id,
            user_id=session["user_id"]
        ).first()

        if not incident:

            flash("Invalid case selection.")

            return redirect(url_for("upload_evidence"))

        original_filename = secure_filename(file.filename)

        if not original_filename or "." not in original_filename:

            flash("Invalid filename.")

            return redirect(url_for("upload_evidence"))

        extension = original_filename.rsplit(".", 1)[1].lower()

        stored_filename = f"{uuid.uuid4().hex}.{extension}"

        file_path = os.path.join(
            app.config["UPLOAD_FOLDER"],
            stored_filename
        )

        file.save(file_path)

        sha256_hash = hashlib.sha256()

        with open(file_path, "rb") as saved_file:

            for chunk in iter(lambda: saved_file.read(4096), b""):

                sha256_hash.update(chunk)

        evidence = Evidence(
            incident_id=incident.id,
            user_id=session["user_id"],
            original_filename=original_filename,
            stored_filename=stored_filename,
            file_hash=sha256_hash.hexdigest()
        )

        db.session.add(evidence)
        db.session.commit()

        record_activity(
            evidence.id,
            session["user_id"],
            "EVIDENCE UPLOADED",
            "Evidence uploaded and original SHA-256 hash generated."
        )

        flash("Evidence uploaded successfully!")

        return redirect(url_for("my_cases"))

    return render_template(
        "upload_evidence.html",
        incidents=incidents
    )


# --------------------------------
# DOWNLOAD DIGITAL EVIDENCE
# --------------------------------

@app.route("/download-evidence/<int:evidence_id>")
@login_required
def download_evidence(evidence_id):

    evidence = Evidence.query.filter_by(
        id=evidence_id,
        user_id=session["user_id"]
    ).first_or_404()

    file_path = os.path.join(
        app.config["UPLOAD_FOLDER"],
        evidence.stored_filename
    )

    if not os.path.isfile(file_path):

        record_activity(
            evidence.id,
            session["user_id"],
            "DOWNLOAD FAILED",
            "Evidence file is missing from storage."
        )

        abort(404)

    record_activity(
        evidence.id,
        session["user_id"],
        "EVIDENCE DOWNLOADED",
        "Evidence file downloaded."
    )

    return send_file(
        file_path,
        as_attachment=True,
        download_name=evidence.original_filename
    )


# --------------------------------
# VERIFY EVIDENCE INTEGRITY
# --------------------------------

@app.route("/verify-evidence/<int:evidence_id>")
@login_required
def verify_evidence(evidence_id):

    evidence = Evidence.query.filter_by(
        id=evidence_id,
        user_id=session["user_id"]
    ).first_or_404()

    file_path = os.path.join(
        app.config["UPLOAD_FOLDER"],
        evidence.stored_filename
    )

    if not os.path.isfile(file_path):

        record_activity(
            evidence.id,
            session["user_id"],
            "INTEGRITY CHECK FAILED",
            "Evidence file is missing."
        )

        flash("Evidence file is missing.")

        return redirect(url_for("my_cases"))

    current_hash = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(lambda: file.read(4096), b""):

            current_hash.update(chunk)

    calculated_hash = current_hash.hexdigest()

    if calculated_hash == evidence.file_hash:

        record_activity(
            evidence.id,
            session["user_id"],
            "INTEGRITY VERIFIED",
            "Current SHA-256 hash matches the original stored hash."
        )

        flash(
            "INTEGRITY VERIFIED: Evidence file has not changed since upload."
        )

    else:

        record_activity(
            evidence.id,
            session["user_id"],
            "INTEGRITY FAILED",
            "Current SHA-256 hash does not match the original stored hash."
        )

        flash(
            "INTEGRITY FAILED: Evidence file has changed."
        )

    return redirect(url_for("my_cases"))


# --------------------------------
# VERIFY CHAIN OF CUSTODY
# --------------------------------

@app.route("/verify-chain/<int:evidence_id>")
@login_required
def verify_chain(evidence_id):

    evidence = Evidence.query.filter_by(
        id=evidence_id,
        user_id=session["user_id"]
    ).first_or_404()

    activities = EvidenceActivity.query.filter_by(
        evidence_id=evidence.id
    ).filter(
        EvidenceActivity.record_hash.isnot(None)
    ).order_by(
        EvidenceActivity.id.asc()
    ).all()

    if not activities:

        flash("No hashed chain-of-custody records found.")

        return redirect(
            url_for("evidence_activity", evidence_id=evidence.id)
        )

    expected_previous_hash = evidence.file_hash

    for activity in activities:

        if activity.previous_hash != expected_previous_hash:

            flash("CHAIN VERIFICATION FAILED: Previous hash mismatch.")

            return redirect(
                url_for("evidence_activity", evidence_id=evidence.id)
            )

        calculated_hash = generate_activity_hash(
            activity.evidence_id,
            activity.user_id,
            activity.actor_username,
            activity.action,
            activity.details,
            activity.timestamp,
            activity.previous_hash
        )

        if calculated_hash != activity.record_hash:

            flash("CHAIN VERIFICATION FAILED: Activity record was changed.")

            return redirect(
                url_for("evidence_activity", evidence_id=evidence.id)
            )

        expected_previous_hash = activity.record_hash

    flash("CHAIN VERIFIED: All hashed activity records are consistent.")

    return redirect(
        url_for("evidence_activity", evidence_id=evidence.id)
    )


# --------------------------------
# VIEW EVIDENCE ACTIVITY HISTORY
# --------------------------------

@app.route("/evidence-activity/<int:evidence_id>")
@login_required
def evidence_activity(evidence_id):

    evidence = Evidence.query.filter_by(
        id=evidence_id,
        user_id=session["user_id"]
    ).first_or_404()

    activities = EvidenceActivity.query.filter_by(
        evidence_id=evidence.id
    ).order_by(
        EvidenceActivity.timestamp.desc()
    ).all()

    return render_template(
        "evidence_activity.html",
        evidence=evidence,
        activities=activities
    )


# --------------------------------
# USER REGISTRATION
# --------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()

        email = request.form.get("email", "").strip().lower()

        password = request.form.get("password", "")

        if not username or not email or len(password) < 8:

            flash(
                "Enter valid details. Password must have at least 8 characters."
            )

            return redirect(url_for("register"))

        existing_user = User.query.filter_by(
            email=email
        ).first()

        if existing_user:

            flash("This email is already registered.")

            return redirect(url_for("register"))

        hashed_password = generate_password_hash(password)

        new_user = User(
            username=username,
            email=email,
            password=hashed_password,
            role="victim"
        )

        db.session.add(new_user)
        db.session.commit()

        flash("Registration successful! You can now log in.")

        return redirect(url_for("login"))

    return render_template("register.html")


# --------------------------------
# USER LOGIN
# --------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()

        password = request.form.get("password", "")

        user = User.query.filter_by(
            email=email
        ).first()

        if user and check_password_hash(user.password, password):

            session.clear()

            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role

            flash("Login successful!")

            if user.role == "admin":
                return redirect(url_for("admin_dashboard"))

            return redirect(url_for("dashboard"))

        flash("Invalid email or password.")

        return redirect(url_for("login"))

    return render_template("login.html")


# --------------------------------
# USER LOGOUT
# --------------------------------

@app.route("/logout")
def logout():

    session.clear()

    flash("You have been logged out successfully.")

    return redirect(url_for("home"))


# --------------------------------
# DATABASE INITIALIZATION
# --------------------------------

if __name__ == "__main__":

    with app.app_context():

        db.create_all()

        migrate_activity_table()

    app.run(debug=True)