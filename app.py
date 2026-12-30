from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask, render_template, render_template_string, request, redirect,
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
# TIMEZONE
# --------------------------------

IST = timezone(timedelta(hours=5, minutes=30))


def get_ist_time():
    return datetime.now(IST).replace(tzinfo=None)


# --------------------------------
# FLASK CONFIGURATION
# --------------------------------

app = Flask(__name__)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "pdf", "txt"}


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
# USER TABLE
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

    bar_council_number = db.Column(
        db.String(100),
        nullable=True
    )

    specialisation = db.Column(
        db.String(100),
        nullable=True
    )


# --------------------------------
# INCIDENT TABLE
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

    assigned_lawyer_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=True
    )


# --------------------------------
# EVIDENCE TABLE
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
# EVIDENCE ACTIVITY TABLE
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

    actor_username = db.Column(db.String(80))

    action = db.Column(
        db.String(100),
        nullable=False
    )

    details = db.Column(db.Text)

    timestamp = db.Column(
        db.DateTime,
        default=get_ist_time,
        nullable=False
    )

    previous_hash = db.Column(db.String(64))

    record_hash = db.Column(db.String(64))


# --------------------------------
# DATABASE MIGRATIONS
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


def migrate_user_table():

    with db.engine.begin() as connection:

        columns = [
            row[1]
            for row in connection.exec_driver_sql(
                "PRAGMA table_info(user)"
            ).fetchall()
        ]

        if "bar_council_number" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE user "
                "ADD COLUMN bar_council_number VARCHAR(100)"
            )

        if "specialisation" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE user "
                "ADD COLUMN specialisation VARCHAR(100)"
            )


def migrate_incident_table():

    with db.engine.begin() as connection:

        columns = [
            row[1]
            for row in connection.exec_driver_sql(
                "PRAGMA table_info(incident)"
            ).fetchall()
        ]

        if "assigned_lawyer_id" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE incident "
                "ADD COLUMN assigned_lawyer_id INTEGER"
            )


# --------------------------------
# CHAIN OF CUSTODY HASH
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

    record_string = json.dumps(record_data, sort_keys=True)

    return hashlib.sha256(
        record_string.encode("utf-8")
    ).hexdigest()


# --------------------------------
# RECORD EVIDENCE ACTIVITY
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
# VICTIM DASHBOARD
# --------------------------------

@app.route("/dashboard")
@login_required
def dashboard():

    if session.get("role") != "victim":
        abort(403)

    return render_template("dashboard.html")


# --------------------------------
# ADMIN DASHBOARD
# --------------------------------

@app.route("/admin")
@login_required
def admin_dashboard():

    if session.get("role") != "admin":
        abort(403)

    users = User.query.order_by(User.id.desc()).all()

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

    user = User.query.filter(
        User.id == user_id,
        User.role.in_(["victim", "lawyer"])
    ).first_or_404()

    if user.is_verified:
        flash("This user is already verified.")

    else:
        user.is_verified = True
        db.session.commit()

        flash(
            f"{user.username} has been verified successfully!"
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

    flash(f"Case #{case_id} status updated successfully!")

    return redirect(url_for("admin_dashboard"))


# --------------------------------
# REPORT INCIDENT
# --------------------------------

@app.route("/report-incident", methods=["GET", "POST"])
@login_required
def report_incident():

    if session.get("role") != "victim":
        abort(403)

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

    if session.get("role") != "victim":
        abort(403)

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

    # Get assigned lawyer IDs
    lawyer_ids = {
        incident.assigned_lawyer_id
        for incident in incidents
        if incident.assigned_lawyer_id is not None
    }

    # Fetch lawyer details
    lawyers = User.query.filter(
        User.id.in_(lawyer_ids)
    ).all() if lawyer_ids else []

    # Create dictionary for the HTML template
    lawyers_by_id = {
        lawyer.id: lawyer
        for lawyer in lawyers
    }

    return render_template(
        "my_cases.html",
        incidents=incidents,
        evidences=evidences,
        lawyers_by_id=lawyers_by_id
    )
# --------------------------------
# UPLOAD EVIDENCE
# --------------------------------

@app.route("/upload-evidence", methods=["GET", "POST"])
@login_required
def upload_evidence():

    if session.get("role") != "victim":
        abort(403)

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
# DOWNLOAD EVIDENCE
# --------------------------------

@app.route("/download-evidence/<int:evidence_id>")
@login_required
def download_evidence(evidence_id):

    if session.get("role") != "victim":
        abort(403)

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

    if session.get("role") != "victim":
        abort(403)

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

        flash("INTEGRITY VERIFIED: Evidence file has not changed since upload.")

    else:

        record_activity(
            evidence.id,
            session["user_id"],
            "INTEGRITY FAILED",
            "Current SHA-256 hash does not match the original stored hash."
        )

        flash("INTEGRITY FAILED: Evidence file has changed.")

    return redirect(url_for("my_cases"))


# --------------------------------
# VERIFY CHAIN OF CUSTODY
# --------------------------------

@app.route("/verify-chain/<int:evidence_id>")
@login_required
def verify_chain(evidence_id):

    if session.get("role") != "victim":
        abort(403)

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
# EVIDENCE ACTIVITY HISTORY
# --------------------------------

@app.route("/evidence-activity/<int:evidence_id>")
@login_required
def evidence_activity(evidence_id):

    if session.get("role") != "victim":
        abort(403)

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
# LAWYER DASHBOARD
# --------------------------------

@app.route("/lawyer-dashboard")
@login_required
def lawyer_dashboard():

    if session.get("role") != "lawyer":
        abort(403)

    lawyer = db.session.get(User, session["user_id"])

    if not lawyer or not lawyer.is_verified:
        session.clear()
        flash("Your lawyer account is not verified.")
        return redirect(url_for("login"))

    available_cases = Incident.query.filter(
        Incident.assigned_lawyer_id.is_(None),
        Incident.status != "Resolved"
    ).order_by(
        Incident.created_at.desc()
    ).all()

    assigned_cases = Incident.query.filter_by(
        assigned_lawyer_id=lawyer.id
    ).order_by(
        Incident.created_at.desc()
    ).all()

    return render_template_string("""
    <!DOCTYPE html>
    <html lang="en">

    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">

        <title>Lawyer Dashboard | VYORA</title>

        <link rel="stylesheet"
        href="{{ url_for('static', filename='css/style.css') }}">

        <style>

            .lawyer-container {
                width: 90%;
                max-width: 1100px;
                margin: 40px auto;
            }

            .lawyer-heading {
                text-align: center;
                margin-bottom: 35px;
            }

            .lawyer-heading h1 {
                color: #00e5ff;
            }

            .lawyer-card {
                padding: 25px;
                margin-bottom: 25px;
                border: 1px solid rgba(0,229,255,0.3);
                border-radius: 12px;
                background: rgba(0,20,40,0.7);
            }

            .lawyer-card h2 {
                color: #00e5ff;
                margin-bottom: 15px;
            }

            .case-card {
                padding: 20px;
                margin: 15px 0;
                border-radius: 10px;
                border: 1px solid rgba(0,255,179,0.3);
                background: rgba(0,255,179,0.05);
            }

            .case-card h3 {
                color: #00ffb3;
                margin-bottom: 10px;
            }

            .case-card p {
                margin: 8px 0;
                color: #eee;
            }

            .accept-btn {
                padding: 10px 18px;
                border: none;
                border-radius: 6px;
                background: #00d6a0;
                color: #001b25;
                font-weight: bold;
                cursor: pointer;
                margin-top: 12px;
            }

            .accept-btn:hover {
                background: #00ffb3;
                transform: translateY(-2px);
            }

            .logout-btn {
                color: #00e5ff;
                text-decoration: none;
            }

            .flash-message {
                padding: 12px;
                margin-bottom: 20px;
                border: 1px solid #00ffb3;
                border-radius: 8px;
                color: #00ffb3;
                text-align: center;
            }

            .case-status {
                color: #00ffb3;
                font-weight: bold;
            }

        </style>

    </head>

    <body>

        <nav>

            <div class="logo">
                <img src="{{ url_for('static', filename='img/vyora-logo.png') }}"
                     alt="VYORA Logo"
                     class="nav-logo">
            </div>

            <div>
                <a href="{{ url_for('logout') }}">Logout</a>
            </div>

        </nav>

        <section class="lawyer-container">

            <div class="lawyer-heading">

                <h1>LAWYER PORTAL</h1>

                <p>Welcome, {{ lawyer.username }}</p>

                <p>Specialisation: {{ lawyer.specialisation }}</p>

            </div>

            {% with messages = get_flashed_messages() %}

                {% for message in messages %}

                    <div class="flash-message">
                        {{ message }}
                    </div>

                {% endfor %}

            {% endwith %}

            <div class="lawyer-card">

                <h2>AVAILABLE CASES</h2>

                {% if available_cases %}

                    {% for case in available_cases %}

                        <div class="case-card">

                            <h3>Case #{{ case.id }} - {{ case.title }}</h3>

                            <p><strong>Category:</strong> {{ case.category }}</p>

                            <p><strong>Description:</strong> {{ case.description }}</p>

                            <p><strong>Date reported:</strong>
                                {{ case.created_at.strftime('%d-%m-%Y') }}
                            </p>

                            <form method="POST"
                                  action="{{ url_for('accept_case', case_id=case.id) }}"
                                  onsubmit="return confirm('Accept this case?');">

                                <button type="submit" class="accept-btn">
                                    ACCEPT CASE
                                </button>

                            </form>

                        </div>

                    {% endfor %}

                {% else %}

                    <p>No available cases at the moment.</p>

                {% endif %}

            </div>

            <div class="lawyer-card">

                <h2>MY ACCEPTED CASES</h2>

                {% if assigned_cases %}

                    {% for case in assigned_cases %}

                        <div class="case-card">

                            <h3>Case #{{ case.id }} - {{ case.title }}</h3>

                            <p><strong>Category:</strong> {{ case.category }}</p>

                            <p><strong>Status:</strong>
                                <span class="case-status">
                                    {{ case.status }}
                                </span>
                            </p>

                            <p>This case is assigned to you.</p>

                        </div>

                    {% endfor %}

                {% else %}

                    <p>You have not accepted any cases yet.</p>

                {% endif %}

            </div>

        </section>

        <script src="{{ url_for('static', filename='js/background.js') }}"></script>
        <script src="{{ url_for('static', filename='js/splash.js') }}"></script>

    </body>
    </html>
    """,
        lawyer=lawyer,
        available_cases=available_cases,
        assigned_cases=assigned_cases
    )


# --------------------------------
# LAWYER ACCEPT CASE
# --------------------------------

@app.route(
    "/lawyer/accept-case/<int:case_id>",
    methods=["POST"]
)
@login_required
def accept_case(case_id):

    if session.get("role") != "lawyer":
        abort(403)

    lawyer = db.session.get(User, session["user_id"])

    if not lawyer or not lawyer.is_verified:
        abort(403)

    incident = db.session.get(Incident, case_id)

    if not incident:
        abort(404)

    if incident.assigned_lawyer_id is not None:
        flash("This case has already been assigned.")
        return redirect(url_for("lawyer_dashboard"))

    if incident.status == "Resolved":
        flash("Resolved cases cannot be accepted.")
        return redirect(url_for("lawyer_dashboard"))

    incident.assigned_lawyer_id = lawyer.id

    db.session.commit()

    flash(f"Case #{case_id} has been assigned to you successfully!")

    return redirect(url_for("lawyer_dashboard"))


# --------------------------------
# VICTIM REGISTRATION
# --------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or len(password) < 8:
            flash("Enter valid details. Password must have at least 8 characters.")
            return redirect(url_for("register"))

        existing_user = User.query.filter_by(email=email).first()

        if existing_user:
            flash("This email is already registered.")
            return redirect(url_for("register"))

        new_user = User(
            username=username,
            email=email,
            password=generate_password_hash(password),
            role="victim"
        )

        db.session.add(new_user)
        db.session.commit()

        flash("Registration successful! You can now log in.")

        return redirect(url_for("login"))

    return render_template("register.html")


# --------------------------------
# LAWYER REGISTRATION
# --------------------------------

@app.route("/lawyer-register", methods=["GET", "POST"])
def lawyer_register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        bar_council_number = request.form.get(
            "bar_council_number", ""
        ).strip()

        specialisation = request.form.get(
            "specialisation", ""
        ).strip()

        if not all([
            username,
            email,
            password,
            bar_council_number,
            specialisation
        ]):
            flash("Please complete all lawyer registration details.")
            return redirect(url_for("lawyer_register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("lawyer_register"))

        existing_email = User.query.filter_by(email=email).first()

        if existing_email:
            flash("This email is already registered.")
            return redirect(url_for("lawyer_register"))

        existing_bar_number = User.query.filter_by(
            bar_council_number=bar_council_number
        ).first()

        if existing_bar_number:
            flash("This Bar Council registration number is already registered.")
            return redirect(url_for("lawyer_register"))

        new_lawyer = User(
            username=username,
            email=email,
            password=generate_password_hash(password),
            role="lawyer",
            is_verified=False,
            bar_council_number=bar_council_number,
            specialisation=specialisation
        )

        db.session.add(new_lawyer)
        db.session.commit()

        flash(
            "Lawyer registration submitted! "
            "Please wait for admin verification."
        )

        return redirect(url_for("login"))

    return render_template("lawyer_register.html")


# --------------------------------
# LOGIN
# --------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()

        if user and check_password_hash(user.password, password):

            if user.role in ["lawyer", "victim"] and not user.is_verified:
                flash("Your account is awaiting admin verification.")
                return redirect(url_for("login"))

            session.clear()

            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role

            flash("Login successful!")

            if user.role == "admin":
                return redirect(url_for("admin_dashboard"))

            if user.role == "lawyer":
                return redirect(url_for("lawyer_dashboard"))

            if user.role == "victim":
                return redirect(url_for("dashboard"))

        flash("Invalid email or password.")
        return redirect(url_for("login"))

    return render_template("login.html")


# --------------------------------
# LOGOUT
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

        migrate_user_table()

        migrate_incident_table()

    app.run(debug=True)