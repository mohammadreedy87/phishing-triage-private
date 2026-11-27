"""Phase 4: Flask SOC Analyst Web Portal for Project 07: Phishing Triage."""
from __future__ import annotations

import os
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv is optional; environment variables still work
    def load_dotenv(*_a, **_k):
        return False
from flask import Flask, Response, flash, jsonify, redirect, render_template, request, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

from triage.pipeline import PhishingTriagePipeline
from triage.report_generator import generate_pdf_report_bytes, render_html_report

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)
ALLOWED_EXTENSIONS = {".eml", ".msg"}
MAX_UPLOAD_BYTES = 25 * 1024 * 1024

# PUBLIC_MODE=1 (default): visitor mode for an online site. Results are private to whoever has the
# unguessable link, are deleted after RETENTION_MINUTES, uploads are rate limited, and there is no shared list.
# PUBLIC_MODE=0: the original local analyst portal.
PUBLIC_MODE = os.getenv("PUBLIC_MODE", "1") != "0"
RETENTION_SECONDS = int(os.getenv("RETENTION_MINUTES", "30")) * 60
RATE_LIMIT = int(os.getenv("RATE_LIMIT_PER_HOUR", "10"))
_hits: dict = defaultdict(deque)
_hits_lock = threading.Lock()

app = Flask(__name__)
if PUBLIC_MODE:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
# No hard-coded default secret: use FLASK_SECRET_KEY from .env, or a random key per start.
app.secret_key = os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES


@app.errorhandler(413)
def too_large(_err):
    flash("File too large. The limit is 25 MB.", "danger")
    return redirect(url_for("index"))


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    return resp
pipeline = PhishingTriagePipeline(
    db_path=BASE_DIR / "phishing_triage.db", id_hex_len=24 if PUBLIC_MODE else 8
)


def _rate_limited(ip: str) -> bool:
    now = time.time()
    with _hits_lock:
        q = _hits[ip]
        while q and now - q[0] > 3600:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return True
        q.append(now)
        return False


@app.before_request
def purge_expired():
    if PUBLIC_MODE:
        pipeline.purge_older_than(RETENTION_SECONDS)


@app.route("/healthz")
def healthz():
    return "ok"


@app.route("/", methods=["GET"])
def index():
    history = [] if PUBLIC_MODE else pipeline.list_analyses()
    stats = {
        "total": len(history),
        "critical_high": sum(1 for item in history if item["risk_score"] >= 50),
        "medium": sum(1 for item in history if 25 <= item["risk_score"] < 50),
        "low": sum(1 for item in history if item["risk_score"] < 25),
    }
    return render_template("index.html", history=history, stats=stats, intel_mode=pipeline.intel.mode,
                           public_mode=PUBLIC_MODE, retention_minutes=RETENTION_SECONDS // 60)


@app.route("/analyze", methods=["POST"])
def analyze():
    uploaded = request.files.get("email_file")
    if not uploaded or not uploaded.filename:
        flash("Please choose an .eml or .msg file to analyze.", "warning")
        return redirect(url_for("index"))

    if PUBLIC_MODE:
        if not request.form.get("consent"):
            flash("Please tick the consent box before uploading.", "warning")
            return redirect(url_for("index"))
        if _rate_limited(request.remote_addr or "unknown"):
            flash(f"Upload limit reached ({RATE_LIMIT} per hour). Please try again later.", "danger")
            return redirect(url_for("index"))

    safe_name = secure_filename(uploaded.filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        flash("Unsupported file type. Upload a .eml or .msg email artifact.", "danger")
        return redirect(url_for("index"))

    # Store under a random name (no overwrites), analyze, then delete the file.
    saved_path = UPLOAD_DIR / f"{uuid.uuid4().hex}{ext}"
    uploaded.save(saved_path)
    try:
        result = pipeline.analyze_file(saved_path)
        # keep the name the analyst uploaded, not the random storage name
        pipeline.rename_source(result["id"], safe_name)
    except Exception as exc:
        flash(f"Failed to parse email artifact: {exc.__class__.__name__}", "danger")
        return redirect(url_for("index"))
    finally:
        saved_path.unlink(missing_ok=True)

    return redirect(url_for("view_analysis", case_id=result["id"]))


@app.route("/analysis/<case_id>/delete", methods=["POST"])
def delete_analysis(case_id: str):
    pipeline.delete_analysis(case_id)
    flash("Your result was deleted.", "success")
    return redirect(url_for("index"))


@app.route("/analysis/<case_id>", methods=["GET"])
def view_analysis(case_id: str):
    analysis = pipeline.get_analysis(case_id)
    if not analysis:
        flash(f"Case {case_id} was not found.", "warning")
        return redirect(url_for("index"))
    resp = app.make_response(render_template("analysis_detail.html", analysis=analysis, public_mode=PUBLIC_MODE))
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp


@app.route("/api/analysis/<case_id>", methods=["GET"])
def api_get_analysis(case_id: str):
    analysis = pipeline.get_analysis(case_id)
    if not analysis:
        return jsonify({"error": "Case not found"}), 404
    return jsonify(analysis)


@app.route("/analysis/<case_id>/export/html", methods=["GET"])
def export_html(case_id: str):
    analysis = pipeline.get_analysis(case_id)
    if not analysis:
        return "Case not found", 404
    html_content = render_html_report(analysis, BASE_DIR / "templates")
    return Response(
        html_content,
        mimetype="text/html",
        headers={"Content-Disposition": f"attachment; filename={case_id}_report.html"},
    )


@app.route("/analysis/<case_id>/export/pdf", methods=["GET"])
def export_pdf(case_id: str):
    analysis = pipeline.get_analysis(case_id)
    if not analysis:
        return "Case not found", 404
    pdf_bytes = generate_pdf_report_bytes(analysis)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={case_id}_report.pdf"},
    )


if __name__ == "__main__":
    port = int(os.getenv("APP_PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    host = "0.0.0.0" if PUBLIC_MODE else "127.0.0.1"
    app.run(host=host, port=port, debug=debug)
