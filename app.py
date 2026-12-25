import secrets
import sqlite3
from functools import wraps

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from pypdf import PdfReader
from werkzeug.security import check_password_hash, generate_password_hash

from matcher import match

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE,
  password TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS profiles(user_id INTEGER PRIMARY KEY, degree TEXT, year INTEGER,
  cgpa REAL, skills TEXT, projects TEXT, github TEXT, resume TEXT);
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, employer_id INTEGER, title TEXT,
  skills TEXT, description TEXT, min_cgpa REAL);
CREATE TABLE IF NOT EXISTS applications(job_id INTEGER, user_id INTEGER, UNIQUE(job_id, user_id));
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect("platform.db")
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.pop("db").close()


def run(sql, *args):
    cur = db().execute(sql, args)
    db().commit()
    return cur


def one(sql, *args):
    return db().execute(sql, args).fetchone()


@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)


def login_required(role):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if session.get("role") != role:
                flash(f"Please log in as {role}.")
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.route("/")
def home():
    if "role" not in session:
        return redirect(url_for("login"))
    return redirect(url_for(session["role"]))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        if f["role"] not in ("candidate", "employer") or len(f["password"]) < 8:
            flash("Choose a role and use at least 8 characters for the password.")
        else:
            try:
                run("INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)",
                    f["name"].strip(), f["email"].strip().lower(),
                    generate_password_hash(f["password"]), f["role"])
                flash("Account created. Log in now.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That email is already registered.")
    return render_template("auth.html", register=True)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = one("SELECT * FROM users WHERE email=?", request.form["email"].strip().lower())
        if user and check_password_hash(user["password"], request.form["password"]):
            session.clear()
            session.update(uid=user["id"], role=user["role"], name=user["name"])
            return redirect(url_for("home"))
        flash("Wrong email or password.")
    return render_template("auth.html", register=False)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/candidate", methods=["GET", "POST"])
@login_required("candidate")
def candidate():
    uid = session["uid"]
    profile = one("SELECT * FROM profiles WHERE user_id=?", uid)
    if request.method == "POST":
        f = request.form
        resume = profile["resume"] if profile else ""
        file = request.files.get("resume")
        if file and file.filename:
            try:
                resume = " ".join(p.extract_text() or "" for p in PdfReader(file).pages)
            except Exception:
                flash("Could not read that file. Upload a text-based PDF.")
                return redirect(url_for("candidate"))
        run("REPLACE INTO profiles VALUES(?,?,?,?,?,?,?,?)", uid, f["degree"],
            f.get("year", type=int), f.get("cgpa", type=float), f["skills"],
            f["projects"], f["github"], resume)
        flash("Profile saved.")
        return redirect(url_for("candidate"))

    jobs = []
    if profile:
        applied = {r["job_id"] for r in db().execute(
            "SELECT job_id FROM applications WHERE user_id=?", (uid,))}
        for job in db().execute("SELECT * FROM jobs").fetchall():
            score, matched, missing = match(job, profile)
            jobs.append(dict(job, score=score, matched=matched, missing=missing,
                             applied=job["id"] in applied,
                             eligible=(profile["cgpa"] or 0) >= job["min_cgpa"]))
        jobs.sort(key=lambda j: j["score"], reverse=True)
    return render_template("candidate.html", p=profile, jobs=jobs)


@app.post("/apply/<int:job_id>")
@login_required("candidate")
def apply(job_id):
    job = one("SELECT * FROM jobs WHERE id=?", job_id)
    profile = one("SELECT * FROM profiles WHERE user_id=?", session["uid"])
    if not job or not profile or (profile["cgpa"] or 0) < job["min_cgpa"]:
        abort(403)
    run("INSERT OR IGNORE INTO applications VALUES(?,?)", job_id, session["uid"])
    flash("Application sent.")
    return redirect(url_for("candidate"))


@app.route("/employer", methods=["GET", "POST"])
@login_required("employer")
def employer():
    if request.method == "POST":
        f = request.form
        run("INSERT INTO jobs(employer_id,title,skills,description,min_cgpa) VALUES(?,?,?,?,?)",
            session["uid"], f["title"], f["skills"], f["description"],
            f.get("min_cgpa", 0, type=float))
        flash("Job posted.")
        return redirect(url_for("employer"))
    jobs = db().execute("SELECT * FROM jobs WHERE employer_id=?", (session["uid"],)).fetchall()
    return render_template("employer.html", jobs=jobs)


@app.route("/ranking/<int:job_id>")
@login_required("employer")
def ranking(job_id):
    job = one("SELECT * FROM jobs WHERE id=? AND employer_id=?", job_id, session["uid"])
    if not job:
        abort(404)
    rows = db().execute(
        """SELECT u.name, u.email, p.* FROM applications a
           JOIN users u ON u.id=a.user_id JOIN profiles p ON p.user_id=a.user_id
           WHERE a.job_id=?""", (job_id,)).fetchall()
    ranked = []
    for r in rows:
        score, matched, missing = match(job, r)
        ranked.append(dict(r, score=score, matched=matched, missing=missing))
    ranked.sort(key=lambda c: c["score"], reverse=True)
    return render_template("ranking.html", job=job, ranked=ranked)


with app.app_context():
    db().executescript(SCHEMA)

if __name__ == "__main__":
    app.run(debug=True)