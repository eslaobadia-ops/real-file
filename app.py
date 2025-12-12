
import os, datetime, io, csv, json, uuid
from flask import Flask, request, jsonify, send_from_directory, current_app
from flask_cors import CORS
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
import jwt

BASE_DIR = os.path.dirname(__file__)
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)
UPLOADS = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOADS, exist_ok=True)

app = Flask(__name__)
CORS(app)

SECRET = os.environ.get("JAYCREST_JWT_SECRET","dev_change_me")
app.config["SECRET_KEY"] = SECRET
app.config["UPLOAD_FOLDER"] = UPLOADS

# simple JSON helpers
def load_json(name):
    path = os.path.join(DATA_DIR, name + ".json")
    if not os.path.exists(path):
        with open(path, "w") as f:
            json.dump([], f)
    return json.load(open(path))

def save_json(name, data):
    path = os.path.join(DATA_DIR, name + ".json")
    json.dump(data, open(path, "w"), indent=2, default=str)

# create default admin if none
def ensure_admin():
    users = load_json("users")
    if not any(u.get("role")=="admin" for u in users):
        admin = {"id": str(uuid.uuid4()), "name":"admin", "email":"admin@jaycrest.local", "password_hash": generate_password_hash("admin123"), "role":"admin", "created_at": str(datetime.datetime.utcnow())}
        users.append(admin)
        save_json("users", users)

ensure_admin()

# jwt helpers
def create_token(user):
    payload = {"sub": user["id"], "role": user.get("role","student"), "exp": datetime.datetime.utcnow() + datetime.timedelta(days=7)}
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")

def decode_token(token):
    try:
        return jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
    except Exception:
        return None

# Routes
@app.route("/health")
def health():
    return {"status":"ok"}

# Auth
@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    name = data.get("name"); email = data.get("email"); password = data.get("password")
    if not name or not email or not password:
        return {"message":"name,email,password required"}, 400
    users = load_json("users")
    if any(u["email"].lower()==email.lower() for u in users):
        return {"message":"email exists"}, 400
    user = {"id": str(uuid.uuid4()), "name": name, "email": email.lower(), "password_hash": generate_password_hash(password), "role":"student", "created_at": str(datetime.datetime.utcnow())}
    users.append(user); save_json("users", users)
    return {"id": user["id"], "email": user["email"], "name": user["name"]}, 201

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    email = data.get("email"); password = data.get("password")
    users = load_json("users")
    u = next((x for x in users if x["email"].lower()==(email or "").lower()), None)
    if not u or not check_password_hash(u["password_hash"], password):
        return {"message":"invalid credentials"}, 401
    token = create_token(u)
    return {"token": token, "user": {"id": u["id"], "name": u["name"], "email": u["email"], "role": u.get("role","student")}}

@app.route("/api/profile", methods=["GET"])
def profile():
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer "): return {"message":"token required"}, 401
    data = decode_token(auth.split(" ",1)[1])
    if not data: return {"message":"invalid token"}, 401
    users = load_json("users"); u = next((x for x in users if x["id"]==data["sub"]), None)
    if not u: return {"message":"user not found"}, 404
    return {"id": u["id"], "name": u["name"], "email": u["email"], "role": u.get("role"), "profile_photo": u.get("profile_photo")}

# Results
@app.route("/api/results", methods=["GET"])
def get_results():
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer "): return {"message":"token required"}, 401
    data = decode_token(auth.split(" ",1)[1])
    if not data: return {"message":"invalid token"}, 401
    results = load_json("results")
    user_results = [r for r in results if r.get("user_id")==data["sub"]]
    return {"results": user_results}

# Notifications / Announcements
@app.route("/api/notifications", methods=["GET"])
def notifications():
    notes = load_json("notifications")
    return {"notifications": notes}

@app.route("/api/admin/notifications", methods=["POST"])
def create_notification():
    # admin only
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer "): return {"message":"token required"}, 401
    data = decode_token(auth.split(" ",1)[1])
    if not data or data.get("role")!="admin": return {"message":"forbidden"}, 403
    payload = request.get_json() or {}
    notes = load_json("notifications")
    note = {"id": str(uuid.uuid4()), "title": payload.get("title"), "body": payload.get("body"), "created_at": str(datetime.datetime.utcnow())}
    notes.insert(0, note); save_json("notifications", notes)
    return note, 201

# Admin students
@app.route("/api/admin/students", methods=["GET"])
def admin_students():
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer "): return {"message":"token required"}, 401
    data = decode_token(auth.split(" ",1)[1])
    if not data or data.get("role")!="admin": return {"message":"forbidden"}, 403
    users = load_json("users")
    students = [ {"id":u["id"], "name":u["name"], "email":u["email"]} for u in users if u.get("role")=="student" ]
    return {"students": students}

@app.route("/api/admin/results/upload", methods=["POST"])
def upload_results():
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer "): return {"message":"token required"}, 401
    data = decode_token(auth.split(" ",1)[1])
    if not data or data.get("role")!="admin": return {"message":"forbidden"}, 403
    if "file" in request.files:
        f = request.files["file"]
        stream = io.StringIO(f.stream.read().decode("utf-8"))
    else:
        stream = io.StringIO(request.get_data(as_text=True))
    reader = csv.DictReader(stream)
    results = load_json("results")
    added=0; errors=[]
    for i,row in enumerate(reader, start=1):
        try:
            email = (row.get("email") or "").lower()
            subject = row.get("subject")
            score = float(row.get("score") or 0)
            users = load_json("users")
            user = next((x for x in users if x["email"]==email), None)
            if not user:
                errors.append({"row": i, "error": f"user {email} not found"}); continue
            res = {"id": str(uuid.uuid4()), "user_id": user["id"], "subject": subject, "score": score, "term": row.get("term","First"), "year": int(row.get("year") or datetime.datetime.utcnow().year)}
            results.append(res); added+=1
        except Exception as e:
            errors.append({"row": i, "error": str(e)})
    save_json("results", results)
    return {"added": added, "errors": errors}

# File uploads (profile & admin docs)
ALLOWED = {"png","jpg","jpeg","gif","pdf","doc","docx"}
def allowed(filename):
    return "." in filename and filename.rsplit(".",1)[1].lower() in ALLOWED

@app.route("/api/upload/profile", methods=["POST"])
def upload_profile():
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer "): return {"message":"token required"}, 401
    data = decode_token(auth.split(" ",1)[1])
    if not data: return {"message":"invalid token"}, 401
    uid = data["sub"]
    if "file" not in request.files: return {"message":"file required"}, 400
    f = request.files["file"]
    if not allowed(f.filename): return {"message":"file type not allowed"}, 400
    fn = secure_filename(f.filename)
    save_to = os.path.join(app.config["UPLOAD_FOLDER"], fn)
    f.save(save_to)
    # update user record
    users = load_json("users")
    for u in users:
        if u["id"]==uid:
            u["profile_photo"] = "/uploads/" + fn
    save_json("users", users)
    return {"profile_photo": "/uploads/" + fn}

@app.route("/uploads/<path:filename>")
def serve_upload(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)

# Timetable & Attendance & Assignments
@app.route("/api/timetable", methods=["GET","POST"])
def timetable():
    if request.method=="GET":
        return {"timetable": load_json("timetable")}
    # POST requires admin
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer "): return {"message":"token required"}, 401
    data = decode_token(auth.split(" ",1)[1])
    if not data or data.get("role")!="admin": return {"message":"forbidden"}, 403
    payload = request.get_json() or {}
    tb = load_json("timetable")
    item = {"id": str(uuid.uuid4()), "class_name": payload.get("class_name"), "subject": payload.get("subject"), "day": payload.get("day"), "start_time": payload.get("start_time"), "end_time": payload.get("end_time")}
    tb.append(item); save_json("timetable", tb)
    return item, 201

@app.route("/api/attendance", methods=["POST"])
def attendance_mark():
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer "): return {"message":"token required"}, 401
    data = decode_token(auth.split(" ",1)[1])
    if not data or data.get("role")!="admin": return {"message":"forbidden"}, 403
    payload = request.get_json() or {}
    att = load_json("attendance")
    entry = {"id": str(uuid.uuid4()), "user_id": payload.get("user_id"), "date": payload.get("date") or str(datetime.date.today()), "status": payload.get("status","present")}
    att.append(entry); save_json("attendance", att)
    return entry, 201

# Payments (initiate + verify)
@app.route("/api/payments/initiate", methods=["POST"])
def payments_initiate():
    auth = request.headers.get("Authorization","")
    data = None
    if auth.startswith("Bearer "):
        data = decode_token(auth.split(" ",1)[1])
    payload = request.get_json() or {}
    amount = float(payload.get("amount",0))
    provider = payload.get("provider","paystack")
    ref = "TXN" + str(int(datetime.datetime.utcnow().timestamp()))
    txs = load_json("transactions")
    tx = {"id": str(uuid.uuid4()), "user_id": data["sub"] if data else None, "provider": provider, "reference": ref, "amount": amount, "status": "initialized", "created_at": str(datetime.datetime.utcnow())}
    txs.append(tx); save_json("transactions", txs)
    return {"reference": ref, "payment_url": f"https://example-pay/{provider}/pay?ref={ref}"}

@app.route("/api/payments/verify", methods=["POST"])
def payments_verify():
    payload = request.get_json() or {}
    ref = payload.get("reference")
    txs = load_json("transactions")
    tx = next((t for t in txs if t["reference"]==ref), None)
    if not tx: return {"message":"not found"}, 404
    ok = os.environ.get("SIMULATE_SUCCESS_REFS","").split(",")
    tx["status"] = "success" if ref in ok else "pending"
    save_json("transactions", txs)
    return {"reference": tx["reference"], "status": tx["status"], "amount": tx["amount"]}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT",8000)), debug=True)
