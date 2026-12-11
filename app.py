import os, time, hashlib, base64, sqlite3
from functools import wraps
from flask import Flask, request, session, redirect, url_for, render_template, flash, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE=os.path.dirname(os.path.abspath(__file__))
DB=os.environ.get("DATABASE_PATH", os.path.join(HERE,"vault.db"))
FLAG=os.environ.get("FLAG","OXCODE{WEAK_VAULT_MINUTE_HASH_XOR_KEY}")
XOR_KEY=b"vault-7"  # Intentionally exposed in the browser bundle.
AES_KEY=hashlib.sha256(os.environ.get("AES_DECOY_SECRET","organizer-only-aes-decoy-secret").encode()).digest()
app=Flask(__name__); app.secret_key=os.environ.get("SESSION_SECRET","local-only-session-secret")

def connect():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c

def xor(data,key=XOR_KEY):
    return bytes(b ^ key[i%len(key)] for i,b in enumerate(data))

def xor_blob(s):
    return base64.b64encode(xor(s.encode())).decode()

def aes_blob(s):
    n=os.urandom(12); return base64.b64encode(n+AESGCM(AES_KEY).encrypt(n,s.encode(),None)).decode()

def minute_token(user,minute):
    # Deliberately weak: predictable MD5(username + Unix-minute timestamp).
    return hashlib.md5((user+str(minute)).encode()).hexdigest()

def init():
    c=connect()
    c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,password_hash TEXT,role TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY,owner_id INTEGER,title TEXT,xor_blob TEXT,aes_blob TEXT)")
    if not c.execute("SELECT id FROM users WHERE username='admin'").fetchone():
        # Admin password is random and never shown to participants.
        p=base64.urlsafe_b64encode(os.urandom(24)).decode()
        uid=c.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                      ("admin",generate_password_hash(p),"admin")).lastrowid
        c.execute("INSERT INTO notes(owner_id,title,xor_blob,aes_blob) VALUES(?,?,?,?)",
                  (uid,"Emergency Recovery Phrase",xor_blob(FLAG),aes_blob("AES decoy archive: correctly encrypted.")))
    c.commit(); c.close()

def auth(f):
    @wraps(f)
    def inner(*a,**k):
        if not session.get("uid"): return redirect(url_for("index"))
        return f(*a,**k)
    return inner

@app.context_processor
def context(): return {"current_username":session.get("username")}

@app.get("/")
def index():
    return redirect(url_for("dashboard")) if session.get("uid") else render_template("index.html")

@app.post("/register")
def register():
    u=request.form.get("username","").strip().lower(); p=request.form.get("password","")
    if not u.isalnum() or not 3<=len(u)<=24 or len(p)<8:
        flash("Use a 3–24 character alphanumeric username and an 8+ character password.","error"); return redirect("/")
    c=connect()
    try:
        uid=c.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",(u,generate_password_hash(p),"user")).lastrowid
        c.execute("INSERT INTO notes(owner_id,title,xor_blob,aes_blob) VALUES(?,?,?,?)",
                  (uid,"Welcome note",xor_blob("Your private notes belong here."),aes_blob("AES-GCM sample archive.")))
        c.commit(); session.update(uid=uid,username=u)
    except sqlite3.IntegrityError: flash("That username is already registered.","error")
    finally: c.close()
    return redirect("/dashboard")

@app.post("/login")
def login():
    u=request.form.get("username","").strip().lower(); p=request.form.get("password","")
    c=connect(); row=c.execute("SELECT * FROM users WHERE username=?",(u,)).fetchone(); c.close()
    if not row or not check_password_hash(row["password_hash"],p):
        flash("Invalid username or password.","error"); return redirect("/")
    session.update(uid=row["id"],username=row["username"]); return redirect("/dashboard")

@app.get("/logout")
def logout(): session.clear(); return redirect("/")

@app.route("/forgot",methods=["GET","POST"])
def forgot():
    if request.method=="POST":
        # Generic response; no account enumeration and no token disclosure.
        flash("If the account exists, recovery instructions have been prepared.","success")
    return render_template("forgot.html")

@app.route("/reset",methods=["GET","POST"])
def reset():
    u=request.values.get("username","").strip().lower(); t=request.values.get("token","")
    if request.method=="GET": return render_template("reset.html",username=u,token=t)
    p=request.form.get("password","")
    if len(p)<8: flash("Password must contain at least 8 characters.","error"); return redirect("/")
    now=int(time.time()//60)
    # Intentionally weak six-token window: current minute and previous five.
    if not any(t==minute_token(u,m) for m in range(now-5,now+1)):
        flash("Recovery token is invalid or expired.","error"); return redirect("/forgot")
    c=connect(); cur=c.execute("UPDATE users SET password_hash=? WHERE username=?",(generate_password_hash(p),u))
    c.commit(); changed=cur.rowcount; c.close()
    if not changed: flash("Recovery token is invalid or expired.","error"); return redirect("/forgot")
    flash("Password updated. Sign in with your new password.","success"); return redirect("/")

@app.get("/dashboard")
@auth
def dashboard():
    c=connect(); notes=c.execute("SELECT * FROM notes WHERE owner_id=?",(session["uid"],)).fetchall(); c.close()
    return render_template("dashboard.html",notes=notes)

@app.get("/api/notes/<int:nid>")
@auth
def note(nid):
    c=connect(); r=c.execute("SELECT * FROM notes WHERE id=? AND owner_id=?",(nid,session["uid"])).fetchone(); c.close()
    if not r: return jsonify(error="not_found"),404
    return jsonify(id=r["id"],title=r["title"],xor_blob=r["xor_blob"],aes_blob=r["aes_blob"],aes_algorithm="AES-256-GCM")

@app.get("/health")
def health(): return jsonify(status="ok",service="weak-vault")

init()
if __name__=="__main__": app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
