"""лапаДом — серверная часть (Flask + SQLite).

Запуск:  python app.py   →   http://127.0.0.1:5000
"""
import hashlib
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, g, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

from seed_data import APPLICATIONS, PETS

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("LAPADOM_DB", os.path.join(BASE_DIR, "lapadom.db"))
ADMIN_LOGIN = "moderator"
ADMIN_PASSWORD = os.environ.get("LAPADOM_ADMIN_PASSWORD", "lapadom2024")
TOKEN_TTL = 8 * 60 * 60          # время жизни токена, секунд
STATUSES = ("new", "approved", "rejected")
MAX_LOGIN_FAILS, LOGIN_WINDOW = 5, 60   # не более 5 неудачных входов в минуту с одного IP

app = Flask(__name__, static_folder=os.path.join(BASE_DIR, "static"), static_url_path="/static")
app.json.ensure_ascii = False
_login_fails = {}

SCHEMA = """
CREATE TABLE IF NOT EXISTS pets (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('dog','cat')),
    breed TEXT NOT NULL, gender TEXT NOT NULL CHECK (gender IN ('male','female')),
    age TEXT NOT NULL, price INTEGER NOT NULL, img TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pet_id INTEGER NOT NULL REFERENCES pets(id),
    applicant TEXT NOT NULL, phone TEXT NOT NULL, message TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','approved','rejected'))
);
CREATE TABLE IF NOT EXISTS admins (login TEXT PRIMARY KEY, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, login TEXT NOT NULL, expires_at INTEGER NOT NULL
);
"""


# ---------- База данных ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def iso_utc(dt=None):
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    if not db.execute("SELECT 1 FROM pets").fetchone():
        db.executemany(
            "INSERT INTO pets (id,name,type,breed,gender,age,price,img) VALUES (:id,:name,:type,:breed,:gender,:age,:price,:img)",
            PETS)
    if not db.execute("SELECT 1 FROM admins").fetchone():
        db.execute("INSERT INTO admins VALUES (?,?)", (ADMIN_LOGIN, generate_password_hash(ADMIN_PASSWORD)))
    if not db.execute("SELECT 1 FROM applications").fetchone():
        now = datetime.now(timezone.utc)
        for aid, pet_id, name, phone, msg, mins, status in APPLICATIONS:
            db.execute(
                "INSERT INTO applications (id,pet_id,applicant,phone,message,created_at,status) VALUES (?,?,?,?,?,?,?)",
                (aid, pet_id, name, phone, msg, iso_utc(now - timedelta(minutes=mins)), status))
    db.commit()
    db.close()


# ---------- Вспомогательные функции ----------
def error(message, code):
    return jsonify({"error": message}), code


def pet_to_dict(r):
    return {"id": r["id"], "name": r["name"], "type": r["type"], "breed": r["breed"],
            "gender": r["gender"], "age": r["age"], "priceValue": r["price"],
            "price": f"{r['price']:,}".replace(",", " ") + " ₽", "img": r["img"]}


APP_SELECT = ("SELECT a.*, p.name AS pet_name, p.breed AS pet_breed, p.img AS pet_img "
              "FROM applications a JOIN pets p ON p.id = a.pet_id")


def app_to_dict(r):
    return {"id": r["id"], "petId": r["pet_id"], "petName": r["pet_name"], "petBreed": r["pet_breed"],
            "petImg": r["pet_img"], "applicant": r["applicant"], "phone": r["phone"],
            "message": r["message"], "createdAt": r["created_at"], "status": r["status"]}


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def require_admin(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        token = header[7:].strip() if header.startswith("Bearer ") else ""
        row = None
        if token:
            row = get_db().execute("SELECT login, expires_at FROM sessions WHERE token_hash = ?",
                                   (token_hash(token),)).fetchone()
        if not row or row["expires_at"] < time.time():
            return error("Требуется вход модератора", 401)
        g.token_hash = token_hash(token)
        return view(*args, **kwargs)
    return wrapper


# ---------- Публичное API ----------
@app.get("/api/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/api/pets")
def list_pets():
    sql, params = "SELECT * FROM pets WHERE 1=1", []
    for field in ("type", "gender", "breed"):
        value = request.args.get(field)
        if value and value != "all":
            sql += f" AND {field} = ?"
            params.append(value)
    rows = get_db().execute(sql + " ORDER BY id", params).fetchall()
    return jsonify([pet_to_dict(r) for r in rows])


@app.get("/api/pets/<int:pet_id>")
def get_pet(pet_id):
    row = get_db().execute("SELECT * FROM pets WHERE id = ?", (pet_id,)).fetchone()
    return jsonify(pet_to_dict(row)) if row else error("Питомец не найден", 404)


@app.post("/api/applications")
def create_application():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Ожидается JSON", 400)
    applicant = str(data.get("applicant", "")).strip()
    phone = str(data.get("phone", "")).strip()
    message = str(data.get("message", "")).strip() or "Без комментария"
    if not 2 <= len(applicant) <= 80:
        return error("Имя должно содержать от 2 до 80 символов", 400)
    if not re.fullmatch(r"[\d\s()+\-]+", phone) or not 10 <= len(re.sub(r"\D", "", phone)) <= 15:
        return error("Введите корректный номер телефона", 400)
    if len(message) > 1000:
        return error("Комментарий не длиннее 1000 символов", 400)
    try:
        pet_id = int(data.get("petId"))
    except (TypeError, ValueError):
        return error("Не указан питомец", 400)
    db = get_db()
    if not db.execute("SELECT 1 FROM pets WHERE id = ?", (pet_id,)).fetchone():
        return error("Питомец не найден", 404)
    cur = db.execute(
        "INSERT INTO applications (pet_id,applicant,phone,message,created_at) VALUES (?,?,?,?,?)",
        (pet_id, applicant, phone, message, iso_utc()))
    db.commit()
    row = db.execute(APP_SELECT + " WHERE a.id = ?", (cur.lastrowid,)).fetchone()
    return jsonify(app_to_dict(row)), 201


# ---------- Авторизация модератора ----------
@app.post("/api/login")
def login():
    ip, now = request.remote_addr or "?", time.time()
    fails = [t for t in _login_fails.get(ip, []) if now - t < LOGIN_WINDOW]
    if len(fails) >= MAX_LOGIN_FAILS:
        return error("Слишком много попыток. Подождите минуту", 429)
    data = request.get_json(silent=True) or {}
    login_name = str(data.get("login", "")).strip().lower()
    row = get_db().execute("SELECT * FROM admins WHERE login = ?", (login_name,)).fetchone()
    if not row or not check_password_hash(row["password_hash"], str(data.get("password", ""))):
        _login_fails[ip] = fails + [now]
        return error("Неверный логин или пароль", 401)
    _login_fails.pop(ip, None)
    token = secrets.token_urlsafe(32)
    db = get_db()
    db.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
    db.execute("INSERT INTO sessions VALUES (?,?,?)", (token_hash(token), login_name, int(now + TOKEN_TTL)))
    db.commit()
    return jsonify({"token": token, "expiresIn": TOKEN_TTL})


@app.post("/api/logout")
@require_admin
def logout():
    db = get_db()
    db.execute("DELETE FROM sessions WHERE token_hash = ?", (g.token_hash,))
    db.commit()
    return jsonify({"ok": True})


# ---------- API модератора ----------
@app.get("/api/applications")
@require_admin
def list_applications():
    status = request.args.get("status")
    sql, params = APP_SELECT, []
    if status:
        if status not in STATUSES:
            return error("Неизвестный статус", 400)
        sql += " WHERE a.status = ?"
        params.append(status)
    rows = get_db().execute(sql + " ORDER BY a.created_at DESC, a.id DESC", params).fetchall()
    return jsonify([app_to_dict(r) for r in rows])


@app.patch("/api/applications/<int:app_id>")
@require_admin
def update_application(app_id):
    data = request.get_json(silent=True) or {}
    status = data.get("status")
    if status not in STATUSES:
        return error("Статус: new, approved или rejected", 400)
    db = get_db()
    cur = db.execute("UPDATE applications SET status = ? WHERE id = ?", (status, app_id))
    db.commit()
    if cur.rowcount == 0:
        return error("Заявка не найдена", 404)
    row = db.execute(APP_SELECT + " WHERE a.id = ?", (app_id,)).fetchone()
    return jsonify(app_to_dict(row))


# ---------- Сайт и ошибки ----------
@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.errorhandler(404)
def not_found(_e):
    return error("Не найдено", 404) if request.path.startswith("/api/") else ("Страница не найдена", 404)


@app.errorhandler(405)
def bad_method(_e):
    return error("Метод не поддерживается", 405)


@app.errorhandler(500)
def server_error(_e):
    return error("Внутренняя ошибка сервера", 500)


init_db()

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)))
