import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Optional, Annotated

import jwt
from fastapi import (
    Depends, FastAPI, HTTPException, Request, Response, status
)
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from passlib.context import CryptContext
from dotenv import load_dotenv
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from models import User, UserInDB, UserWithRole, UserWithRoleInDB, TodoCreate, TodoUpdate
from database import get_db_connection, init_db

# ─────────────────────────────────────────────────────────────────
# Конфигурация окружения (задание 6.3)
# ─────────────────────────────────────────────────────────────────
load_dotenv()

MODE = os.getenv("MODE", "DEV").upper()
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "secret")

if MODE not in ("DEV", "PROD"):
    raise ValueError(f"Недопустимое значение MODE={MODE!r}. Допустимые: DEV, PROD")

# В PROD — отключаем встроенную документацию полностью
_docs_url = "/docs" if MODE == "DEV" else None
_redoc_url = None  # /redoc скрыт всегда (задание 6.3)
_openapi_url = "/openapi.json" if MODE == "DEV" else None

# ─────────────────────────────────────────────────────────────────
# Rate Limiter (задание 6.5)
# ─────────────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address, default_limits=[])

# ─────────────────────────────────────────────────────────────────
# Инициализация приложения
# ─────────────────────────────────────────────────────────────────
app = FastAPI(
    title="FastAPI КР3",
    docs_url=None,       # переопределяем вручную
    redoc_url=None,
    openapi_url=None,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Создаём таблицы БД при старте
init_db()

# ─────────────────────────────────────────────────────────────────
# Задание 6.3 — кастомные маршруты документации
# ─────────────────────────────────────────────────────────────────
security_basic = HTTPBasic()


def verify_docs_credentials(credentials: HTTPBasicCredentials = Depends(security_basic)):
    ok_user = secrets.compare_digest(credentials.username, DOCS_USER)
    ok_pass = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
    if not (ok_user and ok_pass):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


if MODE == "DEV":
    @app.get("/docs", include_in_schema=False)
    def custom_docs(username: str = Depends(verify_docs_credentials)):
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False)
    def custom_openapi(username: str = Depends(verify_docs_credentials)):
        return get_openapi(title=app.title, version="1.0.0", routes=app.routes)

else:  # PROD
    @app.get("/docs", include_in_schema=False)
    def docs_prod():
        raise HTTPException(status_code=404, detail="Not Found")

    @app.get("/openapi.json", include_in_schema=False)
    def openapi_prod():
        raise HTTPException(status_code=404, detail="Not Found")

    @app.get("/redoc", include_in_schema=False)
    def redoc_prod():
        raise HTTPException(status_code=404, detail="Not Found")


# ─────────────────────────────────────────────────────────────────
# Задание 6.1 — Basic Auth GET /login (простая версия)
# ─────────────────────────────────────────────────────────────────
SIMPLE_USERS = {"john": "doe", "alice": "wonderland"}


def check_basic_auth(credentials: HTTPBasicCredentials = Depends(security_basic)):
    stored_pass = SIMPLE_USERS.get(credentials.username)
    if stored_pass is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    if not secrets.compare_digest(credentials.password, stored_pass):
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


@app.get("/login/basic")
def login_basic(username: str = Depends(check_basic_auth)):
    return {"message": "You got my secret, welcome"}


# ─────────────────────────────────────────────────────────────────
# Задание 6.2 — хеширование паролей, /register + /login
# ─────────────────────────────────────────────────────────────────
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# In-memory БД: username -> UserInDB
fake_users_db: dict[str, UserInDB] = {}


def auth_user(credentials: HTTPBasicCredentials = Depends(security_basic)) -> UserInDB:
    """Зависимость: проверяет Basic-credentials через bcrypt."""
    # защита от тайминг-атак при поиске пользователя
    stored: Optional[UserInDB] = None
    for key, val in fake_users_db.items():
        if secrets.compare_digest(key, credentials.username):
            stored = val
            break

    if stored is None or not pwd_context.verify(credentials.password, stored.hashed_password):
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return stored


@app.post("/register")
def register(user: User):
    if user.username in fake_users_db:
        raise HTTPException(status_code=409, detail="User already exists")
    hashed = pwd_context.hash(user.password)
    fake_users_db[user.username] = UserInDB(
        username=user.username, hashed_password=hashed
    )
    return {"message": f"User '{user.username}' registered successfully"}


@app.get("/login")
def login(user_in_db: UserInDB = Depends(auth_user)):
    return {"message": f"Welcome, {user_in_db.username}!"}


# ─────────────────────────────────────────────────────────────────
# Задание 6.4 — JWT-аутентификация
# ─────────────────────────────────────────────────────────────────
JWT_SECRET = os.getenv("JWT_SECRET", "jwt-secret-change-me")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 30


def create_access_token(data: dict, expires_delta: timedelta = timedelta(minutes=JWT_EXPIRE_MINUTES)) -> str:
    payload = data.copy()
    payload["exp"] = datetime.now(timezone.utc) + expires_delta
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")


def get_current_user_jwt(request: Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = auth_header.split(" ", 1)[1]
    payload = decode_token(token)
    return payload.get("sub", "")


from pydantic import BaseModel as _BaseModel

class LoginBody(_BaseModel):
    username: str
    password: str


# In-memory БД для JWT (задание 6.4 — stub: всегда разрешает)
def authenticate_user_stub(username: str, password: str) -> bool:
    """Заглушка: проверяет fake_users_db (задание 6.2) или принимает любые данные."""
    stored = fake_users_db.get(username)
    if stored:
        return pwd_context.verify(password, stored.hashed_password)
    # fallback заглушка как требует задание
    import random
    return random.choice([True, False])


@app.post("/jwt/login")
def jwt_login(body: LoginBody):
    if not authenticate_user_stub(body.username, body.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": body.username})
    return {"access_token": token}


@app.get("/protected_resource")
def protected_resource(username: str = Depends(get_current_user_jwt)):
    return {"message": "Access granted", "user": username}


# ─────────────────────────────────────────────────────────────────
# Задание 6.5 — /register + /login с Rate Limiter (slowapi)
# ─────────────────────────────────────────────────────────────────
# Отдельная in-memory БД чтобы не смешивать с 6.2
users_db_65: dict[str, UserInDB] = {}


@app.post("/v2/register", status_code=201)
@limiter.limit("1/minute")
def register_v2(request: Request, body: LoginBody):
    # Поиск с защитой от тайминг-атак
    for key in users_db_65:
        if secrets.compare_digest(key, body.username):
            raise HTTPException(status_code=409, detail="User already exists")
    hashed = pwd_context.hash(body.password)
    users_db_65[body.username] = UserInDB(username=body.username, hashed_password=hashed)
    return {"message": "New user created"}


@app.post("/v2/login")
@limiter.limit("5/minute")
def login_v2(request: Request, body: LoginBody):
    stored: Optional[UserInDB] = None
    for key, val in users_db_65.items():
        if secrets.compare_digest(key, body.username):
            stored = val
            break
    if stored is None:
        raise HTTPException(status_code=404, detail="User not found")
    if not pwd_context.verify(body.password, stored.hashed_password):
        raise HTTPException(status_code=401, detail="Authorization failed")
    token = create_access_token({"sub": body.username})
    return {"access_token": token, "token_type": "bearer"}


# ─────────────────────────────────────────────────────────────────
# Задание 7.1 — RBAC (управление доступом на основе ролей)
# ─────────────────────────────────────────────────────────────────
ROLE_PERMISSIONS: dict[str, list[str]] = {
    "admin": ["create", "read", "update", "delete"],
    "user":  ["read", "update"],
    "guest": ["read"],
}

# In-memory БД для RBAC
rbac_users_db: dict[str, UserWithRoleInDB] = {
    "admin_user": UserWithRoleInDB(username="admin_user", hashed_password=pwd_context.hash("adminpass"), role="admin"),
    "regular_user": UserWithRoleInDB(username="regular_user", hashed_password=pwd_context.hash("userpass"), role="user"),
    "guest_user": UserWithRoleInDB(username="guest_user", hashed_password=pwd_context.hash("guestpass"), role="guest"),
}


def get_rbac_user(request: Request) -> UserWithRoleInDB:
    """Декодирует JWT и возвращает пользователя с ролью из rbac_users_db."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = auth_header.split(" ", 1)[1]
    payload = decode_token(token)
    username = payload.get("sub", "")
    user = rbac_users_db.get(username)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def require_permission(permission: str):
    def dep(user: UserWithRoleInDB = Depends(get_rbac_user)):
        allowed = ROLE_PERMISSIONS.get(user.role, [])
        if permission not in allowed:
            raise HTTPException(status_code=403, detail=f"Forbidden: requires '{permission}' permission")
        return user
    return dep


@app.post("/rbac/login")
def rbac_login(body: LoginBody):
    stored = rbac_users_db.get(body.username)
    if not stored or not pwd_context.verify(body.password, stored.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": body.username})
    return {"access_token": token, "token_type": "bearer", "role": stored.role}


@app.get("/rbac/resource")
def rbac_protected(user: UserWithRoleInDB = Depends(require_permission("read"))):
    return {"message": f"Welcome, {user.username}! Your role: {user.role}"}


@app.post("/rbac/resource")
def rbac_create(user: UserWithRoleInDB = Depends(require_permission("create"))):
    return {"message": f"Resource created by {user.username} (admin only)"}


@app.put("/rbac/resource/{item_id}")
def rbac_update(item_id: int, user: UserWithRoleInDB = Depends(require_permission("update"))):
    return {"message": f"Resource {item_id} updated by {user.username}"}


@app.delete("/rbac/resource/{item_id}")
def rbac_delete(item_id: int, user: UserWithRoleInDB = Depends(require_permission("delete"))):
    return {"message": f"Resource {item_id} deleted by {user.username} (admin only)"}


# ─────────────────────────────────────────────────────────────────
# Задание 8.1 — SQLite: POST /register (raw SQL, без SQLAlchemy)
# ─────────────────────────────────────────────────────────────────
@app.post("/sqlite/register")
def sqlite_register(user: LoginBody):
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (user.username, user.password),
        )
        conn.commit()
    finally:
        conn.close()
    return {"message": "User registered successfully!"}


# ─────────────────────────────────────────────────────────────────
# Задание 8.2 — CRUD для Todo (SQLite)
# ─────────────────────────────────────────────────────────────────
def row_to_todo(row) -> dict:
    return {
        "id": row["id"],
        "title": row["title"],
        "description": row["description"],
        "completed": bool(row["completed"]),
    }


@app.post("/todos", status_code=201)
def create_todo(todo: TodoCreate):
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "INSERT INTO todos (title, description, completed) VALUES (?, ?, 0)",
            (todo.title, todo.description),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (cursor.lastrowid,)).fetchone()
    finally:
        conn.close()
    return row_to_todo(row)


@app.get("/todos/{todo_id}")
def get_todo(todo_id: int):
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Todo not found")
    return row_to_todo(row)


@app.get("/todos")
def list_todos():
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM todos").fetchall()
    finally:
        conn.close()
    return [row_to_todo(r) for r in rows]


@app.put("/todos/{todo_id}")
def update_todo(todo_id: int, update: TodoUpdate):
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Todo not found")
        current = row_to_todo(row)
        new_title = update.title if update.title is not None else current["title"]
        new_desc  = update.description if update.description is not None else current["description"]
        new_done  = int(update.completed) if update.completed is not None else int(current["completed"])
        conn.execute(
            "UPDATE todos SET title=?, description=?, completed=? WHERE id=?",
            (new_title, new_desc, new_done, todo_id),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    finally:
        conn.close()
    return row_to_todo(row)


@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int):
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Todo not found")
        conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
        conn.commit()
    finally:
        conn.close()
    return {"message": f"Todo {todo_id} deleted successfully"}
