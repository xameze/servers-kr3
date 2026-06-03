# FastAPI КР №3 — Технологии разработки серверных приложений

## Установка и запуск

```bash
pip install -r requirements.txt

# Скопируйте .env.example в .env и настройте переменные
cp .env.example .env

uvicorn app:app --reload
```

> **DEV-режим** (по умолчанию): `/docs` защищены Basic Auth (DOCS_USER / DOCS_PASSWORD).  
> **PROD-режим**: установите `MODE=PROD` в `.env` — все `/docs`, `/openapi.json`, `/redoc` возвращают 404.

---

## Маршруты

| Метод  | Путь                   | Задание | Описание |
|--------|------------------------|---------|----------|
| GET    | `/login/basic`         | 6.1/6.2 | Basic Auth, возвращает секретное сообщение |
| POST   | `/register`            | 6.2     | Регистрация (bcrypt, in-memory) |
| GET    | `/login`               | 6.2     | Basic Auth логин через Depends |
| POST   | `/jwt/login`           | 6.4     | Логин, возвращает JWT-токен |
| GET    | `/protected_resource`  | 6.4     | Защищённый маршрут (Bearer JWT) |
| POST   | `/v2/register`         | 6.5     | Регистрация с rate limit 1/мин |
| POST   | `/v2/login`            | 6.5     | Логин с rate limit 5/мин, JWT |
| POST   | `/rbac/login`          | 7.1     | Логин (роли: admin/user/guest) |
| GET    | `/rbac/resource`       | 7.1     | Доступ для всех (read) |
| POST   | `/rbac/resource`       | 7.1     | Только admin (create) |
| PUT    | `/rbac/resource/{id}`  | 7.1     | admin + user (update) |
| DELETE | `/rbac/resource/{id}`  | 7.1     | Только admin (delete) |
| POST   | `/sqlite/register`     | 8.1     | Регистрация в SQLite (raw SQL) |
| POST   | `/todos`               | 8.2     | Создать Todo |
| GET    | `/todos/{id}`          | 8.2     | Получить Todo |
| GET    | `/todos`               | 8.2     | Список всех Todo |
| PUT    | `/todos/{id}`          | 8.2     | Обновить Todo |
| DELETE | `/todos/{id}`          | 8.2     | Удалить Todo |

---

## Тестирование через curl

### 6.1 / 6.2 — Basic Auth
```bash
# Неверный пароль → 401
curl -u wrong:pass http://localhost:8000/login/basic

# Регистрация
curl -X POST http://localhost:8000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"user1","password":"correctpass"}'

# Успешный логин
curl -u user1:correctpass http://localhost:8000/login
```

### 6.3 — Docs в DEV-режиме
```bash
curl -u admin:secret http://localhost:8000/docs
curl http://localhost:8000/docs   # → 401
```

### 6.4 — JWT
```bash
# Получить токен
TOKEN=$(curl -s -X POST http://localhost:8000/jwt/login \
  -H "Content-Type: application/json" \
  -d '{"username":"user1","password":"correctpass"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# Доступ к защищённому маршруту
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/protected_resource
```

### 6.5 — Rate Limit
```bash
curl -X POST http://localhost:8000/v2/register \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"qwerty123"}'

curl -X POST http://localhost:8000/v2/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"qwerty123"}'
```

### 7.1 — RBAC
```bash
# Логин как admin
TOKEN=$(curl -s -X POST http://localhost:8000/rbac/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin_user","password":"adminpass"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/rbac/resource
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8000/rbac/resource

# Логин как guest — DELETE вернёт 403
TOKEN_GUEST=$(curl -s -X POST http://localhost:8000/rbac/login \
  -H "Content-Type: application/json" \
  -d '{"username":"guest_user","password":"guestpass"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

curl -X DELETE -H "Authorization: Bearer $TOKEN_GUEST" http://localhost:8000/rbac/resource/1
```

### 8.1 — SQLite register
```bash
curl -X POST http://localhost:8000/sqlite/register \
  -H "Content-Type: application/json" \
  -d '{"username":"test_user","password":"12345"}'
```

### 8.2 — CRUD Todo
```bash
# Создать
curl -X POST http://localhost:8000/todos \
  -H "Content-Type: application/json" \
  -d '{"title":"Buy groceries","description":"Milk, eggs, bread"}'

# Получить
curl http://localhost:8000/todos/1

# Обновить
curl -X PUT http://localhost:8000/todos/1 \
  -H "Content-Type: application/json" \
  -d '{"completed":true}'

# Удалить
curl -X DELETE http://localhost:8000/todos/1
```

---

## Встроенные пользователи для RBAC (задание 7.1)

| Username      | Password    | Роль  | Права            |
|---------------|-------------|-------|------------------|
| admin_user    | adminpass   | admin | create/read/update/delete |
| regular_user  | userpass    | user  | read/update      |
| guest_user    | guestpass   | guest | read             |
