from pydantic import BaseModel
from typing import Optional


# ── Задание 6.2 ──────────────────────────────
class UserBase(BaseModel):
    username: str


class User(UserBase):
    password: str


class UserInDB(UserBase):
    hashed_password: str


# ── Задание 7.1 ──────────────────────────────
class UserWithRole(UserBase):
    password: str
    role: str = "user"  # admin | user | guest


class UserWithRoleInDB(UserBase):
    hashed_password: str
    role: str


# ── Задание 8.1 / 8.2 ──────────────────────────────
class TodoCreate(BaseModel):
    title: str
    description: Optional[str] = None


class TodoUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None
