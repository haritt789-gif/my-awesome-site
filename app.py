import hashlib
import logging
import os
import random
import re
import secrets
import ssl
import smtplib
import sqlite3
import time as time_module
import traceback
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

app = FastAPI()
_BASE_DIR = Path(__file__).resolve().parent
# Файл .env рядом с app.py должен перекрывать устаревшие SMTP_* из системного окружения Windows.
_env_path = _BASE_DIR / ".env"
_env_applied = load_dotenv(_env_path, override=True)
logging.getLogger("shop").info(
    "Config: .env path=%s exists=%s applied=%s",
    _env_path,
    _env_path.is_file(),
    _env_applied,
)

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

DB_PATH = Path("shop.db")
CODE_TTL_MINUTES = 10
RESET_CODE_TTL_MINUTES = 15

_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)
_CSRF_TOKENS: dict[str, float] = {}


def _rate_limited(request: Request, route_key: str, max_events: int = 25, window_sec: int = 60) -> bool:
    ip = (request.client.host if request.client else "na") + ":" + route_key
    now = time_module.time()
    dq = _RATE_BUCKETS[ip]
    while dq and dq[0] < now - window_sec:
        dq.popleft()
    if len(dq) >= max_events:
        return True
    dq.append(now)
    return False


def new_csrf_token() -> str:
    t = secrets.token_urlsafe(32)
    _CSRF_TOKENS[t] = time_module.time()
    return t


def consume_csrf_token(token: str) -> bool:
    if not token or token not in _CSRF_TOKENS:
        return False
    if time_module.time() - _CSRF_TOKENS[token] > 3600:
        del _CSRF_TOKENS[token]
        return False
    del _CSRF_TOKENS[token]
    return True


def verify_user_credentials(email: str, password: str) -> tuple[bool, str | None]:
    email = (email or "").strip()
    if not email:
        return False, None
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT name, password FROM users WHERE lower(email) = lower(?)", (email,))
    row = cursor.fetchone()
    conn.close()
    if not row or row["password"] != hash_password(password):
        return False, None
    return True, row["name"]


def create_stripe_checkout_url(
    request: Request,
    order_id: int,
    total_sum: int,
    label: str,
) -> str | None:
    key = (os.getenv("STRIPE_SECRET_KEY") or "").strip()
    if not key.startswith("sk_"):
        return None
    base = str(request.base_url).rstrip("/")
    success_url = f"{base}/order/{order_id}?paid=1"
    cancel_url = f"{base}/?checkout=cancel"
    data: dict[str, Any] = {
        "mode": "payment",
        "success_url": success_url,
        "cancel_url": cancel_url,
        "client_reference_id": str(order_id),
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "uzs",
        "line_items[0][price_data][unit_amount]": str(max(50, int(total_sum))),
        "line_items[0][price_data][product_data][name]": label[:120],
    }
    try:
        r = httpx.post(
            "https://api.stripe.com/v1/checkout/sessions",
            data=data,
            auth=(key, ""),
            timeout=30.0,
        )
        if r.status_code >= 400:
            return None
        payload = r.json()
        return str(payload.get("url") or "")
    except Exception:
        return None


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def final_price_int(price_sum: int, discount_percent: int) -> int:
    if discount_percent and discount_percent > 0:
        return price_sum * (100 - discount_percent) // 100
    return price_sum


def product_row_to_dict(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["final_price"] = final_price_int(d["price_sum"], d["discount_percent"])
    return d


def _smtp_failure_hint(exc: BaseException) -> str:
    """Короткая подсказка для ответа API без сырого SMTP-текста, если возможно."""
    auth_hint = (
        "Почтовый сервер отклонил логин или пароль. "
        "Для Gmail: включите двухэтапную аутентификацию и создайте «Пароль приложения» "
        "(16 символов), укажите его в SMTP_PASSWORD без пробелов в начале/конце; "
        "обычный пароль от аккаунта не подойдёт. "
        "Проверьте, что SMTP_USER совпадает с адресом аккаунта, для которого создан пароль приложения."
    )
    try:
        tb_text = "".join(traceback.format_exception(exc)).lower()
    except (TypeError, ValueError):
        tb_text = str(exc).lower()
    if "535" in tb_text and (
        "password not accepted" in tb_text
        or "username and password" in tb_text
        or "badcredentials" in tb_text.replace(" ", "")
    ):
        return auth_hint
    chain: list[BaseException] = []
    e: BaseException | None = exc
    while e is not None and e not in chain:
        chain.append(e)
        e = e.__cause__ or e.__context__

    for err in chain:
        if isinstance(err, smtplib.SMTPAuthenticationError):
            return auth_hint
        if isinstance(err, smtplib.SMTPResponseException):
            code = getattr(err, "smtp_code", None)
            if code == 535:
                return auth_hint
        s = str(err).lower()
        if "535" in s and (
            "password not accepted" in s
            or "username and password" in s
            or "badcredentials" in s.replace(" ", "")
        ):
            return auth_hint

    if isinstance(exc, (TimeoutError, OSError)):
        return "Не удалось соединиться с SMTP (сеть, файрвол или неверный хост/порт)."
    blob = " ".join(str(x) for x in chain).lower()
    if "535" in blob and (
        "badcredentials" in blob.replace(" ", "")
        or "password not accepted" in blob
        or "username and password" in blob
    ):
        return auth_hint
    return ""


def send_email_code(recipient_email: str, code: str, purpose: str = "register") -> None:
    if os.getenv("MAIL_LOG_CODE", "").lower() in ("1", "true", "yes"):
        logging.getLogger("shop.mail").warning(
            "MAIL_LOG_CODE: письмо не отправлялось; получатель=%s purpose=%s code=%s",
            recipient_email,
            purpose,
            code,
        )
        return

    smtp_host = os.getenv("SMTP_HOST")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_user = (os.getenv("SMTP_USER") or "").strip()
    smtp_password = (os.getenv("SMTP_PASSWORD") or "").strip()
    smtp_from = (os.getenv("SMTP_FROM", smtp_user or "")).strip()
    smtp_use_tls = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
    smtp_use_ssl = os.getenv("SMTP_USE_SSL", "").lower() in ("1", "true", "yes") or smtp_port == 465

    if not smtp_host or not smtp_user or not smtp_password or not smtp_from:
        raise RuntimeError(
            "SMTP не настроен. Укажите SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD и SMTP_FROM."
        )

    message = EmailMessage()
    if purpose == "reset":
        message["Subject"] = "Сброс пароля Avelin"
        body = (
            f"Ваш код для сброса пароля: {code}\n"
            f"Код действует {RESET_CODE_TTL_MINUTES} минут.\n"
            "Если вы не запрашивали сброс, проигнорируйте это письмо."
        )
    else:
        message["Subject"] = "Код подтверждения регистрации"
        body = f"Ваш код подтверждения: {code}\nКод действует {CODE_TTL_MINUTES} минут."
    message["From"] = smtp_from
    message["To"] = recipient_email
    message.set_content(body)

    ctx = ssl.create_default_context()
    if smtp_use_ssl:
        with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=20, context=ctx) as smtp:
            smtp.login(smtp_user, smtp_password)
            smtp.send_message(message)
    else:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=20) as smtp:
            smtp.ehlo()
            if smtp_use_tls:
                smtp.starttls(context=ctx)
                smtp.ehlo()
            smtp.login(smtp_user, smtp_password)
            smtp.send_message(message)


def backfill_product_brands(cursor: sqlite3.Cursor) -> None:
    """Заполняет бренд для существующих строк после миграции."""
    pairs = [
        ("Avelin Mini Crossbody", "Avelin"),
        ("Luna Soft Tote", "Luna"),
        ("Noir Barrel", "Noir"),
        ("Sienna Fold", "Sienna"),
        ("Merlot Chain", "Merlot"),
        ("Cloud Hobo", "Cloud"),
        ("Jet City Backpack", "Jet City"),
        ("Azure Box", "Azure"),
        ("Rose Petal Bucket", "Rose Atelier"),
        ("Olive Wander", "Olive"),
        ("Pearl Satchel", "Pearl"),
        ("Graphite Minimal", "Graphite"),
        ("Sunbeam Woven", "Sunbeam"),
        ("Ink Editor", "Ink"),
        ("Clay Saddle", "Clay"),
        ("Steel Frame", "Steel Works"),
        ("Honey Mini Tote", "Honey"),
        ("Moonlight Clutch", "Moonlight"),
    ]
    for name, brand in pairs:
        cursor.execute("UPDATE products SET brand = ? WHERE name = ?", (brand, name))


def seed_products(cursor: sqlite3.Cursor) -> None:
    placeholder = "/static/img/product-placeholder.svg"
    rows = [
        (
            "Avelin Mini Crossbody",
            "Avelin",
            "Компактная сумка через плечо на каждый день.",
            185_000,
            "Натуральная кожа",
            "Чёрный",
            "20×14×6 см",
            "Молния",
            placeholder,
            1,
            0,
            24,
            1,
        ),
        (
            "Luna Soft Tote",
            "Luna",
            "Мягкий шоппер со съёмным ремнём.",
            320_000,
            "Замша + кожа",
            "Пудра",
            "32×26×14 см",
            "Кнопка",
            placeholder,
            1,
            10,
            12,
            1,
        ),
        (
            "Noir Barrel",
            "Noir",
            "Форма «цилиндр», лаконичный силуэт.",
            265_000,
            "Экокожа",
            "Чёрный",
            "26×18×13 см",
            "Молния",
            placeholder,
            0,
            15,
            40,
            1,
        ),
        (
            "Sienna Fold",
            "Sienna",
            "Складывающийся клатч с карманами.",
            145_000,
            "Текстиль + кожа",
            "Коричневый",
            "24×15×5 см",
            "Магнит",
            placeholder,
            0,
            0,
            8,
            0,
        ),
        (
            "Merlot Chain",
            "Merlot",
            "Вечерняя сумка на цепочке.",
            210_000,
            "Кожа козы",
            "Бордо",
            "22×13×7 см",
            "Рамочный замок",
            placeholder,
            1,
            20,
            15,
            1,
        ),
        (
            "Cloud Hobo",
            "Cloud",
            "Хобо-сумка объёмная, лёгкая.",
            295_000,
            "Спилок",
            "Слоновая кость",
            "35×28×15 см",
            "Молния",
            placeholder,
            0,
            5,
            18,
            0,
        ),
        (
            "Jet City Backpack",
            "Jet City",
            "Городской рюкзак с RFID-карманом.",
            350_000,
            "Нейлон + кожа",
            "Графит",
            "40×32×14 см",
            "Молния",
            placeholder,
            1,
            0,
            30,
            1,
        ),
        (
            "Azure Box",
            "Azure",
            "Жёсткий короб, подходит под планшет.",
            280_000,
            "Лакированная кожа",
            "Синий",
            "29×21×11 см",
            "Замок",
            placeholder,
            0,
            12,
            22,
            0,
        ),
        (
            "Rose Petal Bucket",
            "Rose Atelier",
            "Ведёрко с утяжкой верха.",
            240_000,
            "Кожа телёнка",
            "Розовый",
            "22×22×13 см",
            "Утяжка",
            placeholder,
            1,
            0,
            10,
            1,
        ),
        (
            "Olive Wander",
            "Olive",
            "Сумка путешественника среднего размера.",
            310_000,
            "Плотный хлопок",
            "Оливковый",
            "34×26×13 см",
            "Молния",
            placeholder,
            0,
            18,
            14,
            0,
        ),
        (
            "Pearl Satchel",
            "Pearl",
            "Сэтчел со строгой формой и ручкой.",
            330_000,
            "Кожа наппа",
            "Молочный",
            "30×21×11 см",
            "Поворотный замок",
            placeholder,
            0,
            8,
            20,
            1,
        ),
        (
            "Graphite Minimal",
            "Graphite",
            "Минималистичная конструкция без лишней фурнитуры.",
            198_000,
            "Полиуретан",
            "Серый",
            "26×17×9 см",
            "Магниты",
            placeholder,
            1,
            0,
            50,
            0,
        ),
        (
            "Sunbeam Woven",
            "Sunbeam",
            "Плетёная летняя модель.",
            175_000,
            "Ротанг + текстиль",
            "Бежевый",
            "28×22×11 см",
            "Завязки",
            placeholder,
            0,
            0,
            9,
            0,
        ),
        (
            "Ink Editor",
            "Ink",
            "Деловая сумка под документы A4.",
            345_000,
            "Зернистая кожа",
            "Чернильный синий",
            "36×29×11 см",
            "Молния",
            placeholder,
            1,
            7,
            16,
            1,
        ),
        (
            "Clay Saddle",
            "Clay",
            "Седельная форма на широком ремне.",
            227_000,
            "Спилок",
            "Глина",
            "26×18×10 см",
            "Крышка",
            placeholder,
            0,
            22,
            11,
            0,
        ),
        (
            "Steel Frame",
            "Steel Works",
            "Металлический каркас, текстильное тело.",
            255_000,
            "Сталь + текстиль",
            "Серебристый акцент",
            "28×21×13 см",
            "Основной замок",
            placeholder,
            1,
            0,
            7,
            0,
        ),
        (
            "Honey Mini Tote",
            "Honey",
            "Компактный шоппер с короткой ручкой.",
            190_000,
            "Спилок",
            "Мёд",
            "24×21×11 см",
            "Молния",
            placeholder,
            0,
            10,
            25,
            1,
        ),
        (
            "Moonlight Clutch",
            "Moonlight",
            "Клатч с ремешком на запястье.",
            160_000,
            "Экокожа",
            "Индиго",
            "18×11×5 см",
            "Молния",
            placeholder,
            0,
            0,
            13,
            0,
        ),
    ]
    now = datetime.now(timezone.utc).isoformat()
    for r in rows:
        cursor.execute(
            """
            INSERT INTO products (
                name, brand, description, price_sum, material, color, size_cm, closure,
                image_url, is_new, discount_percent, stock_qty, is_popular, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (*r, now),
        )

    demo_reviews = [
        (
            "Elena",
            5,
            "Качество кожи приятное, доставили быстро.",
        ),
        (
            "Kate",
            4,
            "Фурнитура аккуратная, цвет как на сайте.",
        ),
    ]
    cursor.execute("SELECT id FROM products LIMIT 5")
    pids = [row[0] for row in cursor.fetchall()]
    for pid in pids:
        for auth, rt, txt in demo_reviews:
            cursor.execute(
                """
                INSERT INTO reviews(product_id, author_name, rating, text, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (pid, auth, rt, txt, now),
            )


def init_db() -> None:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            email TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            password TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS verification_codes (
            email TEXT PRIMARY KEY,
            code TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            brand TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL,
            price_sum INTEGER NOT NULL,
            material TEXT NOT NULL,
            color TEXT NOT NULL,
            size_cm TEXT NOT NULL,
            closure TEXT NOT NULL,
            image_url TEXT NOT NULL,
            is_new INTEGER NOT NULL DEFAULT 0,
            discount_percent INTEGER NOT NULL DEFAULT 0,
            stock_qty INTEGER NOT NULL DEFAULT 0,
            is_popular INTEGER NOT NULL DEFAULT 0,
            is_exclusive INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_name TEXT NOT NULL,
            customer_email TEXT,
            account_email TEXT,
            delivery_address TEXT NOT NULL DEFAULT '',
            customer_phone TEXT NOT NULL DEFAULT '',
            delivery_method TEXT NOT NULL DEFAULT 'courier',
            order_comment TEXT NOT NULL DEFAULT '',
            payment_method TEXT NOT NULL DEFAULT 'card',
            stripe_session_id TEXT,
            payment_card_last4 TEXT NOT NULL DEFAULT '',
            payment_card_holder TEXT NOT NULL DEFAULT '',
            payment_card_expiry TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            total_sum INTEGER NOT NULL
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS password_reset_codes (
            email TEXT PRIMARY KEY COLLATE NOCASE,
            code TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS order_lines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            product_name TEXT NOT NULL,
            qty INTEGER NOT NULL,
            unit_price INTEGER NOT NULL,
            line_total INTEGER NOT NULL,
            FOREIGN KEY (order_id) REFERENCES orders(id)
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            author_name TEXT NOT NULL,
            rating INTEGER NOT NULL,
            text TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (product_id) REFERENCES products(id)
        )
        """
    )
    conn.commit()

    cursor.execute("PRAGMA table_info(reviews)")
    _review_cols = [row[1] for row in cursor.fetchall()]
    if "edit_token" not in _review_cols:
        cursor.execute("ALTER TABLE reviews ADD COLUMN edit_token TEXT")
        conn.commit()
    if "author_email" not in _review_cols:
        cursor.execute("ALTER TABLE reviews ADD COLUMN author_email TEXT")
        conn.commit()

    cursor.execute("PRAGMA table_info(products)")
    _product_cols = [row[1] for row in cursor.fetchall()]
    if "is_exclusive" not in _product_cols:
        cursor.execute(
            "ALTER TABLE products ADD COLUMN is_exclusive INTEGER NOT NULL DEFAULT 0"
        )
        conn.commit()
    if "brand" not in _product_cols:
        cursor.execute("ALTER TABLE products ADD COLUMN brand TEXT NOT NULL DEFAULT ''")
        conn.commit()
        backfill_product_brands(cursor)
        conn.commit()

    cursor.execute("PRAGMA table_info(orders)")
    _ord_cols = [row[1] for row in cursor.fetchall()]
    for _col, _sql in (
        ("account_email", "ALTER TABLE orders ADD COLUMN account_email TEXT"),
        ("delivery_method", "ALTER TABLE orders ADD COLUMN delivery_method TEXT NOT NULL DEFAULT 'courier'"),
        ("order_comment", "ALTER TABLE orders ADD COLUMN order_comment TEXT NOT NULL DEFAULT ''"),
        ("payment_method", "ALTER TABLE orders ADD COLUMN payment_method TEXT NOT NULL DEFAULT 'card'"),
        ("stripe_session_id", "ALTER TABLE orders ADD COLUMN stripe_session_id TEXT"),
    ):
        if _col not in _ord_cols:
            cursor.execute(_sql)
            conn.commit()

    cursor.execute("SELECT COUNT(*) AS c FROM products")
    if cursor.fetchone()["c"] == 0:
        seed_products(cursor)
        conn.commit()

    cursor.execute(
        """
        UPDATE products SET is_exclusive = 1 WHERE name IN (
            'Luna Soft Tote',
            'Merlot Chain',
            'Pearl Satchel',
            'Ink Editor',
            'Honey Mini Tote',
            'Jet City Backpack'
        )
        """
    )
    conn.commit()

    conn.close()


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT * FROM products WHERE is_popular = 1
        ORDER BY id LIMIT 12
        """
    )
    popular_products = [product_row_to_dict(r) for r in cursor.fetchall()]
    cursor.execute(
        """
        SELECT * FROM products WHERE discount_percent > 0
        ORDER BY discount_percent DESC, id LIMIT 24
        """
    )
    sale_products = [product_row_to_dict(r) for r in cursor.fetchall()]
    cursor.execute(
        """
        SELECT * FROM products WHERE is_exclusive = 1
        ORDER BY id LIMIT 24
        """
    )
    exclusive_products = [product_row_to_dict(r) for r in cursor.fetchall()]
    conn.close()
    catalog_tab_default = "all"
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "popular_products": popular_products,
            "sale_products": sale_products,
            "exclusive_products": exclusive_products,
            "catalog_tab_default": catalog_tab_default,
        },
    )


def _filters_sql(params: dict) -> tuple[list, list]:
    clauses: list[str] = ["1=1"]
    values: list = []
    if params.get("q"):
        raw = str(params["q"]).strip().lower()
        tokens = [t for t in raw.split() if t and t.replace("%", "")]
        for tok in tokens:
            needle = "%" + tok.replace("%", "") + "%"
            clauses.append(
                "("
                "LOWER(name) LIKE ? OR LOWER(COALESCE(brand, '')) LIKE ? OR LOWER(description) LIKE ? OR "
                "LOWER(material) LIKE ? OR LOWER(color) LIKE ? OR LOWER(size_cm) LIKE ? OR LOWER(closure) LIKE ?"
                ")"
            )
            values.extend([needle, needle, needle, needle, needle, needle, needle])
    if params.get("brand"):
        clauses.append("LOWER(TRIM(COALESCE(brand, ''))) = LOWER(TRIM(?))")
        values.append(params["brand"])
    if params.get("color"):
        clauses.append("color = ?")
        values.append(params["color"])
    if params.get("size"):
        clauses.append("size_cm = ?")
        values.append(params["size"])
    if params.get("min_price") is not None:
        clauses.append("(price_sum * (100 - COALESCE(discount_percent, 0)) / 100) >= ?")
        values.append(int(params["min_price"]))
    if params.get("max_price") is not None:
        clauses.append("(price_sum * (100 - COALESCE(discount_percent, 0)) / 100) <= ?")
        values.append(int(params["max_price"]))
    if params.get("in_stock_only"):
        clauses.append("stock_qty > 0")
    if params.get("popular_only"):
        clauses.append("is_popular = 1")
    return clauses, values


@app.get("/api/products/meta")
async def api_products_meta():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM products")
    rows = cursor.fetchall()
    conn.close()
    if not rows:
        return {
            "colors": [],
            "sizes": [],
            "price_min": 0,
            "price_max": 0,
        }
    finals = []
    colors = set()
    sizes = set()
    for r in rows:
        d = dict(r)
        finals.append(final_price_int(d["price_sum"], d["discount_percent"]))
        colors.add(d["color"])
        sizes.add(d["size_cm"])
    return {
        "colors": sorted(colors),
        "sizes": sorted(sizes),
        "brands": sorted({(dict(r).get("brand") or "").strip() for r in rows if (dict(r).get("brand") or "").strip()}),
        "price_min": min(finals),
        "price_max": max(finals),
    }


@app.get("/api/products")
async def api_products(
    q: str = "",
    brand: str = "",
    color: str = "",
    size: str = "",
    min_price: int | None = None,
    max_price: int | None = None,
    in_stock: int = 0,
    popular: int = 0,
    sort: str = "name",
    page: int = 1,
    per_page: int = 12,
):
    page = max(1, page)
    per_page = min(max(1, per_page), 48)

    filt = {}
    if q.strip():
        filt["q"] = q.strip()
    if brand.strip():
        filt["brand"] = brand.strip()
    if color.strip():
        filt["color"] = color.strip()
    if size.strip():
        filt["size"] = size.strip()
    if min_price is not None:
        filt["min_price"] = min_price
    if max_price is not None:
        filt["max_price"] = max_price
    if in_stock:
        filt["in_stock_only"] = True
    if popular:
        filt["popular_only"] = True

    clauses, values = _filters_sql(filt)
    where_sql = " AND ".join(clauses)

    sort_safe = sort if sort in ("name", "price_asc", "price_desc", "new") else "name"
    if sort_safe == "name":
        order_sql = "name COLLATE NOCASE ASC"
    elif sort_safe == "price_asc":
        order_sql = "(price_sum * (100 - COALESCE(discount_percent, 0)) / 100) ASC"
    elif sort_safe == "price_desc":
        order_sql = "(price_sum * (100 - COALESCE(discount_percent, 0)) / 100) DESC"
    else:
        order_sql = "created_at DESC"

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(f"SELECT COUNT(*) AS c FROM products WHERE {where_sql}", values)
    total = cursor.fetchone()["c"]
    offset = (page - 1) * per_page
    cursor.execute(
        f"""
        SELECT * FROM products
        WHERE {where_sql}
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
        """,
        (*values, per_page, offset),
    )
    products = [product_row_to_dict(r) for r in cursor.fetchall()]
    conn.close()
    return JSONResponse({"total": total, "products": products, "page": page, "per_page": per_page})


@app.get("/api/products/{product_id:int}/reviews")
async def api_product_reviews(
    product_id: int,
    manage_as_email: str | None = Query(None),
):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM products WHERE id = ?", (product_id,))
    if not cursor.fetchone():
        conn.close()
        return JSONResponse({"message": "Товар не найден"}, status_code=404)

    cursor.execute(
        """
        SELECT id, author_name, rating, text, created_at, author_email
        FROM reviews WHERE product_id = ?
        ORDER BY created_at DESC
        """,
        (product_id,),
    )
    me = (manage_as_email or "").strip().lower()
    revs = []
    for r in cursor.fetchall():
        d = {
            "id": r["id"],
            "author_name": r["author_name"],
            "rating": r["rating"],
            "text": r["text"],
            "created_at": r["created_at"],
        }
        ae = r["author_email"]
        ae_l = (ae or "").strip().lower() if ae else ""
        d["can_manage_by_email"] = bool(me and ae_l and me == ae_l)
        revs.append(d)
    cursor.execute(
        "SELECT AVG(rating) AS a, COUNT(*) AS c FROM reviews WHERE product_id = ?",
        (product_id,),
    )
    agg = cursor.fetchone()
    conn.close()
    avg = agg["a"]
    count = agg["c"]
    return {
        "reviews": revs,
        "count": count,
        "avg_rating": round(avg, 2) if avg is not None else None,
    }


@app.post("/api/reviews")
async def api_reviews_post(
    product_id: int = Form(...),
    author_name: str = Form(""),
    rating: int = Form(...),
    text: str = Form(...),
    reviewer_email: str = Form(""),
):
    author_name = (author_name or "").strip() or "Гость"
    text = (text or "").strip()
    author_email_norm = (reviewer_email or "").strip().lower()
    author_email_save = author_email_norm if author_email_norm else None
    if not text:
        return JSONResponse({"ok": False, "message": "Введите текст отзыва"}, status_code=400)
    if rating < 1 or rating > 5:
        return JSONResponse({"ok": False, "message": "Оценка от 1 до 5"}, status_code=400)

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM products WHERE id = ?", (product_id,))
    if not cursor.fetchone():
        conn.close()
        return JSONResponse({"ok": False, "message": "Товар не найден"}, status_code=404)

    now = datetime.now(timezone.utc).isoformat()
    edit_token = secrets.token_urlsafe(24)
    cursor.execute(
        """
        INSERT INTO reviews(product_id, author_name, rating, text, created_at, edit_token, author_email)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (product_id, author_name, rating, text, now, edit_token, author_email_save),
    )
    review_id = int(cursor.lastrowid)
    conn.commit()
    conn.close()
    return JSONResponse(
        {
            "ok": True,
            "message": "Спасибо, отзыв сохранён",
            "review_id": review_id,
            "edit_token": edit_token,
        }
    )


def _tokens_equal(db_tok: str, tok_req: str) -> bool:
    if not db_tok or not tok_req:
        return False
    try:
        return secrets.compare_digest(db_tok, tok_req)
    except (ValueError, TypeError):
        return False


def _row_allows_manage(
    row: sqlite3.Row | None,
    edit_token: str,
    reviewer_email: str,
) -> bool:
    if row is None:
        return False
    db_tok = "" if row["edit_token"] is None else str(row["edit_token"]).strip()
    tok_req = (edit_token or "").strip()
    if _tokens_equal(db_tok, tok_req):
        return True
    em_req = (reviewer_email or "").strip().lower()
    db_em = (row["author_email"] or "").strip().lower() if row["author_email"] else ""
    return bool(em_req and db_em and em_req == db_em)


def _review_allowed(
    cursor: sqlite3.Cursor,
    review_id: int,
    edit_token: str,
    reviewer_email: str,
) -> bool:
    cursor.execute(
        "SELECT edit_token, author_email FROM reviews WHERE id = ?",
        (review_id,),
    )
    return _row_allows_manage(cursor.fetchone(), edit_token, reviewer_email)


def _delete_review_authorized(
    review_id: int,
    edit_token: str,
    reviewer_email: str,
) -> JSONResponse:
    conn = get_connection()
    cursor = conn.cursor()
    if not _review_allowed(cursor, review_id, edit_token, reviewer_email):
        conn.close()
        return JSONResponse({"ok": False, "message": "Нет прав или отзыв не найден"}, status_code=403)
    cursor.execute("DELETE FROM reviews WHERE id = ?", (review_id,))
    conn.commit()
    conn.close()
    return JSONResponse({"ok": True, "message": "Отзыв удалён"})


@app.patch("/api/reviews/{review_id:int}")
async def api_review_patch(
    review_id: int,
    edit_token: str = Form(""),
    reviewer_email: str = Form(""),
    text: str = Form(""),
    rating: int | None = Form(None),
    author_name: str = Form(""),
):
    text = (text or "").strip()
    author_name = (author_name or "").strip()

    if not (edit_token or "").strip() and not (reviewer_email or "").strip():
        return JSONResponse(
            {"ok": False, "message": "Укажите ключ правки или почту автора отзыва"},
            status_code=400,
        )

    conn = get_connection()
    cursor = conn.cursor()
    if not _review_allowed(cursor, review_id, edit_token, reviewer_email):
        conn.close()
        return JSONResponse({"ok": False, "message": "Нет прав или отзыв не найден"}, status_code=403)

    updates: list[str] = []
    vals: list = []
    if text:
        updates.append("text = ?")
        vals.append(text)
    if rating is not None:
        r = int(rating)
        if r < 1 or r > 5:
            conn.close()
            return JSONResponse({"ok": False, "message": "Оценка от 1 до 5"}, status_code=400)
        updates.append("rating = ?")
        vals.append(r)
    if author_name:
        updates.append("author_name = ?")
        vals.append(author_name)

    if not updates:
        conn.close()
        return JSONResponse({"ok": False, "message": "Укажите текст, оценку или имя"}, status_code=400)

    vals.append(review_id)
    cursor.execute(
        f"UPDATE reviews SET {', '.join(updates)} WHERE id = ?",
        vals,
    )
    conn.commit()
    conn.close()
    return JSONResponse({"ok": True, "message": "Отзыв обновлён"})


@app.post("/api/reviews/{review_id:int}/delete")
async def api_review_delete_post(
    review_id: int,
    edit_token: str = Form(""),
    reviewer_email: str = Form(""),
):
    if not (edit_token or "").strip() and not (reviewer_email or "").strip():
        return JSONResponse(
            {"ok": False, "message": "Укажите ключ правки или почту автора отзыва"},
            status_code=400,
        )
    return _delete_review_authorized(review_id, edit_token, reviewer_email)


@app.delete("/api/reviews/{review_id:int}")
async def api_review_delete(
    review_id: int,
    edit_token: str = Query(""),
    reviewer_email: str = Query(""),
):
    if not (edit_token or "").strip() and not (reviewer_email or "").strip():
        return JSONResponse(
            {"ok": False, "message": "Укажите ключ правки или почту автора отзыва"},
            status_code=400,
        )
    return _delete_review_authorized(review_id, edit_token, reviewer_email)


class CheckoutItem(BaseModel):
    product_id: int = Field(ge=1)
    qty: int = Field(ge=1, le=500)


class CheckoutBody(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    csrf_token: str = Field(min_length=16, max_length=200)
    customer_name: str = Field(min_length=1, max_length=200)
    customer_email: str | None = None
    delivery_method: str = Field(default="courier")
    delivery_address: str = Field(min_length=5, max_length=500)
    order_comment: str = Field(default="", max_length=2000)
    customer_phone: str = Field(min_length=7, max_length=30)
    payment_method: str = Field(default="card")
    payment_card_last4: str | None = None
    payment_card_holder: str | None = None
    payment_card_expiry: str | None = None
    items: list[CheckoutItem]

    @field_validator("delivery_method")
    @classmethod
    def validate_delivery_method(cls, v: str) -> str:
        v = (v or "courier").strip().lower()
        if v not in ("courier", "pickup"):
            raise ValueError("Способ доставки: courier или pickup")
        return v

    @field_validator("payment_method")
    @classmethod
    def validate_payment_method(cls, v: str) -> str:
        v = (v or "card").strip().lower()
        if v not in ("card", "cod", "stripe"):
            raise ValueError("Способ оплаты: card, cod или stripe")
        return v

    @field_validator("payment_card_expiry")
    @classmethod
    def validate_expiry(cls, v: str | None) -> str | None:
        if v is None or not str(v).strip():
            return None
        v = str(v).strip()
        mm, _, yy = v.partition("/")
        if len(mm) != 2 or len(yy) != 2:
            raise ValueError("Срок действия укажите как ММ/ГГ")
        m = int(mm)
        if m < 1 or m > 12:
            raise ValueError("Некорректный месяц в сроке действия")
        return f"{mm}/{yy}"

    @model_validator(mode="after")
    def card_fields_for_method(self):
        pm = self.payment_method
        if pm == "card":
            last4 = (self.payment_card_last4 or "").strip()
            holder = (self.payment_card_holder or "").strip()
            exp = (self.payment_card_expiry or "").strip()
            if not re.fullmatch(r"\d{4}", last4):
                raise ValueError("Укажите последние 4 цифры карты")
            if len(holder) < 2:
                raise ValueError("Укажите имя на карте")
            if not exp or len(exp) != 5:
                raise ValueError("Укажите срок карты ММ/ГГ")
            object.__setattr__(self, "payment_card_last4", last4)
            object.__setattr__(self, "payment_card_holder", holder)
            object.__setattr__(self, "payment_card_expiry", exp)
        else:
            object.__setattr__(self, "payment_card_last4", "0000")
            object.__setattr__(self, "payment_card_holder", "Оплата не картой" if pm == "cod" else "Stripe")
            object.__setattr__(self, "payment_card_expiry", "01/99")
        return self


@app.post("/checkout")
async def checkout(request: Request, body: CheckoutBody):
    if _rate_limited(request, "checkout", max_events=20, window_sec=120):
        return JSONResponse(
            {"ok": False, "message": "Слишком много оформлений заказа. Подождите немного."},
            status_code=429,
        )
    if not consume_csrf_token(body.csrf_token):
        return JSONResponse(
            {"ok": False, "message": "Сессия устарела. Обновите страницу и попробуйте снова."},
            status_code=403,
        )
    if body.payment_method == "stripe" and not (os.getenv("STRIPE_SECRET_KEY") or "").strip().startswith("sk_"):
        return JSONResponse(
            {"ok": False, "message": "Онлайн-оплата Stripe не настроена (укажите STRIPE_SECRET_KEY в .env)."},
            status_code=400,
        )
    if not body.items:
        return JSONResponse({"ok": False, "message": "Корзина пуста"}, status_code=400)

    customer_email = (body.customer_email or "").strip() or None
    account_email = customer_email
    name = body.customer_name.strip()
    address = body.delivery_address.strip()
    phone = body.customer_phone.strip()
    comment = (body.order_comment or "").strip()
    delivery_method = body.delivery_method
    payment_method = body.payment_method
    last4 = (body.payment_card_last4 or "0000").strip()
    holder = (body.payment_card_holder or "—").strip()
    expiry = (body.payment_card_expiry or "01/99").strip()

    conn = get_connection()
    cursor = conn.cursor()

    try:
        lines_out: list[dict] = []
        total = 0
        for item in body.items:
            cursor.execute("SELECT * FROM products WHERE id = ?", (item.product_id,))
            row = cursor.fetchone()
            if not row:
                conn.rollback()
                conn.close()
                return JSONResponse(
                    {"ok": False, "message": f"Товар id={item.product_id} не найден"},
                    status_code=400,
                )
            p = dict(row)
            stock = p["stock_qty"]
            if stock < item.qty:
                conn.rollback()
                conn.close()
                return JSONResponse(
                    {
                        "ok": False,
                        "message": f"Недостаточно «{p['name']}» на складе (осталось {stock})",
                    },
                    status_code=400,
                )
            unit = final_price_int(p["price_sum"], p["discount_percent"])
            sub = unit * item.qty
            total += sub
            lines_out.append(
                {
                    "product_id": p["id"],
                    "name": p["name"],
                    "qty": item.qty,
                    "unit_price": unit,
                    "line_total": sub,
                }
            )

        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            """
            INSERT INTO orders(
                customer_name, customer_email, account_email, delivery_address, customer_phone,
                delivery_method, order_comment, payment_method, stripe_session_id,
                payment_card_last4, payment_card_holder, payment_card_expiry,
                created_at, total_sum
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name,
                customer_email,
                account_email,
                address,
                phone,
                delivery_method,
                comment,
                payment_method,
                None,
                last4,
                holder,
                expiry,
                now,
                total,
            ),
        )
        order_id = cursor.lastrowid
        assert order_id is not None

        for ln in lines_out:
            cursor.execute(
                """
                INSERT INTO order_lines(order_id, product_id, product_name, qty, unit_price, line_total)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    order_id,
                    ln["product_id"],
                    ln["name"],
                    ln["qty"],
                    ln["unit_price"],
                    ln["line_total"],
                ),
            )
            cursor.execute(
                "UPDATE products SET stock_qty = stock_qty - ? WHERE id = ?",
                (ln["qty"], ln["product_id"]),
            )

        stripe_url: str | None = None
        if payment_method == "stripe":
            stripe_url = create_stripe_checkout_url(
                request,
                order_id,
                total,
                f"Заказ №{order_id}",
            )
            if stripe_url:
                cursor.execute(
                    "UPDATE orders SET stripe_session_id = ? WHERE id = ?",
                    (stripe_url[:500], order_id),
                )

        conn.commit()
    except Exception as exc:
        conn.rollback()
        conn.close()
        return JSONResponse({"ok": False, "message": str(exc)}, status_code=500)

    conn.close()
    out: dict = {"ok": True, "order_id": order_id}
    if body.payment_method == "stripe":
        out["stripe_url"] = stripe_url
    return JSONResponse(out)


@app.get("/order/{order_id:int}", response_class=HTMLResponse)
async def order_page(request: Request, order_id: int):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    order_row = cursor.fetchone()
    if not order_row:
        conn.close()
        return HTMLResponse("Заказ не найден", status_code=404)

    cursor.execute(
        """
        SELECT product_name, qty, unit_price, line_total
        FROM order_lines WHERE order_id = ?
        """,
        (order_id,),
    )
    lines = [dict(r) for r in cursor.fetchall()]
    conn.close()

    order = dict(order_row)
    return templates.TemplateResponse(
        request=request,
        name="order.html",
        context={
            "order": order,
            "lines": lines,
            "total": order["total_sum"],
        },
    )


@app.post("/send-code")
def send_code(request: Request, email: str = Form(...)):
    if _rate_limited(request, "send_code", max_events=8, window_sec=120):
        return JSONResponse(
            {"ok": False, "message": "Слишком много запросов кода. Подождите."},
            status_code=429,
        )
    code = f"{random.randint(100000, 999999)}"
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)).isoformat()

    try:
        send_email_code(email, code)
    except Exception as exc:
        logging.getLogger("shop.mail").exception("send-code: SMTP failed for %s", email)
        hint = _smtp_failure_hint(exc)
        msg = hint or (
            "Не удалось отправить письмо. Проверьте SMTP в файле .env в папке с app.py "
            "(для Gmail нужен пароль приложения), затем полностью перезапустите сервер."
        )
        return JSONResponse(
            {"ok": False, "message": msg},
            status_code=500,
        )

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO verification_codes(email, code, expires_at)
        VALUES (?, ?, ?)
        ON CONFLICT(email) DO UPDATE SET
            code=excluded.code,
            expires_at=excluded.expires_at
        """,
        (email, code, expires_at),
    )
    conn.commit()
    conn.close()

    return JSONResponse({"ok": True, "message": "Код подтверждения отправлен на вашу почту"})


@app.post("/register")
def register(
    request: Request,
    name: str = Form(...),
    email: str = Form(...),
    code: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(...),
):
    if _rate_limited(request, "register", max_events=10, window_sec=300):
        return JSONResponse({"ok": False, "message": "Слишком много попыток регистрации"}, status_code=429)
    if not consume_csrf_token((csrf_token or "").strip()):
        return JSONResponse({"ok": False, "message": "Недействительный CSRF"}, status_code=403)
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT email FROM users WHERE email = ?", (email,))
    existing_user = cursor.fetchone()
    if existing_user:
        conn.close()
        return JSONResponse({"ok": False, "message": "Пользователь уже зарегистрирован"}, status_code=400)

    cursor.execute("SELECT code, expires_at FROM verification_codes WHERE email = ?", (email,))
    code_row = cursor.fetchone()
    if not code_row:
        conn.close()
        return JSONResponse({"ok": False, "message": "Сначала получите код подтверждения"}, status_code=400)

    expires_at = datetime.fromisoformat(code_row["expires_at"])
    if datetime.now(timezone.utc) > expires_at:
        cursor.execute("DELETE FROM verification_codes WHERE email = ?", (email,))
        conn.commit()
        conn.close()
        return JSONResponse(
            {"ok": False, "message": "Код подтверждения истек. Запросите новый"},
            status_code=400,
        )

    if code != code_row["code"]:
        conn.close()
        return JSONResponse({"ok": False, "message": "Неверный код подтверждения"}, status_code=400)

    if password != confirm_password:
        conn.close()
        return JSONResponse({"ok": False, "message": "Пароли не совпадают"}, status_code=400)

    cursor.execute(
        "INSERT INTO users(email, name, password, created_at) VALUES (?, ?, ?, ?)",
        (email, name, hash_password(password), datetime.now(timezone.utc).isoformat()),
    )
    cursor.execute("DELETE FROM verification_codes WHERE email = ?", (email,))
    conn.commit()
    conn.close()
    return JSONResponse(
        {"ok": True, "message": "Регистрация успешно завершена", "name": name, "email": email}
    )


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...), csrf_token: str = Form(...)):
    if _rate_limited(request, "login", max_events=25, window_sec=120):
        return JSONResponse({"ok": False, "message": "Слишком много попыток входа"}, status_code=429)
    if not consume_csrf_token((csrf_token or "").strip()):
        return JSONResponse({"ok": False, "message": "Недействительный CSRF"}, status_code=403)
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT name, password FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()
    conn.close()

    if not user or user["password"] != hash_password(password):
        return JSONResponse({"ok": False, "message": "Неверная почта или пароль"}, status_code=401)

    return JSONResponse({"ok": True, "message": "Вход выполнен", "name": user["name"], "email": email})


@app.post("/change-password")
def change_password(
    request: Request,
    email: str = Form(...),
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(...),
):
    if _rate_limited(request, "change_password", max_events=12, window_sec=120):
        return JSONResponse({"ok": False, "message": "Слишком много попыток"}, status_code=429)
    if not consume_csrf_token((csrf_token or "").strip()):
        return JSONResponse({"ok": False, "message": "Недействительный CSRF"}, status_code=403)
    email = (email or "").strip()
    if not email:
        return JSONResponse({"ok": False, "message": "Укажите почту"}, status_code=400)
    if new_password != confirm_password:
        return JSONResponse({"ok": False, "message": "Новые пароли не совпадают"}, status_code=400)
    if len(new_password) < 6:
        return JSONResponse(
            {"ok": False, "message": "Новый пароль: минимум 6 символов"},
            status_code=400,
        )
    if current_password == new_password:
        return JSONResponse(
            {"ok": False, "message": "Новый пароль не должен совпадать с текущим"},
            status_code=400,
        )

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT password FROM users WHERE email = ?", (email,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return JSONResponse({"ok": False, "message": "Аккаунт с такой почтой не найден"}, status_code=404)
    if row["password"] != hash_password(current_password):
        conn.close()
        return JSONResponse({"ok": False, "message": "Неверный текущий пароль"}, status_code=400)

    cursor.execute(
        "UPDATE users SET password = ? WHERE email = ?",
        (hash_password(new_password), email),
    )
    conn.commit()
    conn.close()
    return JSONResponse({"ok": True, "message": "Пароль успешно изменён"})


@app.get("/api/csrf")
def api_csrf():
    return JSONResponse({"csrf_token": new_csrf_token()})


@app.get("/privacy", response_class=HTMLResponse)
def privacy_page(request: Request):
    return templates.TemplateResponse(request=request, name="privacy.html", context={})


class MyOrdersBody(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    csrf_token: str = Field(min_length=16, max_length=200)
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=1, max_length=200)


@app.post("/api/my-orders")
def api_my_orders(request: Request, body: MyOrdersBody):
    if _rate_limited(request, "my_orders"):
        return JSONResponse({"ok": False, "message": "Слишком много запросов"}, status_code=429)
    if not consume_csrf_token(body.csrf_token):
        return JSONResponse({"ok": False, "message": "Недействительный CSRF"}, status_code=403)
    ok, _name = verify_user_credentials(body.email, body.password)
    if not ok:
        return JSONResponse({"ok": False, "message": "Неверная почта или пароль"}, status_code=401)
    em = body.email.strip()
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT id, created_at, total_sum, payment_method, delivery_method
        FROM orders
        WHERE lower(ifnull(account_email,'')) = lower(?) OR lower(ifnull(customer_email,'')) = lower(?)
        ORDER BY id DESC
        LIMIT 50
        """,
        (em, em),
    )
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return JSONResponse({"ok": True, "orders": rows})


class UpdateProfileBody(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    csrf_token: str = Field(min_length=16, max_length=200)
    email: str
    password: str = Field(min_length=1)
    new_name: str = Field(min_length=1, max_length=200)


@app.post("/api/update-profile")
def api_update_profile(request: Request, body: UpdateProfileBody):
    if _rate_limited(request, "update_profile"):
        return JSONResponse({"ok": False, "message": "Слишком много запросов"}, status_code=429)
    if not consume_csrf_token(body.csrf_token):
        return JSONResponse({"ok": False, "message": "Недействительный CSRF"}, status_code=403)
    ok, _ = verify_user_credentials(body.email, body.password)
    if not ok:
        return JSONResponse({"ok": False, "message": "Неверная почта или пароль"}, status_code=401)
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE users SET name = ? WHERE lower(email) = lower(?)",
        (body.new_name.strip(), body.email.strip()),
    )
    conn.commit()
    conn.close()
    return JSONResponse({"ok": True, "message": "Имя обновлено", "name": body.new_name.strip()})


class DeleteAccountBody(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    csrf_token: str = Field(min_length=16, max_length=200)
    email: str
    password: str = Field(min_length=1)


@app.post("/api/delete-account")
def api_delete_account(request: Request, body: DeleteAccountBody):
    if _rate_limited(request, "delete_account", max_events=8, window_sec=120):
        return JSONResponse({"ok": False, "message": "Слишком много попыток"}, status_code=429)
    if not consume_csrf_token(body.csrf_token):
        return JSONResponse({"ok": False, "message": "Недействительный CSRF"}, status_code=403)
    ok, _ = verify_user_credentials(body.email, body.password)
    if not ok:
        return JSONResponse({"ok": False, "message": "Неверная почта или пароль"}, status_code=401)
    em = body.email.strip()
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM reviews WHERE lower(author_email) = lower(?)", (em,))
    cursor.execute("DELETE FROM verification_codes WHERE lower(email) = lower(?)", (em,))
    cursor.execute("DELETE FROM password_reset_codes WHERE lower(email) = lower(?)", (em,))
    cursor.execute("DELETE FROM users WHERE lower(email) = lower(?)", (em,))
    conn.commit()
    conn.close()
    return JSONResponse({"ok": True, "message": "Аккаунт удалён"})


@app.post("/request-password-reset")
def request_password_reset(request: Request, email: str = Form(...)):
    if _rate_limited(request, "pwd_reset_req", max_events=5, window_sec=300):
        return JSONResponse({"ok": False, "message": "Запросы ограничены. Попробуйте позже."}, status_code=429)
    email = (email or "").strip()
    if not email:
        return JSONResponse({"ok": False, "message": "Укажите почту"}, status_code=400)
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM users WHERE lower(email) = lower(?)", (email,))
    if not cursor.fetchone():
        conn.close()
        return JSONResponse(
            {"ok": True, "message": "Если эта почта зарегистрирована, мы отправили код для сброса пароля."}
        )
    conn.close()
    code = f"{random.randint(100000, 999999)}"
    expires_at = (
        datetime.now(timezone.utc) + timedelta(minutes=RESET_CODE_TTL_MINUTES)
    ).isoformat()
    try:
        send_email_code(email, code, purpose="reset")
    except Exception as exc:
        logging.getLogger("shop.mail").exception("password-reset: SMTP failed for %s", email)
        hint = _smtp_failure_hint(exc)
        msg = hint or (
            "Не удалось отправить письмо. Проверьте SMTP в файле .env в папке с app.py "
            "(для Gmail нужен пароль приложения), затем полностью перезапустите сервер."
        )
        return JSONResponse(
            {"ok": False, "message": msg},
            status_code=500,
        )
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO password_reset_codes(email, code, expires_at)
        VALUES (?, ?, ?)
        ON CONFLICT(email) DO UPDATE SET code=excluded.code, expires_at=excluded.expires_at
        """,
        (email.lower(), code, expires_at),
    )
    conn.commit()
    conn.close()
    return JSONResponse({"ok": True, "message": "Код для сброса пароля отправлен на почту"})


@app.post("/reset-password")
def reset_password(
    request: Request,
    email: str = Form(...),
    code: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
):
    if _rate_limited(request, "pwd_reset", max_events=10, window_sec=120):
        return JSONResponse({"ok": False, "message": "Слишком много попыток"}, status_code=429)
    email = (email or "").strip()
    if new_password != confirm_password:
        return JSONResponse({"ok": False, "message": "Пароли не совпадают"}, status_code=400)
    if len(new_password) < 6:
        return JSONResponse({"ok": False, "message": "Пароль: минимум 6 символов"}, status_code=400)
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT code, expires_at FROM password_reset_codes WHERE email = ?", (email.lower(),))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return JSONResponse({"ok": False, "message": "Сначала запросите код сброса"}, status_code=400)
    expires_at = datetime.fromisoformat(row["expires_at"])
    if datetime.now(timezone.utc) > expires_at:
        cursor.execute("DELETE FROM password_reset_codes WHERE email = ?", (email.lower(),))
        conn.commit()
        conn.close()
        return JSONResponse({"ok": False, "message": "Код истёк. Запросите новый"}, status_code=400)
    if (code or "").strip() != row["code"]:
        conn.close()
        return JSONResponse({"ok": False, "message": "Неверный код"}, status_code=400)
    cursor.execute(
        "UPDATE users SET password = ? WHERE lower(email) = lower(?)",
        (hash_password(new_password), email),
    )
    cursor.execute("DELETE FROM password_reset_codes WHERE email = ?", (email.lower(),))
    conn.commit()
    conn.close()
    return JSONResponse({"ok": True, "message": "Пароль обновлён"})


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app:app",
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8000")),
        reload=os.getenv("RELOAD", "true").lower() in ("1", "true", "yes"),
    )
