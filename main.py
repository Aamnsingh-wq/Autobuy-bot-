"""
Standalone Discord AutoBuy Bot
==============================

Feature set based on the supplied autobuy.py:
- Persistent SQLite products, stock, orders, payments, vouches and audit logs
- Prefix commands (no Discord slash-command registration limit)
- Shop panel with persistent buttons
- Product creation/edit/delete
- Stock add/list/edit/remove
- Quantity selection
- Private purchase tickets
- LTC / SOL automatic payment detection
- BTC / USDT detection -> staff verification -> delivery
- UPI manual verification -> automatic stock delivery
- QR codes and payment copy buttons
- Order expiry
- Transaction replay protection
- Delivery DM
- Vouch request/reminders
- Optional delivery proof submission
- Signed webhook endpoint
- Logging and global error handling
- Health endpoint
- Restart-safe state

NEVER put private keys in this application. Only public receiving addresses are used.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import signal
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Optional, Any

import aiohttp
from aiohttp import web
import discord
from discord.ext import commands, tasks
from dotenv import load_dotenv
import qrcode

load_dotenv()

# ============================================================
# CONFIG
# ============================================================

TOKEN = os.getenv("DISCORD_TOKEN", "").strip()
PREFIX = os.getenv("PREFIX", ",")
DATABASE_PATH = os.getenv("DATABASE_PATH", "autobuy.sqlite3")

GUILD_ID = int(os.getenv("GUILD_ID", "0") or 0)
STAFF_ROLE_ID = int(os.getenv("AUTOBUY_STAFF_ROLE_ID", "0") or 0)
LOG_CHANNEL_ID = int(os.getenv("LOG_CHANNEL_ID", "0") or 0)
PROOF_CHANNEL_ID = int(os.getenv("PROOFS_CHANNEL_ID", "0") or 0)
VOUCH_CHANNEL_ID = int(os.getenv("VOUCH_CHANNEL_ID", "0") or 0)
TICKET_CATEGORY_ID = int(os.getenv("TICKET_CATEGORY_ID", "0") or 0)

SHOP_NAME = os.getenv("SHOP_NAME", "AutoBuy Shop")
ORDER_EXPIRY_MINUTES = int(os.getenv("ORDER_EXPIRY_MINUTES", "120"))
PAYMENT_CHECK_INTERVAL = int(os.getenv("PAYMENT_CHECK_INTERVAL", "30"))
VOUCH_REMINDER_INTERVAL = int(os.getenv("VOUCH_REMINDER_INTERVAL", "1800"))
PAYMENT_TOLERANCE = float(os.getenv("PAYMENT_TOLERANCE", "0.03"))
REQUIRED_CONFIRMATIONS = int(os.getenv("REQUIRED_CONFIRMATIONS", "1"))

UPI_ID = os.getenv("UPI_ID", "")

BTC_WALLET = os.getenv("BTC_WALLET_ADDRESS", "").strip()
LTC_WALLET = os.getenv("LTC_WALLET_ADDRESS", "").strip()
SOL_WALLET = os.getenv("SOL_WALLET_ADDRESS", "").strip()
USDT_WALLET = os.getenv("USDT_WALLET_ADDRESS", "").strip()

# USDT is intentionally explicit. Default = Ethereum mainnet USDT.
USDT_NETWORK = os.getenv("USDT_NETWORK", "ethereum").lower()
ETHERSCAN_API_KEY = os.getenv("ETHERSCAN_API_KEY", "").strip()
SOLANA_RPC_URL = os.getenv("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com").strip()

WEBHOOK_ENABLED = os.getenv("WEBHOOK_ENABLED", "true").lower() in {"1", "true", "yes"}
WEBHOOK_HOST = os.getenv("WEBHOOK_HOST", "0.0.0.0")
WEBHOOK_PORT = int(os.getenv("WEBHOOK_PORT", "8080"))
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "").strip()

# Ethereum USDT contract.
USDT_CONTRACTS = {
    "ethereum": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
}

BANNER_FILE = os.getenv("BANNER_FILE", "").strip()

# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
log = logging.getLogger("autobuy")

# ============================================================
# COLORS / EMBEDS
# ============================================================

C = {
    "brand": 0x5865F2,
    "success": 0x57F287,
    "danger": 0xED4245,
    "warn": 0xFEE75C,
    "gold": 0xF1C40F,
    "info": 0x3498DB,
}

DELIVERY_TYPES = {
    "link": "🔗 Link",
    "password": "🔐 Password",
    "mail": "📧 Mail",
    "code": "🔑 Code",
    "custom": "📦 Custom",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def money(value: float) -> str:
    return f"${value:.2f}"


def make_id(prefix: str = "") -> str:
    return prefix + secrets.token_hex(4).upper()


def footer(text: str = "") -> str:
    return f"{SHOP_NAME} · AutoBuy" + (f" · {text}" if text else "")


def emb(title: str, description: str = "", color: int = C["brand"]) -> discord.Embed:
    e = discord.Embed(
        title=title,
        description=description,
        color=color,
        timestamp=datetime.now(timezone.utc),
    )
    e.set_footer(text=footer())
    return e


# ============================================================
# DATABASE
# ============================================================

class Database:
    def __init__(self, path: str):
        self.path = path
        self.lock = asyncio.Lock()
        self.conn: Optional[sqlite3.Connection] = None

    async def connect(self):
        async with self.lock:
            if self.conn:
                return
            self.conn = sqlite3.connect(
                self.path,
                check_same_thread=False,
                isolation_level=None,
            )
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA busy_timeout=5000")
            self._schema()

    def _schema(self):
        assert self.conn
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS products (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                price_usd REAL NOT NULL,
                price_inr REAL,
                category TEXT NOT NULL DEFAULT '',
                delivery_type TEXT NOT NULL DEFAULT 'custom',
                hidden INTEGER NOT NULL DEFAULT 0,
                sold INTEGER NOT NULL DEFAULT 0,
                created_by TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS stock (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
                item TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS orders (
                id TEXT PRIMARY KEY,
                guild_id INTEGER NOT NULL,
                channel_id INTEGER,
                buyer_id INTEGER NOT NULL,
                product_id TEXT NOT NULL REFERENCES products(id),
                qty INTEGER NOT NULL,
                price_usd REAL NOT NULL,
                price_inr REAL,
                currency TEXT,
                expected_crypto REAL,
                payment_tx TEXT,
                payment_received REAL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                delivered_at TEXT
            );

            CREATE TABLE IF NOT EXISTS payments (
                tx_hash TEXT PRIMARY KEY,
                order_id TEXT,
                currency TEXT NOT NULL,
                amount REAL,
                destination TEXT,
                status TEXT NOT NULL,
                raw_json TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS delivery_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id TEXT,
                buyer_id INTEGER,
                product_id TEXT,
                quantity INTEGER,
                currency TEXT,
                amount REAL,
                transaction_hash TEXT,
                items_json TEXT,
                actor TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vouches (
                channel_id INTEGER PRIMARY KEY,
                buyer_id INTEGER NOT NULL,
                order_id TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                last_reminded TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS proofs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                buyer_id INTEGER NOT NULL,
                order_id TEXT,
                url TEXT,
                filename TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS webhook_events (
                event_id TEXT PRIMARY KEY,
                tx_hash TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_stock_product ON stock(product_id);
            CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
            CREATE INDEX IF NOT EXISTS idx_orders_channel ON orders(channel_id);
            CREATE INDEX IF NOT EXISTS idx_orders_buyer ON orders(buyer_id);
            """
        )

    def execute(self, sql: str, params=()):
        assert self.conn
        return self.conn.execute(sql, params)

    def fetchone(self, sql: str, params=()):
        return self.execute(sql, params).fetchone()

    def fetchall(self, sql: str, params=()):
        return self.execute(sql, params).fetchall()

    async def close(self):
        async with self.lock:
            if self.conn:
                self.conn.close()
                self.conn = None

    async def add_product(self, product: dict):
        async with self.lock:
            self.execute(
                """INSERT INTO products
                (id,name,description,price_usd,price_inr,category,delivery_type,hidden,sold,created_by,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    product["id"], product["name"], product["description"],
                    product["price_usd"], product.get("price_inr"),
                    product["category"], product["delivery_type"], 0, 0,
                    product["created_by"], now_iso()
                ),
            )

    async def add_stock(self, pid: str, items: list[str]):
        async with self.lock:
            self.execute("BEGIN IMMEDIATE")
            try:
                for item in items:
                    self.execute(
                        "INSERT INTO stock(product_id,item,created_at) VALUES(?,?,?)",
                        (pid, item, now_iso()),
                    )
                self.execute("COMMIT")
            except Exception:
                self.execute("ROLLBACK")
                raise

    async def pop_stock(self, pid: str, qty: int) -> list[str]:
        async with self.lock:
            self.execute("BEGIN IMMEDIATE")
            try:
                rows = self.fetchall(
                    "SELECT id,item FROM stock WHERE product_id=? ORDER BY id LIMIT ?",
                    (pid, qty),
                )
                if len(rows) < qty:
                    self.execute("ROLLBACK")
                    return []
                ids = [r["id"] for r in rows]
                self.execute(
                    f"DELETE FROM stock WHERE id IN ({','.join('?' for _ in ids)})",
                    ids,
                )
                self.execute("UPDATE products SET sold=sold+? WHERE id=?", (qty, pid))
                self.execute("COMMIT")
                return [r["item"] for r in rows]
            except Exception:
                self.execute("ROLLBACK")
                raise

    async def create_order(self, order: dict):
        async with self.lock:
            self.execute(
                """INSERT INTO orders
                (id,guild_id,channel_id,buyer_id,product_id,qty,price_usd,price_inr,
                 currency,expected_crypto,payment_tx,payment_received,status,created_at,expires_at,delivered_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    order["id"], order["guild_id"], order["channel_id"], order["buyer_id"],
                    order["product_id"], order["qty"], order["price_usd"], order.get("price_inr"),
                    None, None, None, None, "pending",
                    order["created_at"], order["expires_at"], None
                ),
            )

    async def update_order(self, order_id: str, **fields):
        if not fields:
            return
        async with self.lock:
            cols = ", ".join(f"{k}=?" for k in fields)
            vals = list(fields.values()) + [order_id]
            self.execute(f"UPDATE orders SET {cols} WHERE id=?", vals)

    def product(self, pid: str):
        return self.fetchone("SELECT * FROM products WHERE id=?", (pid,))

    def products(self, include_hidden=False):
        if include_hidden:
            return self.fetchall("SELECT * FROM products ORDER BY created_at")
        return self.fetchall("SELECT * FROM products WHERE hidden=0 ORDER BY created_at")

    def stock_count(self, pid: str) -> int:
        r = self.fetchone("SELECT COUNT(*) AS c FROM stock WHERE product_id=?", (pid,))
        return int(r["c"]) if r else 0

    def stock_items(self, pid: str):
        return self.fetchall("SELECT id,item FROM stock WHERE product_id=? ORDER BY id", (pid,))

    def order(self, oid: str):
        return self.fetchone("SELECT * FROM orders WHERE id=?", (oid,))

    def pending_orders(self):
        return self.fetchall("SELECT * FROM orders WHERE status IN ('pending','pending_upi','pending_verify') ORDER BY created_at")

    def all_orders(self, status=None):
        if status and status != "all":
            return self.fetchall("SELECT * FROM orders WHERE status=? ORDER BY created_at DESC", (status,))
        return self.fetchall("SELECT * FROM orders ORDER BY created_at DESC")

    async def update_product(self, pid, field, value):
        async with self.lock:
            self.execute(f"UPDATE products SET {field}=? WHERE id=?", (value, pid))

    async def delete_product(self, pid):
        async with self.lock:
            self.execute("DELETE FROM products WHERE id=?", (pid,))

    async def create_vouch(self, channel_id, buyer_id, order_id, message):
        async with self.lock:
            self.execute(
                """INSERT OR REPLACE INTO vouches
                (channel_id,buyer_id,order_id,message,status,last_reminded,created_at)
                VALUES(?,?,?,?,?,?,?)""",
                (channel_id, buyer_id, order_id, message, "pending", None, now_iso()),
            )

    async def update_vouch(self, channel_id, **fields):
        if not fields:
            return
        async with self.lock:
            cols = ", ".join(f"{k}=?" for k in fields)
            self.execute(f"UPDATE vouches SET {cols} WHERE channel_id=?", (*fields.values(), channel_id))

    def transaction_used(self, tx_hash: str) -> bool:
        return bool(self.fetchone("SELECT 1 FROM payments WHERE tx_hash=?", (tx_hash,)))

    async def record_payment(self, tx_hash, order_id, currency, amount, destination, status, raw=None):
        async with self.lock:
            self.execute(
                """INSERT OR IGNORE INTO payments
                (tx_hash,order_id,currency,amount,destination,status,raw_json,created_at)
                VALUES(?,?,?,?,?,?,?,?)""",
                (
                    tx_hash, order_id, currency, amount, destination, status,
                    json.dumps(raw or {}, separators=(",", ":")), now_iso()
                ),
            )

    async def log_delivery(self, order, items, actor):
        async with self.lock:
            self.execute(
                """INSERT INTO delivery_logs
                (order_id,buyer_id,product_id,quantity,currency,amount,transaction_hash,items_json,actor,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    order["id"], order["buyer_id"], order["product_id"], order["qty"],
                    order["currency"], order["payment_received"], order["payment_tx"],
                    json.dumps(items), actor, now_iso()
                ),
            )


DB = Database(DATABASE_PATH)

# ============================================================
# HTTP / API HELPERS
# ============================================================

HTTP_SESSION: Optional[aiohttp.ClientSession] = None


async def http_json(url: str, *, method="GET", params=None, json_body=None, timeout=15):
    global HTTP_SESSION
    if HTTP_SESSION is None or HTTP_SESSION.closed:
        HTTP_SESSION = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=timeout),
            headers={"User-Agent": "Standalone-AutoBuy/1.0"},
        )
    try:
        async with HTTP_SESSION.request(method, url, params=params, json=json_body) as r:
            text = await r.text()
            if r.status >= 400:
                raise RuntimeError(f"HTTP {r.status}: {text[:300]}")
            return json.loads(text)
    except (aiohttp.ClientError, asyncio.TimeoutError) as e:
        raise RuntimeError(f"API request failed: {e}") from e


PRICE_CACHE: dict[str, tuple[float, float]] = {}


async def crypto_price(symbol: str) -> Optional[float]:
    ids = {
        "BTC": "bitcoin",
        "LTC": "litecoin",
        "SOL": "solana",
        "USDT": "tether",
    }
    coin_id = ids.get(symbol.upper())
    if not coin_id:
        return None
    cached = PRICE_CACHE.get(symbol.upper())
    if cached and time.time() - cached[1] < 30:
        return cached[0]
    data = await http_json(
        "https://api.coingecko.com/api/v3/simple/price",
        params={"ids": coin_id, "vs_currencies": "usd"},
    )
    value = float(data[coin_id]["usd"])
    PRICE_CACHE[symbol.upper()] = (value, time.time())
    return value


def qr_file(uri: str, filename: str) -> discord.File:
    image = qrcode.make(uri)
    buf = io.BytesIO()
    image.save(buf, "PNG")
    buf.seek(0)
    return discord.File(buf, filename=filename)


def wallet_for(symbol: str) -> str:
    return {
        "BTC": BTC_WALLET,
        "LTC": LTC_WALLET,
        "SOL": SOL_WALLET,
        "USDT": USDT_WALLET,
    }.get(symbol, "")


def payment_uri(symbol: str, address: str, amount: float) -> str:
    if symbol == "BTC":
        return f"bitcoin:{address}?amount={amount:.8f}"
    if symbol == "LTC":
        return f"litecoin:{address}?amount={amount:.8f}"
    if symbol == "SOL":
        return f"solana:{address}?amount={amount:.9f}"
    if symbol == "USDT":
        # Ethereum ERC-20 URI.
        contract = USDT_CONTRACTS["ethereum"]
        return f"ethereum:{contract}/transfer?address={address}&uint256={int(amount * 1_000_000)}"
    return address


# ============================================================
# BLOCKCHAIN VERIFICATION
# ============================================================

async def get_btc_payments(address: str):
    if not address:
        return []
    txs = await http_json(f"https://blockstream.info/api/address/{address}/txs")
    tip = await http_json("https://blockstream.info/api/blocks/tip/height")
    tip_height = int(tip)
    result = []
    for tx in txs:
        txid = tx.get("txid")
        if not txid:
            continue
        received = 0
        for vout in tx.get("vout", []):
            if address in (vout.get("scriptpubkey_address"),):
                received += int(vout.get("value", 0))
        if received <= 0:
            continue
        status = tx.get("status", {})
        height = status.get("block_height")
        confirmations = max(0, tip_height - int(height) + 1) if height else 0
        result.append({
            "tx_hash": txid,
            "amount": received / 100_000_000,
            "confirmations": confirmations,
            "timestamp": status.get("block_time", 0),
        })
    return result


async def get_ltc_payments(address: str):
    if not address:
        return []
    # LitecoinSpace is public and exposes an Electrum-like REST API.
    txs = await http_json(f"https://litecoinspace.org/api/address/{address}/txs")
    result = []
    for tx in txs:
        txid = tx.get("txid")
        received = 0
        for vout in tx.get("vout", []):
            if address in (vout.get("scriptpubkey_address"),):
                received += int(vout.get("value", 0))
        if received <= 0:
            continue
        result.append({
            "tx_hash": txid,
            "amount": received / 100_000_000,
            "confirmations": int(tx.get("status", {}).get("block_height") is not None),
            "timestamp": tx.get("status", {}).get("block_time", 0),
        })
    return result


async def get_sol_payments(address: str, oldest_timestamp: int):
    if not address:
        return []
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getSignaturesForAddress",
        "params": [address, {"limit": 100}],
    }
    sigs = await http_json(SOLANA_RPC_URL, method="POST", json_body=body)
    result = []
    for item in sigs.get("result", []):
        signature = item.get("signature")
        block_time = item.get("blockTime") or 0
        if not signature or block_time < oldest_timestamp - 120:
            continue
        tx_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getTransaction",
            "params": [
                signature,
                {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0},
            ],
        }
        tx = await http_json(SOLANA_RPC_URL, method="POST", json_body=tx_body)
        data = tx.get("result")
        if not data:
            continue
        meta = data.get("meta") or {}
        pre = meta.get("preBalances") or []
        post = meta.get("postBalances") or []
        account_keys = (((data.get("transaction") or {}).get("message") or {}).get("accountKeys") or [])
        for idx, key in enumerate(account_keys):
            pubkey = key.get("pubkey") if isinstance(key, dict) else key
            if pubkey == address and idx < len(pre) and idx < len(post):
                delta = post[idx] - pre[idx]
                if delta > 0:
                    result.append({
                        "tx_hash": signature,
                        "amount": delta / 1_000_000_000,
                        "confirmations": 1,
                        "timestamp": block_time,
                    })
                    break
    return result


async def get_usdt_payments(address: str):
    if not address or not ETHERSCAN_API_KEY:
        return []
    if USDT_NETWORK != "ethereum":
        raise RuntimeError("Only Ethereum USDT is enabled in this standalone build.")
    data = await http_json(
        "https://api.etherscan.io/v2/api",
        params={
            "chainid": "1",
            "module": "account",
            "action": "tokentx",
            "contractaddress": USDT_CONTRACTS["ethereum"],
            "address": address,
            "page": "1",
            "offset": "100",
            "sort": "desc",
            "apikey": ETHERSCAN_API_KEY,
        },
    )
    if str(data.get("status")) not in {"1"}:
        return []
    result = []
    for tx in data.get("result", []):
        if tx.get("to", "").lower() != address.lower():
            continue
        try:
            amount = int(tx["value"]) / 10 ** int(tx.get("tokenDecimal", 6))
        except Exception:
            continue
        result.append({
            "tx_hash": tx.get("hash"),
            "amount": amount,
            "confirmations": REQUIRED_CONFIRMATIONS,
            "timestamp": int(tx.get("timeStamp", 0)),
        })
    return result


# ============================================================
# DISCORD BOT
# ============================================================

intents = discord.Intents.default()
intents.guilds = True
intents.members = True
intents.message_content = True
intents.messages = True
intents.dm_messages = True

bot = commands.Bot(
    command_prefix=PREFIX,
    intents=intents,
    help_command=None,
)

pending_vouch_memory: set[int] = set()
pending_proof_memory: dict[int, str] = {}
web_runner: Optional[web.AppRunner] = None


def authorized_guild(guild: Optional[discord.Guild]) -> bool:
    return bool(guild and (GUILD_ID == 0 or guild.id == GUILD_ID))


def is_staff(member: discord.Member) -> bool:
    if member.guild_permissions.administrator:
        return True
    return bool(STAFF_ROLE_ID and any(r.id == STAFF_ROLE_ID for r in member.roles))


def require_guild(ctx):
    return ctx.guild and authorized_guild(ctx.guild)


async def send_log(guild: Optional[discord.Guild], embed: discord.Embed):
    if not guild or not LOG_CHANNEL_ID:
        return
    ch = guild.get_channel(LOG_CHANNEL_ID)
    if ch:
        try:
            await ch.send(embed=embed)
        except discord.HTTPException:
            pass


async def safe_dm(user: Optional[discord.abc.User], *, content=None, embed=None, file=None, view=None) -> bool:
    if not user:
        return False
    try:
        await user.send(content=content, embed=embed, file=file, view=view)
        return True
    except (discord.Forbidden, discord.HTTPException):
        return False


# ============================================================
# EMBEDS / SHOP
# ============================================================

def product_embed(row, index: int = 0, total: int = 1) -> discord.Embed:
    pid = row["id"]
    stock = DB.stock_count(pid)
    dtype = DELIVERY_TYPES.get(row["delivery_type"], "📦 Custom")
    e = discord.Embed(
        title=f"🛍️ {row['name']}",
        description=row["description"] or "No description provided.",
        color=C["brand"],
        timestamp=datetime.now(timezone.utc),
    )
    e.add_field(name="🆔 Product ID", value=f"`{pid}`", inline=True)
    e.add_field(name="💵 Price", value=f"**${row['price_usd']:.2f} USD**", inline=True)
    if row["price_inr"]:
        e.add_field(name="🇮🇳 UPI Price", value=f"**₹{row['price_inr']:.2f}**", inline=True)
    e.add_field(name="📂 Category", value=row["category"] or "—", inline=True)
    e.add_field(name="🚚 Delivery", value=dtype, inline=True)
    e.add_field(name="📦 Stock", value=str(stock), inline=True)
    e.add_field(name="📈 Sold", value=str(row["sold"]), inline=True)
    e.set_footer(text=footer(f"Product {index + 1}/{max(total, 1)} · Use {PREFIX}productlist for IDs"))
    return e


def empty_shop_embed() -> discord.Embed:
    return emb(
        "🛍️ AutoBuy Shop",
        "There are no visible products yet.\n\n"
        f"Staff: `{PREFIX}addstock <product_id> <keys>` after creating a product.",
        C["warn"],
    )


# ============================================================
# MODALS
# ============================================================

class AddProductModal(discord.ui.Modal, title="➕ Add Product"):
    name = discord.ui.TextInput(label="Product Name", max_length=100)
    description = discord.ui.TextInput(
        label="Description", style=discord.TextStyle.paragraph, required=False, max_length=1000
    )
    price = discord.ui.TextInput(label="Price USD", placeholder="4.99")
    price_inr = discord.ui.TextInput(label="Price INR (optional)", required=False, placeholder="499")
    category = discord.ui.TextInput(label="Category", required=False, placeholder="Accounts")

    async def on_submit(self, interaction: discord.Interaction):
        if not is_staff(interaction.user):
            return await interaction.response.send_message(
                embed=emb("🔒 Staff Only", "You do not have permission.", C["danger"]), ephemeral=True
            )
        try:
            usd = float(self.price.value.replace("$", "").strip())
            if usd < 0:
                raise ValueError
            inr = None
            if self.price_inr.value.strip():
                inr = float(self.price_inr.value.replace("₹", "").strip())
                if inr <= 0:
                    raise ValueError
        except ValueError:
            return await interaction.response.send_message(
                embed=emb("❌ Invalid Price", "Enter valid numeric USD/INR values.", C["danger"]),
                ephemeral=True,
            )

        pid = make_id("AB")
        await DB.add_product({
            "id": pid,
            "name": self.name.value.strip(),
            "description": self.description.value.strip(),
            "price_usd": usd,
            "price_inr": inr,
            "category": self.category.value.strip(),
            "delivery_type": "custom",
            "created_by": str(interaction.user),
        })
        await interaction.response.send_message(
            embed=emb(
                "✅ Product Created",
                f"**{self.name.value.strip()}** created successfully.\n"
                f"Product ID: `{pid}`\n"
                f"Price: **${usd:.2f} USD**",
                C["success"],
            ),
            ephemeral=True,
        )


class AddStockModal(discord.ui.Modal, title="📥 Add Stock"):
    product_id = discord.ui.TextInput(label="Product ID", placeholder="AB123456")
    keys = discord.ui.TextInput(
        label="Keys / Items",
        style=discord.TextStyle.paragraph,
        placeholder="one item per line OR key1 ||| key2 ||| key3",
        max_length=4000,
    )

    async def on_submit(self, interaction: discord.Interaction):
        if not is_staff(interaction.user):
            return await interaction.response.send_message(
                embed=emb("🔒 Staff Only", "You do not have permission.", C["danger"]), ephemeral=True
            )
        pid = self.product_id.value.strip().upper()
        if not DB.product(pid):
            return await interaction.response.send_message(
                embed=emb("❌ Product Not Found", f"`{pid}` does not exist.", C["danger"]),
                ephemeral=True,
            )
        raw = self.keys.value
        items = [x.strip() for x in (raw.split("|||") if "|||" in raw else raw.splitlines()) if x.strip()]
        if not items:
            return await interaction.response.send_message(
                embed=emb("❌ Empty Stock", "No stock items were supplied.", C["danger"]), ephemeral=True
            )
        await DB.add_stock(pid, items)
        await interaction.response.send_message(
            embed=emb(
                "✅ Stock Added",
                f"Added **{len(items)}** item(s) to `{pid}`.\n"
                f"Current stock: **{DB.stock_count(pid)}**",
                C["success"],
            ),
            ephemeral=True,
        )


class EditProductModal(discord.ui.Modal, title="✏️ Edit Product"):
    product_id = discord.ui.TextInput(label="Product ID")
    field = discord.ui.TextInput(
        label="Field",
        placeholder="name / description / price / price_inr / category / delivery_type",
    )
    value = discord.ui.TextInput(label="New Value", style=discord.TextStyle.paragraph)

    async def on_submit(self, interaction: discord.Interaction):
        if not is_staff(interaction.user):
            return await interaction.response.send_message(
                embed=emb("🔒 Staff Only", "You do not have permission.", C["danger"]), ephemeral=True
            )
        pid = self.product_id.value.strip().upper()
        row = DB.product(pid)
        if not row:
            return await interaction.response.send_message(
                embed=emb("❌ Not Found", f"`{pid}` does not exist.", C["danger"]), ephemeral=True
            )
        fld = self.field.value.strip().lower()
        allowed = {"name", "description", "price_usd", "price_inr", "category", "delivery_type", "hidden"}
        aliases = {"price": "price_usd"}
        fld = aliases.get(fld, fld)
        if fld not in allowed:
            return await interaction.response.send_message(
                embed=emb("❌ Invalid Field", ", ".join(sorted(allowed)), C["danger"]), ephemeral=True
            )
        value: Any = self.value.value.strip()
        if fld in {"price_usd", "price_inr"}:
            try:
                value = float(value.replace("$", "").replace("₹", ""))
                if fld == "price_usd" and value < 0:
                    raise ValueError
                if fld == "price_inr" and value <= 0:
                    raise ValueError
            except ValueError:
                return await interaction.response.send_message(
                    embed=emb("❌ Invalid Price", "Enter a valid numeric value.", C["danger"]), ephemeral=True
                )
        elif fld == "hidden":
            value = 1 if value.lower() in {"1", "true", "yes", "hide"} else 0
        elif fld == "delivery_type":
            value = value.lower()
            if value not in DELIVERY_TYPES:
                return await interaction.response.send_message(
                    embed=emb("❌ Invalid Delivery Type", ", ".join(DELIVERY_TYPES), C["danger"]),
                    ephemeral=True,
                )
        await DB.update_product(pid, fld, value)
        await interaction.response.send_message(
            embed=emb("✅ Product Updated", f"`{pid}` → `{fld}` = `{value}`", C["success"]),
            ephemeral=True,
        )


class DeleteProductModal(discord.ui.Modal, title="🗑️ Delete Product"):
    product_id = discord.ui.TextInput(label="Product ID")
    confirm = discord.ui.TextInput(label="Type CONFIRM")

    async def on_submit(self, interaction: discord.Interaction):
        if not is_staff(interaction.user):
            return await interaction.response.send_message(
                embed=emb("🔒 Staff Only", "You do not have permission.", C["danger"]), ephemeral=True
            )
        if self.confirm.value.strip().upper() != "CONFIRM":
            return await interaction.response.send_message(
                embed=emb("❌ Cancelled", "Type `CONFIRM` exactly.", C["danger"]), ephemeral=True
            )
        pid = self.product_id.value.strip().upper()
        if not DB.product(pid):
            return await interaction.response.send_message(
                embed=emb("❌ Not Found", f"`{pid}` does not exist.", C["danger"]), ephemeral=True
            )
        await DB.delete_product(pid)
        await interaction.response.send_message(
            embed=emb("🗑️ Product Deleted", f"`{pid}` and its remaining stock were deleted.", C["success"]),
            ephemeral=True,
        )


# ============================================================
# PAYMENT VIEWS
# ============================================================

class PaymentInfoView(discord.ui.View):
    def __init__(self, address: str, amount: float, symbol: str, uri: str):
        super().__init__(timeout=7200)
        self.address = address
        self.amount = amount
        self.symbol = symbol
        self.uri = uri

    @discord.ui.button(label="📱 Payment QR", style=discord.ButtonStyle.secondary)
    async def qr(self, interaction: discord.Interaction, button: discord.ui.Button):
        file = qr_file(self.uri, f"{self.symbol.lower()}_qr.png")
        await interaction.response.send_message(
            f"📱 **{self.symbol}**\nAmount: `{self.amount:.9f} {self.symbol}`",
            file=file,
            ephemeral=True,
        )

    @discord.ui.button(label="📋 Paste Details", style=discord.ButtonStyle.primary)
    async def details(self, interaction: discord.Interaction, button: discord.ui.Button):
        await interaction.response.send_message(
            f"Wallet:\n`{self.address}`\n\nAmount:\n`{self.amount:.9f} {self.symbol}`",
            ephemeral=True,
        )


async def current_order_for_channel(channel_id: int):
    row = DB.fetchone(
        """SELECT * FROM orders
        WHERE channel_id=? AND status IN ('pending','pending_upi','pending_verify')
        ORDER BY created_at DESC LIMIT 1""",
        (channel_id,),
    )
    return row


class AutoBuyPaymentView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=None)

    async def choose(self, interaction: discord.Interaction, symbol: str):
        order = await asyncio.to_thread(current_order_for_channel, interaction.channel.id)
        if not order:
            return await interaction.response.send_message(
                embed=emb("❌ No Pending Order", "No active order exists in this ticket.", C["danger"]),
                ephemeral=True,
            )
        if interaction.user.id != order["buyer_id"]:
            return await interaction.response.send_message(
                embed=emb("❌ Not Your Order", "Only the buyer can select payment.", C["danger"]),
                ephemeral=True,
            )
        if order["currency"]:
            return await interaction.response.send_message(
                embed=emb(
                    "⚠️ Payment Already Selected",
                    f"Payment method: **{order['currency']}**",
                    C["warn"],
                ),
                ephemeral=True,
            )
        if symbol == "UPI":
            return await self.upi(interaction, order)

        address = wallet_for(symbol)
        if not address:
            return await interaction.response.send_message(
                embed=emb(
                    "❌ Wallet Not Configured",
                    f"The administrator has not configured the `{symbol}` receiving wallet.",
                    C["danger"],
                ),
                ephemeral=True,
            )
        await interaction.response.defer()
        try:
            rate = await crypto_price(symbol)
        except Exception as e:
            log.warning("Price API failed: %s", e)
            return await interaction.followup.send(
                embed=emb("❌ Price API Error", "Could not fetch a live crypto rate. Try again shortly.", C["danger"]),
                ephemeral=True,
            )
        if not rate or rate <= 0:
            return await interaction.followup.send(
                embed=emb("❌ Price Error", "Could not calculate the payment amount.", C["danger"]),
                ephemeral=True,
            )
        amount = order["price_usd"] / rate
        expires = datetime.now(timezone.utc) + timedelta(minutes=ORDER_EXPIRY_MINUTES)
        await DB.update_order(
            order["id"],
            currency=symbol,
            expected_crypto=amount,
            expires_at=expires.isoformat(),
            status="pending",
        )
        uri = payment_uri(symbol, address, amount)
        file = qr_file(uri, f"{symbol.lower()}_pay.png")
        e = emb(
            f"💸 Payment Instructions · {symbol}",
            "Send the exact amount shown to the receiving address.\n"
            "Do not send on a different network.\n"
            "Your order expires automatically if payment is not confirmed.",
            C["gold"],
        )
        e.add_field(name="💸 Amount", value=f"```{amount:.9f} {symbol}```", inline=False)
        e.add_field(name="📬 Wallet", value=f"```{address}```", inline=False)
        e.add_field(name="💵 USD", value=f"${order['price_usd']:.2f}", inline=True)
        e.add_field(name="📈 Live Rate", value=f"1 {symbol} = ${rate:.6f}", inline=True)
        e.add_field(name="⏰ Expires", value=f"<t:{int(expires.timestamp())}:R>", inline=True)
        e.set_image(url=f"attachment://{symbol.lower()}_pay.png")
        await interaction.followup.send(
            embed=e,
            file=file,
            view=PaymentInfoView(address, amount, symbol, uri),
        )

    async def upi(self, interaction: discord.Interaction, order):
        if not UPI_ID:
            return await interaction.response.send_message(
                embed=emb("❌ UPI Not Configured", "Set `UPI_ID` in the environment.", C["danger"]),
                ephemeral=True,
            )
        amount = order["price_inr"] or order["price_usd"]
        await DB.update_order(
            order["id"],
            currency="UPI",
            status="pending_upi",
            price_inr=amount,
        )
        e = emb(
            "💳 UPI Payment Instructions",
            f"Send exactly **₹{amount:.2f} INR** to the UPI ID below.\n\n"
            "After payment, upload the screenshot in this ticket.\n"
            "Staff will verify it and use the delivery command.",
            0x1ABC9C,
        )
        e.add_field(name="💳 UPI ID", value=f"```{UPI_ID}```", inline=False)
        e.add_field(name="💳 INR", value=f"₹{amount:.2f}", inline=True)
        e.add_field(name="💰 USD", value=f"${order['price_usd']:.2f}", inline=True)
        await interaction.response.send_message(embed=e)

        staff_role = interaction.guild.get_role(STAFF_ROLE_ID) if interaction.guild else None
        await interaction.channel.send(
            content=staff_role.mention if staff_role else "",
            embed=emb(
                "🔔 UPI Order · Verification Needed",
                f"Buyer: <@{order['buyer_id']}>\n"
                f"Order: `{order['id']}`\n"
                f"Amount: **₹{amount:.2f}**\n\n"
                f"Verify the screenshot and run `{PREFIX}deliver {order['id']}`.",
                C["warn"],
            ),
        )

    @discord.ui.button(label="🪙 Litecoin", style=discord.ButtonStyle.secondary, custom_id="abpay:ltc", row=0)
    async def ltc(self, interaction, button):
        await self.choose(interaction, "LTC")

    @discord.ui.button(label="₿ Bitcoin", style=discord.ButtonStyle.primary, custom_id="abpay:btc", row=0)
    async def btc(self, interaction, button):
        await self.choose(interaction, "BTC")

    @discord.ui.button(label="◎ Solana", style=discord.ButtonStyle.success, custom_id="abpay:sol", row=1)
    async def sol(self, interaction, button):
        await self.choose(interaction, "SOL")

    @discord.ui.button(label="💵 USDT", style=discord.ButtonStyle.success, custom_id="abpay:usdt", row=1)
    async def usdt(self, interaction, button):
        await self.choose(interaction, "USDT")

    @discord.ui.button(label="💳 UPI", style=discord.ButtonStyle.primary, custom_id="abpay:upi", row=1)
    async def upi_btn(self, interaction, button):
        await self.choose(interaction, "UPI")

    @discord.ui.button(label="✖️ Cancel", style=discord.ButtonStyle.danger, custom_id="abpay:cancel", row=2)
    async def cancel(self, interaction, button):
        order = await asyncio.to_thread(current_order_for_channel, interaction.channel.id)
        if not order:
            return await interaction.response.send_message(
                embed=emb("❌ No Active Order", color=C["danger"]), ephemeral=True
            )
        if interaction.user.id != order["buyer_id"] and not is_staff(interaction.user):
            return await interaction.response.send_message(
                embed=emb("🔒 Not Allowed", "Only the buyer or staff can cancel.", C["danger"]),
                ephemeral=True,
            )
        await DB.update_order(order["id"], status="cancelled")
        await interaction.response.send_message(
            embed=emb("✖️ Order Cancelled", "This ticket will close in 5 seconds.", C["warn"])
        )
        await asyncio.sleep(5)
        try:
            await interaction.channel.delete(reason=f"AutoBuy order {order['id']} cancelled")
        except discord.HTTPException:
            pass

    @discord.ui.button(label="🔒 Close Ticket", style=discord.ButtonStyle.secondary, custom_id="abpay:close", row=2)
    async def close(self, interaction, button):
        if not is_staff(interaction.user) and interaction.user.id != (await asyncio.to_thread(
            lambda: (current_order_for_channel(interaction.channel.id) or {"buyer_id": 0})["buyer_id"]
        )):
            return await interaction.response.send_message(
                embed=emb("🔒 Not Allowed", "Only the buyer or staff can close this ticket.", C["danger"]),
                ephemeral=True,
            )
        await interaction.response.send_message("🔒 Closing ticket in 5 seconds…")
        await asyncio.sleep(5)
        try:
            await interaction.channel.delete(reason="AutoBuy ticket closed")
        except discord.HTTPException:
            pass


class VouchView(discord.ui.View):
    def __init__(self, order_id: str, buyer_id: int):
        super().__init__(timeout=None)
        self.order_id = order_id
        self.buyer_id = buyer_id

    @discord.ui.button(label="⭐ Vouch Now", style=discord.ButtonStyle.success, custom_id="abvouch:now")
    async def vouch(self, interaction: discord.Interaction, button):
        if interaction.user.id != self.buyer_id:
            return await interaction.response.send_message(
                "❌ This vouch request is not for you.", ephemeral=True
            )
        channel = interaction.guild.get_channel(VOUCH_CHANNEL_ID) if interaction.guild else None
        message = f"Vouch for order `{self.order_id}` — {interaction.guild.name if interaction.guild else SHOP_NAME}"
        if channel:
            await channel.send(f"{interaction.user.mention} {message}")
        await interaction.response.send_message(
            "⭐ Thank you! Your vouch has been recorded. This ticket will close shortly.",
            ephemeral=True,
        )
        row = DB.fetchone("SELECT * FROM vouches WHERE channel_id=?", (interaction.channel.id,))
        if row:
            await DB.update_vouch(interaction.channel.id, status="completed")
        await asyncio.sleep(3)
        try:
            await interaction.channel.delete(reason="AutoBuy vouch completed")
        except discord.HTTPException:
            pass


class ProofView(discord.ui.View):
    def __init__(self, buyer_id: int):
        super().__init__(timeout=3600)
        self.buyer_id = buyer_id

    @discord.ui.button(label="📸 Submit Proof", style=discord.ButtonStyle.primary)
    async def submit(self, interaction: discord.Interaction, button):
        if interaction.user.id != self.buyer_id:
            return await interaction.response.send_message("❌ Not your proof request.", ephemeral=True)
        pending_proof_memory[interaction.user.id] = str(interaction.channel.id)
        await interaction.response.send_message(
            "📸 Please upload your screenshot in your next message in this DM. "
            "The bot will forward it to the configured proof channel.",
            ephemeral=True,
        )

    @discord.ui.button(label="⏭️ Skip", style=discord.ButtonStyle.secondary)
    async def skip(self, interaction: discord.Interaction, button):
        await interaction.response.send_message("Skipped. Thank you!", ephemeral=True)


# ============================================================
# SHOP VIEW
# ============================================================

class ShopView(discord.ui.View):
    def __init__(self, index=0):
        super().__init__(timeout=None)
        self.index = index

    def rows(self):
        return DB.products()

    def current(self):
        rows = self.rows()
        if not rows:
            return None, 0, 0
        self.index %= len(rows)
        return rows[self.index], self.index, len(rows)

    async def refresh(self, interaction):
        row, idx, total = self.current()
        if not row:
            return await interaction.response.edit_message(embed=empty_shop_embed(), view=self)
        await interaction.response.edit_message(embed=product_embed(row, idx, total), view=self)

    @discord.ui.button(label="◀ Prev", style=discord.ButtonStyle.secondary, custom_id="abshop:prev", row=0)
    async def prev(self, interaction, button):
        rows = self.rows()
        if rows:
            self.index = (self.index - 1) % len(rows)
        await self.refresh(interaction)

    @discord.ui.button(label="Next ▶", style=discord.ButtonStyle.secondary, custom_id="abshop:next", row=0)
    async def next(self, interaction, button):
        rows = self.rows()
        if rows:
            self.index = (self.index + 1) % len(rows)
        await self.refresh(interaction)

    @discord.ui.button(label="🔄 Refresh", style=discord.ButtonStyle.primary, custom_id="abshop:refresh", row=0)
    async def refresh_btn(self, interaction, button):
        await self.refresh(interaction)

    @discord.ui.button(label="🛒 Buy Now", style=discord.ButtonStyle.success, custom_id="abshop:buy", row=1)
    async def buy(self, interaction, button):
        row, _, _ = self.current()
        if not row:
            return await interaction.response.send_message(
                embed=emb("❌ Empty Shop", "No products are available.", C["danger"]), ephemeral=True
            )
        stock = DB.stock_count(row["id"])
        if stock <= 0:
            return await interaction.response.send_message(
                embed=emb("❌ Out of Stock", f"**{row['name']}** is out of stock.", C["danger"]),
                ephemeral=True,
            )
        await interaction.response.send_modal(QuantityModal(row["id"]))

    @discord.ui.button(label="➕ Add Product", style=discord.ButtonStyle.secondary, custom_id="abshop:add", row=2)
    async def add_product(self, interaction, button):
        if not is_staff(interaction.user):
            return await interaction.response.send_message(
                "❌ Staff only.", ephemeral=True
            )
        await interaction.response.send_modal(AddProductModal())

    @discord.ui.button(label="📥 Add Stock", style=discord.ButtonStyle.primary, custom_id="abshop:stock", row=2)
    async def add_stock(self, interaction, button):
        if not is_staff(interaction.user):
            return await interaction.response.send_message("❌ Staff only.", ephemeral=True)
        row, _, _ = self.current()
        modal = AddStockModal()
        if row:
            modal.product_id.default = row["id"]
        await interaction.response.send_modal(modal)

    @discord.ui.button(label="✏️ Edit", style=discord.ButtonStyle.secondary, custom_id="abshop:edit", row=2)
    async def edit(self, interaction, button):
        if not is_staff(interaction.user):
            return await interaction.response.send_message("❌ Staff only.", ephemeral=True)
        await interaction.response.send_modal(EditProductModal())

    @discord.ui.button(label="🗑️ Delete", style=discord.ButtonStyle.danger, custom_id="abshop:delete", row=2)
    async def delete(self, interaction, button):
        if not is_staff(interaction.user):
            return await interaction.response.send_message("❌ Staff only.", ephemeral=True)
        await interaction.response.send_modal(DeleteProductModal())


class QuantityModal(discord.ui.Modal, title="🛒 Quantity"):
    quantity = discord.ui.TextInput(label="Quantity", default="1", max_length=3)

    def __init__(self, pid: str):
        super().__init__()
        self.pid = pid

    async def on_submit(self, interaction):
        try:
            qty = int(self.quantity.value.strip())
            if qty < 1:
                raise ValueError
        except ValueError:
            return await interaction.response.send_message(
                embed=emb("❌ Invalid Quantity", "Enter a whole number >= 1.", C["danger"]),
                ephemeral=True,
            )
        row = DB.product(self.pid)
        if not row:
            return await interaction.response.send_message(
                embed=emb("❌ Product Gone", "That product no longer exists.", C["danger"]),
                ephemeral=True,
            )
        available = DB.stock_count(self.pid)
        if qty > available:
            return await interaction.response.send_message(
                embed=emb(
                    "❌ Insufficient Stock",
                    f"Only **{available}** unit(s) are currently available.",
                    C["danger"],
                ),
                ephemeral=True,
            )

        # Prevent multiple active orders for the same buyer/product.
        existing = DB.fetchone(
            """SELECT * FROM orders
               WHERE buyer_id=? AND product_id=?
               AND status IN ('pending','pending_upi','pending_verify')
               LIMIT 1""",
            (interaction.user.id, self.pid),
        )
        if existing:
            ch = interaction.guild.get_channel(existing["channel_id"]) if interaction.guild else None
            return await interaction.response.send_message(
                embed=emb(
                    "⚠️ Existing Order",
                    f"You already have an active order: {ch.mention if ch else existing['id']}",
                    C["warn"],
                ),
                ephemeral=True,
            )

        await interaction.response.defer(ephemeral=True)
        channel = await create_ticket(interaction.user, interaction.guild, row, qty)
        if not channel:
            return await interaction.followup.send(
                embed=emb("❌ Ticket Creation Failed", "Check bot permissions/category configuration.", C["danger"]),
                ephemeral=True,
            )
        total = row["price_usd"] * qty
        text = f"**×{qty} {row['name']}** · **${total:.2f} USD**"
        await interaction.followup.send(
            embed=emb("✅ Order Created", f"{text}\n\nYour ticket: {channel.mention}", C["success"]),
            ephemeral=True,
        )


# ============================================================
# TICKET CREATION / DELIVERY
# ============================================================

async def create_ticket(member: discord.Member, guild: discord.Guild, product, qty: int):
    if not guild or not authorized_guild(guild):
        return None
    category = guild.get_channel(TICKET_CATEGORY_ID) if TICKET_CATEGORY_ID else None
    if category and not isinstance(category, discord.CategoryChannel):
        category = None

    safe_name = re.sub(r"[^a-z0-9-]", "-", member.name.lower()).strip("-")[:18] or "buyer"
    channel_name = f"buy-{product['id'].lower()}-{safe_name}"

    existing = discord.utils.get(guild.text_channels, name=channel_name)
    if existing:
        return None

    staff_role = guild.get_role(STAFF_ROLE_ID) if STAFF_ROLE_ID else None
    overwrites = {
        guild.default_role: discord.PermissionOverwrite(view_channel=False),
        member: discord.PermissionOverwrite(
            view_channel=True, send_messages=True, read_message_history=True, attach_files=True
        ),
        guild.me: discord.PermissionOverwrite(
            view_channel=True, send_messages=True, read_message_history=True, manage_channels=True,
            manage_messages=True, attach_files=True
        ),
    }
    if staff_role:
        overwrites[staff_role] = discord.PermissionOverwrite(
            view_channel=True, send_messages=True, read_message_history=True, attach_files=True
        )

    channel = await guild.create_text_channel(
        channel_name,
        category=category,
        overwrites=overwrites,
        topic=f"AutoBuy · {product['name']} · buyer={member.id}",
    )

    order_id = make_id("ORD")
    created = datetime.now(timezone.utc)
    expires = created + timedelta(minutes=ORDER_EXPIRY_MINUTES)
    price_inr = round(product["price_inr"] * qty, 2) if product["price_inr"] else None

    await DB.create_order({
        "id": order_id,
        "guild_id": guild.id,
        "channel_id": channel.id,
        "buyer_id": member.id,
        "product_id": product["id"],
        "qty": qty,
        "price_usd": product["price_usd"] * qty,
        "price_inr": price_inr,
        "created_at": created.isoformat(),
        "expires_at": expires.isoformat(),
    })

    e = emb(
        "🤖 AutoBuy Order Confirmed",
        f"Welcome {member.mention}! Select a payment method below.\n\n"
        "Crypto payments are checked automatically where supported.\n"
        "BTC/USDT detections require staff verification before delivery.\n"
        "UPI requires screenshot verification.",
        C["gold"],
    )
    e.add_field(name="🛍️ Product", value=product["name"], inline=True)
    e.add_field(name="🔢 Quantity", value=f"×{qty}", inline=True)
    e.add_field(name="💵 Total", value=f"${product['price_usd'] * qty:.2f}", inline=True)
    e.add_field(name="📦 Stock", value=str(DB.stock_count(product["id"])), inline=True)
    e.add_field(name="⏰ Expires", value=f"<t:{int(expires.timestamp())}:R>", inline=True)
    e.add_field(name="🆔 Order ID", value=f"`{order_id}`", inline=True)

    await channel.send(
        content=f"{member.mention} {staff_role.mention if staff_role else ''}",
        embed=e,
        view=AutoBuyPaymentView(),
    )

    await send_log(
        guild,
        emb(
            "🤖 AutoBuy Order Created",
            f"Buyer: {member.mention}\n"
            f"Product: `{product['id']}` · {product['name']}\n"
            f"Quantity: `{qty}`\n"
            f"Order: `{order_id}`\n"
            f"Channel: {channel.mention}",
            C["gold"],
        ),
    )
    return channel


async def deliver_order(order_id: str, actor: str, guild: discord.Guild, *, transaction_hash=None, amount=None):
    order = DB.order(order_id)
    if not order:
        return False, "Order not found."
    if order["status"] == "delivered":
        return False, "Order has already been delivered."
    if order["status"] not in {"pending_upi", "pending", "pending_verify"}:
        return False, f"Order status is `{order['status']}`."

    items = await DB.pop_stock(order["product_id"], order["qty"])
    if len(items) != order["qty"]:
        return False, f"Insufficient stock. Needed {order['qty']}, available stock was insufficient."

    tx = transaction_hash or order["payment_tx"] or "UPI-MANUAL"
    recv = amount if amount is not None else order["payment_received"]

    await DB.update_order(
        order_id,
        status="delivered",
        payment_tx=tx,
        payment_received=recv,
        delivered_at=now_iso(),
    )
    fresh = DB.order(order_id)
    await DB.log_delivery(fresh, items, actor)

    member = guild.get_member(order["buyer_id"])
    product = DB.product(order["product_id"])
    channel = guild.get_channel(order["channel_id"]) if order["channel_id"] else None

    dm_lines = [
        f"🎉 **Order Delivered — {product['name'] if product else order['product_id']}**",
        "",
        f"🧾 Order: `{order_id}`",
        f"📦 Quantity: `{order['qty']}`",
        f"💳 Payment: `{order['currency'] or 'Manual'}`",
        "",
    ]
    for idx, item in enumerate(items, 1):
        dm_lines += [f"📦 Item #{idx}:", f"```{item}```"]
    dm_lines.append("\nKeep your items safe. Contact staff if there is an issue.")

    dm_ok = await safe_dm(member, content="\n".join(dm_lines))

    if channel:
        await channel.send(
            embed=emb(
                "✅ Payment Verified + Delivered",
                f"Product: **{product['name'] if product else order['product_id']}**\n"
                f"Quantity: **{order['qty']}**\n"
                f"Keys/items sent to DM: **{'Yes' if dm_ok else 'No — DMs closed'}**\n"
                f"Verified by: **{actor}**",
                C["success"],
            )
        )

        # Vouch record.
        vouch_message = (
            f"Vouch for **{product['name'] if product else order['product_id']}** "
            f"from {SHOP_NAME} · Order `{order_id}`"
        )
        await DB.create_vouch(channel.id, member.id if member else order["buyer_id"], order_id, vouch_message)
        pending_vouch_memory.add(channel.id)
        await channel.send(
            content=member.mention if member else f"<@{order['buyer_id']}>",
            embed=emb(
                "⭐ Please Leave a Vouch!",
                f"Your order has been delivered.\n\n"
                f"**Suggested vouch:**\n`{vouch_message}`\n\n"
                "Use the button below after posting your vouch.",
                C["gold"],
            ),
            view=VouchView(order_id, order["buyer_id"]),
        )

    if member:
        await safe_dm(
            member,
            content="📸 Got your delivery? You can optionally submit a delivery screenshot.",
            view=ProofView(member.id),
        )

    await send_log(
        guild,
        emb(
            "💸 AutoBuy Delivered",
            f"Order: `{order_id}`\nBuyer: <@{order['buyer_id']}>\n"
            f"Product: `{order['product_id']}`\nQuantity: `{order['qty']}`\n"
            f"Currency: `{order['currency']}`\nTX: `{tx}`",
            C["success"],
        ),
    )
    return True, "Delivery completed."


# ============================================================
# PREFIX COMMANDS
# ============================================================

@bot.command(name="autobuyhelp", aliases=["abhelp", "autobuycommands"])
async def autobuyhelp(ctx):
    if not require_guild(ctx):
        return
    e = emb("🤖 AutoBuy Commands", color=C["brand"])
    commands_list = [
        ("shoppanel", "autobuyshop, shop", "Post the interactive shop panel"),
        ("productlist", "products, stocklist", "List products and stock"),
        ("addstock", "stockadd, loadstock", "Add stock"),
        ("stockcheck", "", "List stock items"),
        ("editkey", "", "Edit a stock item"),
        ("removekey", "", "Remove a stock item"),
        ("topselling", "", "Show top-selling products"),
        ("deliver", "manualdeliver", "Verify/deliver UPI or staff-verified orders"),
        ("orderlist", "pendingorders, orders", "List orders"),
        ("autobuyhelp", "abhelp, autobuycommands", "Show this help"),
    ]
    for name, aliases, description in commands_list:
        e.add_field(
            name=f"{PREFIX}{name}",
            value=f"Aliases: `{aliases or '—'}`\n{description}",
            inline=False,
        )
    e.set_footer(text=footer("Prefix commands are used to avoid slash-command registration limits"))
    await ctx.send(embed=e)


@bot.command(name="shoppanel", aliases=["autobuyshop", "shop"])
@commands.guild_only()
async def shoppanel(ctx):
    if not authorized_guild(ctx.guild):
        return await ctx.send(embed=emb("❌ Wrong Server", "AutoBuy is not enabled here.", C["danger"]))
    rows = DB.products()
    if not rows:
        await ctx.send(embed=empty_shop_embed(), view=ShopView())
        return
    await ctx.send(embed=product_embed(rows[0], 0, len(rows)), view=ShopView())


@bot.command(name="productlist", aliases=["products", "stocklist"])
@commands.guild_only()
async def productlist(ctx):
    if not is_staff(ctx.author):
        return await ctx.send(embed=emb("🔒 Staff Only", color=C["danger"]))
    rows = DB.products(include_hidden=True)
    if not rows:
        return await ctx.send(embed=emb("❌ No Products", color=C["danger"]))
    e = emb("📦 Product List", color=C["brand"])
    for row in rows[:25]:
        e.add_field(
            name=f"`{row['id']}` · {row['name']}",
            value=(
                f"Price: **${row['price_usd']:.2f}**\n"
                f"Stock: **{DB.stock_count(row['id'])}**\n"
                f"Sold: **{row['sold']}**\n"
                f"Visible: **{'No' if row['hidden'] else 'Yes'}**"
            ),
            inline=False,
        )
    await ctx.send(embed=e)


@bot.command(name="addstock", aliases=["stockadd", "loadstock"])
@commands.guild_only()
async def addstock(ctx, pid: str = "", *, keys: str = ""):
    if not is_staff(ctx.author):
        return await ctx.send(embed=emb("🔒 Staff Only", color=C["danger"]))
    pid = pid.upper().strip()
    if not DB.product(pid):
        return await ctx.send(embed=emb("❌ Product Not Found", f"`{pid}` does not exist.", C["danger"]))
    items = [x.strip() for x in (keys.split("|||") if "|||" in keys else keys.splitlines()) if x.strip()]
    if not items:
        return await ctx.send(
            embed=emb("❌ No Stock", f"Usage: `{PREFIX}addstock {pid} key1 ||| key2`", C["danger"])
        )
    await DB.add_stock(pid, items)
    await ctx.send(
        embed=emb(
            "✅ Stock Added",
            f"Added **{len(items)}** item(s) to `{pid}`.\nCurrent stock: **{DB.stock_count(pid)}**",
            C["success"],
        )
    )


@bot.command(name="stockcheck")
@commands.guild_only()
async def stockcheck(ctx, product_id: str = ""):
    if not is_staff(ctx.author):
        return await ctx.send(embed=emb("🔒 Staff Only", color=C["danger"]))
    pid = product_id.upper().strip()
    if not pid:
        return await ctx.send(embed=emb("❌ Product ID Required", color=C["danger"]))
    items = DB.stock_items(pid)
    if not items:
        return await ctx.send(embed=emb("📦 Empty Stock", f"`{pid}` has no stock.", C["warn"]))
    e = emb("📦 Stock Check", f"Product `{pid}` · {len(items)} item(s)", C["brand"])
    for row in items[:50]:
        safe = str(row["item"]).replace("`", "ˋ")
        e.add_field(name=f"#{row['id']}", value=f"```{safe}```", inline=False)
    await ctx.send(embed=e)


@bot.command(name="editkey")
@commands.guild_only()
async def editkey(ctx, product_id: str = "", index: str = "", *, new_key: str = ""):
    if not is_staff(ctx.author):
        return await ctx.send(embed=emb("🔒 Staff Only", color=C["danger"]))
    try:
        idx = int(index)
        if idx < 1:
            raise ValueError
    except ValueError:
        return await ctx.send(embed=emb("❌ Invalid Index", f"Usage: `{PREFIX}editkey PID INDEX new_key`", C["danger"]))
    pid = product_id.upper()
    rows = DB.stock_items(pid)
    if idx > len(rows):
        return await ctx.send(embed=emb("❌ Index Out Of Range", color=C["danger"]))
    if not new_key.strip():
        return await ctx.send(embed=emb("❌ Empty Key", color=C["danger"]))
    stock_id = rows[idx - 1]["id"]
    async with DB.lock:
        DB.execute("UPDATE stock SET item=? WHERE id=?", (new_key.strip(), stock_id))
    await ctx.send(embed=emb("✅ Stock Item Updated", f"`{pid}` item #{idx} updated.", C["success"]))


@bot.command(name="removekey")
@commands.guild_only()
async def removekey(ctx, product_id: str = "", index: str = ""):
    if not is_staff(ctx.author):
        return await ctx.send(embed=emb("🔒 Staff Only", color=C["danger"]))
    try:
        idx = int(index)
        if idx < 1:
            raise ValueError
    except ValueError:
        return await ctx.send(embed=emb("❌ Invalid Index", f"Usage: `{PREFIX}removekey PID INDEX`", C["danger"]))
    pid = product_id.upper()
    rows = DB.stock_items(pid)
    if idx > len(rows):
        return await ctx.send(embed=emb("❌ Index Out Of Range", color=C["danger"]))
    stock_id = rows[idx - 1]["id"]
    async with DB.lock:
        DB.execute("DELETE FROM stock WHERE id=?", (stock_id,))
    await ctx.send(embed=emb("🗑️ Stock Removed", f"`{pid}` item #{idx} removed.", C["success"]))


@bot.command(name="topselling")
@commands.guild_only()
async def topselling(ctx):
    if not is_staff(ctx.author):
        return await ctx.send(embed=emb("🔒 Staff Only", color=C["danger"]))
    rows = DB.fetchall("SELECT * FROM products ORDER BY sold DESC LIMIT 10")
    e = emb("🏆 Top Selling Products", color=C["gold"])
    for i, row in enumerate(rows, 1):
        e.add_field(
            name=f"{i}. {row['name']}",
            value=f"`{row['id']}` · Sold: **{row['sold']}** · Stock: **{DB.stock_count(row['id'])}**",
            inline=False,
        )
    await ctx.send(embed=e)


@bot.command(name="orderlist", aliases=["pendingorders", "orders"])
@commands.guild_only()
async def orderlist(ctx, status: str = "pending"):
    if not is_staff(ctx.author):
        return await ctx.send(embed=emb("🔒 Staff Only", color=C["danger"]))
    rows = DB.all_orders(status)
    if not rows:
        return await ctx.send(embed=emb("❌ No Orders", f"No `{status}` orders.", C["danger"]))
    e = emb("📋 Orders", f"Showing up to 15 `{status}` order(s).")
    for row in rows[:15]:
        crypto = (
            f"{row['expected_crypto']:.9f} {row['currency']}"
            if row["expected_crypto"] and row["currency"] else "—"
        )
        e.add_field(
            name=f"`{row['id']}` · {row['status'].upper()}",
            value=(
                f"Buyer: <@{row['buyer_id']}>\n"
                f"Product: `{row['product_id']}` ×{row['qty']}\n"
                f"USD: ${row['price_usd']:.2f} · Payment: {crypto}"
            ),
            inline=False,
        )
    await ctx.send(embed=e)


@bot.command(name="deliver", aliases=["manualdeliver"])
@commands.guild_only()
async def deliver(ctx, order_id: str = ""):
    if not is_staff(ctx.author):
        return await ctx.send(embed=emb("🔒 Staff Only", color=C["danger"]))
    if not order_id:
        row = await asyncio.to_thread(current_order_for_channel, ctx.channel.id)
        if row:
            order_id = row["id"]
    if not order_id:
        return await ctx.send(
            embed=emb("❌ Order Required", f"Usage: `{PREFIX}deliver ORDER_ID`", C["danger"])
        )
    row = DB.order(order_id.upper())
    if not row:
        return await ctx.send(embed=emb("❌ Order Not Found", color=C["danger"]))
    if row["status"] == "pending" and row["currency"] not in {"BTC", "USDT"}:
        return await ctx.send(
            embed=emb("⚠️ Payment Not Verified", "Do not manually deliver an unpaid order.", C["warn"])
        )
    if row["status"] == "pending" and row["currency"] in {"BTC", "USDT"}:
        # Staff explicitly confirms a detected transaction.
        if not row["payment_tx"]:
            return await ctx.send(embed=emb("❌ No Payment TX", color=C["danger"]))
    ok, message = await deliver_order(row["id"], str(ctx.author), ctx.guild)
    await ctx.send(embed=emb("✅ Delivery Complete" if ok else "❌ Delivery Failed", message,
                              C["success"] if ok else C["danger"]))


# ============================================================
# PAYMENT WATCHER
# ============================================================

def order_created_ts(row) -> int:
    try:
        return int(datetime.fromisoformat(row["created_at"]).timestamp())
    except Exception:
        return 0


def matches_payment(received: float, expected: float) -> bool:
    tolerance = max(expected * PAYMENT_TOLERANCE, 1e-12)
    return abs(received - expected) <= tolerance


async def process_payment_hits(symbol: str, hits: list[dict]):
    if not hits:
        return
    active = [o for o in DB.pending_orders() if o["currency"] == symbol and o["status"] == "pending"]
    if not active:
        return

    used_local = set()
    for hit in hits:
        tx = hit.get("tx_hash")
        amount = float(hit.get("amount", 0))
        if not tx or amount <= 0 or tx in used_local or DB.transaction_used(tx):
            continue
        hit_time = int(hit.get("timestamp") or 0)

        candidates = []
        for order in active:
            if order["id"] in used_local:
                continue
            if order["expected_crypto"] is None:
                continue
            if hit_time and hit_time < order_created_ts(order) - 120:
                continue
            if matches_payment(amount, float(order["expected_crypto"])):
                candidates.append(order)

        if not candidates:
            continue

        # Oldest matching order wins, preventing the same payment from satisfying
        # multiple same-amount orders.
        order = sorted(candidates, key=lambda x: x["created_at"])[0]
        used_local.add(order["id"])

        await DB.record_payment(
            tx, order["id"], symbol, amount, wallet_for(symbol),
            "detected", hit
        )
        await DB.update_order(
            order["id"],
            payment_tx=tx,
            payment_received=amount,
        )

        if symbol in {"BTC", "USDT"}:
            await DB.update_order(order["id"], status="pending_verify")
            guild = bot.get_guild(order["guild_id"])
            channel = guild.get_channel(order["channel_id"]) if guild else None
            if channel:
                staff = guild.get_role(STAFF_ROLE_ID) if guild and STAFF_ROLE_ID else None
                await channel.send(
                    content=staff.mention if staff else "",
                    embed=emb(
                        f"💰 {symbol} Payment Detected · Verification Required",
                        f"Amount detected: `{amount:.9f} {symbol}`\n"
                        f"TX: `{tx}`\n\n"
                        f"Verify the transaction and run `{PREFIX}deliver {order['id']}`.",
                        C["warn"],
                    ),
                )
        else:
            guild = bot.get_guild(order["guild_id"])
            if guild:
                ok, msg = await deliver_order(
                    order["id"],
                    "Automatic Payment Verification",
                    guild,
                    transaction_hash=tx,
                    amount=amount,
                )
                log.info("Auto-delivery %s: %s", order["id"], msg)


@tasks.loop(seconds=PAYMENT_CHECK_INTERVAL)
async def payment_watcher():
    try:
        # Expire old orders.
        now = datetime.now(timezone.utc)
        for order in DB.pending_orders():
            try:
                expires = datetime.fromisoformat(order["expires_at"])
            except Exception:
                continue
            if now > expires and order["status"] in {"pending", "pending_upi", "pending_verify"}:
                await DB.update_order(order["id"], status="expired")
                guild = bot.get_guild(order["guild_id"])
                channel = guild.get_channel(order["channel_id"]) if guild else None
                if channel:
                    await channel.send(
                        embed=emb(
                            "⏰ Order Expired",
                            "This order expired without a completed payment verification.",
                            C["danger"],
                        )
                    )

        # Group active crypto orders by currency.
        pending = [o for o in DB.pending_orders() if o["status"] == "pending" and o["currency"]]
        if not pending:
            return

        if any(o["currency"] == "LTC" for o in pending):
            try:
                await process_payment_hits("LTC", await get_ltc_payments(LTC_WALLET))
            except Exception as e:
                log.warning("LTC watcher: %s", e)

        if any(o["currency"] == "SOL" for o in pending):
            try:
                oldest = min(order_created_ts(o) for o in pending if o["currency"] == "SOL")
                await process_payment_hits("SOL", await get_sol_payments(SOL_WALLET, oldest))
            except Exception as e:
                log.warning("SOL watcher: %s", e)

        if any(o["currency"] == "BTC" for o in pending):
            try:
                await process_payment_hits("BTC", await get_btc_payments(BTC_WALLET))
            except Exception as e:
                log.warning("BTC watcher: %s", e)

        if any(o["currency"] == "USDT" for o in pending):
            try:
                await process_payment_hits("USDT", await get_usdt_payments(USDT_WALLET))
            except Exception as e:
                log.warning("USDT watcher: %s", e)

    except Exception:
        log.exception("Payment watcher iteration failed")


@payment_watcher.before_loop
async def before_payment_watcher():
    await bot.wait_until_ready()


# ============================================================
# VOUCH REMINDER
# ============================================================

@tasks.loop(seconds=VOUCH_REMINDER_INTERVAL)
async def vouch_reminder():
    try:
        rows = DB.fetchall(
            "SELECT * FROM vouches WHERE status='pending'"
        )
        for row in rows:
            guild = None
            channel = None
            # Channel IDs are globally unique enough for Discord cache lookup.
            for g in bot.guilds:
                channel = g.get_channel(row["channel_id"])
                if channel:
                    guild = g
                    break
            if not channel:
                await DB.update_vouch(row["channel_id"], status="cancelled")
                continue

            member = guild.get_member(row["buyer_id"])
            if not member:
                continue
            last = row["last_reminded"]
            if last:
                try:
                    last_dt = datetime.fromisoformat(last)
                    if datetime.now(timezone.utc) - last_dt < timedelta(seconds=VOUCH_REMINDER_INTERVAL):
                        continue
                except Exception:
                    pass
            vouch_channel = guild.get_channel(VOUCH_CHANNEL_ID) if VOUCH_CHANNEL_ID else None
            location = vouch_channel.mention if vouch_channel else "the configured vouch channel"
            await safe_dm(
                member,
                content=(
                    "⭐ **Vouch Reminder**\n\n"
                    f"Please leave your vouch in {location}:\n"
                    f"`{row['message']}`"
                ),
            )
            await DB.update_vouch(row["channel_id"], last_reminded=now_iso())
    except Exception:
        log.exception("Vouch reminder failed")


@vouch_reminder.before_loop
async def before_vouch_reminder():
    await bot.wait_until_ready()


# ============================================================
# OPTIONAL DELIVERY PROOF HANDLING
# ============================================================

@bot.event
async def on_message(message: discord.Message):
    if message.author.bot:
        return

    if isinstance(message.channel, discord.DMChannel) and message.author.id in pending_proof_memory:
        if message.attachments and PROOF_CHANNEL_ID:
            channel = None
            for guild in bot.guilds:
                channel = guild.get_channel(PROOF_CHANNEL_ID)
                if channel:
                    break
            if channel:
                for attachment in message.attachments[:3]:
                    try:
                        data = await attachment.read()
                        file = discord.File(io.BytesIO(data), filename=attachment.filename)
                        await channel.send(
                            embed=emb(
                                "📸 Delivery Proof",
                                f"Buyer: <@{message.author.id}>\nFile: `{attachment.filename}`",
                                C["info"],
                            ),
                            file=file,
                        )
                    except Exception:
                        log.exception("Proof forwarding failed")
            pending_proof_memory.pop(message.author.id, None)
            await message.channel.send("✅ Your proof was submitted.")
        else:
            await bot.process_commands(message)
            return

    await bot.process_commands(message)


# ============================================================
# WEBHOOK
# ============================================================

async def webhook_handler(request: web.Request):
    if not WEBHOOK_SECRET:
        return web.json_response({"ok": False, "error": "webhook disabled"}, status=503)

    supplied = request.headers.get("X-Webhook-Secret", "")
    if not hmac.compare_digest(supplied, WEBHOOK_SECRET):
        return web.json_response({"ok": False, "error": "unauthorized"}, status=401)

    try:
        body = await request.json()
    except Exception:
        return web.json_response({"ok": False, "error": "invalid json"}, status=400)

    tx_hash = str(body.get("tx_hash", "")).strip()
    coin = str(body.get("coin", "")).upper().strip()
    address = str(body.get("address", "")).strip()
    try:
        amount = float(body.get("amount", 0))
    except Exception:
        amount = 0

    if not tx_hash or coin not in {"BTC", "LTC", "SOL", "USDT"} or amount <= 0:
        return web.json_response({"ok": False, "error": "invalid payload"}, status=400)

    if address.lower() != wallet_for(coin).lower():
        return web.json_response({"ok": False, "error": "wrong destination"}, status=400)

    if DB.transaction_used(tx_hash):
        return web.json_response({"ok": True, "duplicate": True})

    await process_payment_hits(
        coin,
        [{"tx_hash": tx_hash, "amount": amount, "timestamp": int(time.time())}],
    )
    return web.json_response({"ok": True})


async def health_handler(request):
    return web.json_response({
        "ok": True,
        "bot_ready": bot.is_ready(),
        "guilds": len(bot.guilds),
        "timestamp": now_iso(),
    })


async def start_web_server():
    global web_runner
    if not WEBHOOK_ENABLED:
        return
    app = web.Application()
    app.router.add_get("/health", health_handler)
    app.router.add_post("/payment-webhook", webhook_handler)
    web_runner = web.AppRunner(app)
    await web_runner.setup()
    site = web.TCPSite(web_runner, WEBHOOK_HOST, WEBHOOK_PORT)
    await site.start()
    log.info("HTTP server listening on %s:%s", WEBHOOK_HOST, WEBHOOK_PORT)


async def stop_web_server():
    global web_runner
    if web_runner:
        await web_runner.cleanup()
        web_runner = None


# ============================================================
# STARTUP / SHUTDOWN
# ============================================================

COMMAND_INVENTORY = [
    "autobuyhelp",
    "shoppanel",
    "productlist",
    "addstock",
    "stockcheck",
    "editkey",
    "removekey",
    "topselling",
    "orderlist",
    "deliver",
]


@bot.event
async def on_ready():
    log.info("Logged in as %s (%s)", bot.user, bot.user.id if bot.user else "?")
    log.info("AutoBuy command inventory: %d commands", len(COMMAND_INVENTORY))
    log.info("Commands: %s", ", ".join(COMMAND_INVENTORY))
    log.info("Persistent views: ShopView + AutoBuyPaymentView")
    if not payment_watcher.is_running():
        payment_watcher.start()
    if not vouch_reminder.is_running():
        vouch_reminder.start()


@bot.event
async def setup_hook():
    await DB.connect()
    bot.add_view(ShopView())
    bot.add_view(AutoBuyPaymentView())
    await start_web_server()


@bot.event
async def on_command_error(ctx, error):
    if isinstance(error, commands.CommandNotFound):
        return
    if isinstance(error, commands.MissingRequiredArgument):
        return await ctx.send(
            embed=emb("❌ Missing Argument", f"Usage: `{PREFIX}{ctx.command.qualified_name} {ctx.command.signature}`",
                      C["danger"])
        )
    if isinstance(error, commands.BadArgument):
        return await ctx.send(embed=emb("❌ Invalid Argument", str(error), C["danger"]))
    if isinstance(error, commands.NoPrivateMessage):
        return await ctx.send(embed=emb("❌ Server Only", color=C["danger"]))
    if isinstance(error, commands.MissingPermissions):
        return await ctx.send(embed=emb("🔒 Missing Permissions", color=C["danger"]))
    log.exception("Command error in %s", getattr(ctx.command, "qualified_name", "?"), exc_info=error)
    try:
        await ctx.send(embed=emb("❌ Unexpected Error", "An internal error occurred. Check the bot logs.", C["danger"]))
    except discord.HTTPException:
        pass


async def shutdown():
    log.info("Shutting down AutoBuy...")
    if payment_watcher.is_running():
        payment_watcher.cancel()
    if vouch_reminder.is_running():
        vouch_reminder.cancel()
    await stop_web_server()
    global HTTP_SESSION
    if HTTP_SESSION and not HTTP_SESSION.closed:
        await HTTP_SESSION.close()
    await DB.close()


async def main():
    if not TOKEN:
        raise RuntimeError("DISCORD_TOKEN is missing.")
    await bot.start(TOKEN)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
