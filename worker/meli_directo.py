"""Consulta directa a Supabase y Mercado Libre."""
import hashlib
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def required(cfg, name):
    value = cfg.get(name, "").strip()
    if not value:
        raise ValueError("Falta " + name)
    return value


def encryption_key(cfg):
    value = required(cfg, "DB_ENCRYPTION_KEY")
    if re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return bytes.fromhex(value)
    return hashlib.pbkdf2_hmac("sha256", value.encode(), b"meli-oauth-secure-salt-v1", 100000, 32)


def decrypt(value, key):
    if not value.startswith("enc:gcm:"):
        raise ValueError("El token no está cifrado")
    _, _, iv, tag, data = value.split(":")
    return AESGCM(key).decrypt(bytes.fromhex(iv), bytes.fromhex(data) + bytes.fromhex(tag), None).decode()


def encrypt(value, key):
    iv = secrets.token_bytes(12)
    data = AESGCM(key).encrypt(iv, value.encode(), None)
    return ":".join(("enc", "gcm", iv.hex(), data[-16:].hex(), data[:-16].hex()))


def http(url, headers, data=None, method=None):
    request = Request(url, data=data, headers=headers, method=method)
    with build_opener(NoRedirect).open(request, timeout=20) as response:
        body = response.read(8_000_001)
        if len(body) > 8_000_000:
            raise ValueError("Respuesta demasiado grande")
        return json.loads(body) if body else None


class Supabase:
    def __init__(self, cfg):
        base = required(cfg, "SUPABASE_URL").rstrip("/")
        if not base.startswith("https://") or "/" in base[8:]:
            raise ValueError("SUPABASE_URL inválida")
        key = required(cfg, "SUPABASE_KEY")
        self.url = base + "/rest/v1/meli_tokens"
        self.headers = {"apikey": key, "Content-Type": "application/json", "Prefer": "return=representation"}
        if not key.startswith("sb_secret_"):
            self.headers["Authorization"] = "Bearer " + key

    def rows(self, filters):
        return http(self.url + "?" + urlencode(filters), self.headers)

    def update(self, filters, fields):
        return http(self.url + "?" + urlencode(filters), self.headers,
                    json.dumps(fields).encode(), "PATCH")


def access_token(row, cfg, db, key):
    now = datetime.now(timezone.utc)
    expiry = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
    if expiry > now + timedelta(minutes=2):
        return decrypt(row["access_token"], key)
    refresh = decrypt(row["refresh_token"], key)
    filters = {"user_id": "eq." + str(row["user_id"]), "refresh_token": "eq." + row["refresh_token"],
               "or": "(refresh_until.is.null,refresh_until.lt." + now.isoformat() + ")"}
    lease = (now + timedelta(seconds=90)).isoformat()
    claim = db.update(filters, {"refresh_until": lease})
    if not claim:
        raise ValueError("Renovación ocupada")
    # El bloqueo compartido evita gastar dos veces el refresh token.
    payload = urlencode({"grant_type": "refresh_token", "refresh_token": refresh,
                         "client_id": required(cfg, "MELI_CLIENT_ID"),
                         "client_secret": required(cfg, "MELI_CLIENT_SECRET")}).encode()
    result = http("https://api.mercadolibre.com/oauth/token",
                  {"Content-Type": "application/x-www-form-urlencoded"}, payload)
    if str(result["user_id"]) != str(row["user_id"]) or not result.get("refresh_token"):
        raise ValueError("Identidad de renovación incorrecta")
    fields = {"access_token": encrypt(result["access_token"], key),
              "refresh_token": encrypt(result["refresh_token"], key),
              "expires_at": (now + timedelta(seconds=int(result["expires_in"]))).isoformat(),
              "expires_in": int(result["expires_in"]), "refresh_until": None,
              "updated_at": now.isoformat()}
    saved = db.update({"user_id": filters["user_id"], "refresh_until": "eq." + lease}, fields)
    if not saved:
        raise ValueError("No se confirmó la renovación; revisar autorización")
    return result["access_token"]


def questions(cfg):
    key = encryption_key(cfg)
    db = Supabase(cfg)
    filters = {"select": "user_id,telefono,active,access_token,refresh_token,expires_at",
               "active": "eq.true"}
    seller = cfg.get("SELLER_ID", "").strip()
    if seller:
        if not re.fullmatch(r"[1-9][0-9]*", seller):
            raise ValueError("SELLER_ID inválido")
        filters["user_id"] = "eq." + seller
    rows = db.rows(filters)
    pending, failed = [], []
    for row in rows:
        if not row.get("telefono"):
            continue
        try:
            token = access_token(row, cfg, db, key)
            headers = {"Authorization": "Bearer " + token}
            me = http("https://api.mercadolibre.com/users/me", headers)
            if str(me["id"]) != str(row["user_id"]):
                raise ValueError("Vendedor incorrecto")
            offset = 0
            for _ in range(10):
                query = urlencode({"status": "UNANSWERED", "api_version": 4, "limit": 50, "offset": offset})
                page = http("https://api.mercadolibre.com/my/received_questions/search?" + query, headers)
                items = page["questions"]
                if any(str(q["seller_id"]) != str(row["user_id"]) for q in items):
                    raise ValueError("Preguntas de otro vendedor")
                for q in items:
                    if q.get("status") == "UNANSWERED":
                        pending.append(dict(sellerId=row["user_id"], telefono=row["telefono"],
                                            questionId=q["id"], itemId=q.get("item_id"), text=q["text"]))
                offset += len(items)
                total = page.get("total", page.get("paging", {}).get("total", offset))
                if not items or offset >= total:
                    break
            else:
                failed.append(row["user_id"])
        except Exception:
            failed.append(row["user_id"])
    return {"questions": pending, "failed": failed}
