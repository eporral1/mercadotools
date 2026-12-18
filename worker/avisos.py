"""MercadoTools: consulta periódica y envío. Python 3.10+, biblioteca estándar."""
import argparse
import json
import os
import re
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from whatsapp import WhatsApp
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

HERE = Path(__file__).resolve().parent


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def config():
    path = HERE / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())
    return os.environ


def validate_url(url, auth=True):
    p = urlsplit(url)
    local = p.hostname in ("127.0.0.1", "localhost", "::1")
    if not p.hostname or p.username is not None or p.fragment or p.query:
        raise ValueError("URL")
    if not (p.scheme == "https" or (local and p.scheme == "http")):
        raise ValueError("HTTPS")
    if not local and not auth:
        raise ValueError("Falta autenticación para servidor remoto")


def post(url, payload, key, timeout, event=None):
    validate_url(url, key or event is not None)
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    if event:
        headers["Idempotency-Key"] = "mt-" + event
    request = Request(url, json.dumps(payload, ensure_ascii=False).encode(), headers)
    with build_opener(NoRedirect).open(request, timeout=timeout) as response:
        if not 200 <= response.status < 300:
            raise ValueError("Respuesta inesperada")
        body = response.read(8_000_001)
        if len(body) > 8_000_000:
            raise ValueError("Respuesta demasiado grande")
        if event and (not body or body.strip().lower() == b"ok"):
            return {}
        result = json.loads(body)
        if not isinstance(result, dict) or result.get("error") or any(
            result.get(k) is False for k in ("success", "ok", "sent")
        ):
            raise ValueError("Respuesta inválida")
        return result


def history(path):
    db = sqlite3.connect(path, timeout=10)
    db.execute("""CREATE TABLE IF NOT EXISTS avisos(
        evento TEXT PRIMARY KEY, estado TEXT NOT NULL, fecha INTEGER NOT NULL)""")
    return db


def prepare(q):
    seller, question = str(q["sellerId"]), str(q["questionId"])
    phone = str(q["telefono"]).strip()
    if not all(re.fullmatch(r"[1-9][0-9]*", v) for v in (seller, question)):
        raise ValueError("Identificador inválido")
    if not re.fullmatch(r"\+?[1-9][0-9]{7,14}", phone):
        raise ValueError("Teléfono inválido")
    text = q["text"]
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Pregunta vacía")
    message = ("🤔 *PREGUNTA ML*\n\n*Publicación:* " + str(q.get("itemId") or "Mercado Libre")
               + "\n*Pregunta:* " + text.strip()[:3000]
               + "\n\n*Responder en:*\nhttps://www.mercadolibre.com.ar/preguntas/vendedor")
    return seller + ":" + question, {"numero": phone, "mensaje": message}


def run(cfg, db, mode, send=post):
    if mode == "revisar":
        rows = db.execute("SELECT evento FROM avisos WHERE estado='revisar'").fetchall()
        for event, in rows:
            print("Verificar en el emisor:", event)
        print("Envíos por revisar:", len(rows))
        return int(bool(rows))
    from meli_directo import questions as consultar
    sender = WhatsApp(cfg, send)
    if mode == "enviar":
        validate_url(sender.url)
    data = consultar(cfg)
    seller = cfg.get("SELLER_ID", "").strip()
    questions, failed = data["questions"], data["failed"]
    if not isinstance(questions, list) or not isinstance(failed, list):
        raise ValueError("Respuesta inesperada")
    if failed:
        print("Tiendas con error:", len(failed), file=sys.stderr)
    if mode == "buscar":
        for question in questions:
            print("Vendedor", question["sellerId"], "| Pregunta", question["questionId"],
                  "|", question.get("text", ""), flush=True)
        print("Preguntas pendientes:", len(questions), "| Tiendas con error:", len(failed), flush=True)
        return int(bool(failed))
    seen = set()
    sent = errors = 0
    for q in questions:
        try:
            event, body = prepare(q)
            if seller and str(q["sellerId"]) != seller:
                raise ValueError()
        except (TypeError, KeyError, ValueError):
            errors += 1
            continue
        if event in seen or db.execute("SELECT 1 FROM avisos WHERE evento=?", (event,)).fetchone():
            continue
        seen.add(event)
        if mode == "probar":
            continue
        # Un solo proceso puede reservar la pregunta. Si cae tras enviar,
        # evitamos duplicados hasta que se confirme el resultado.
        with db:
            state = "omitido" if mode == "inicializar" else "revisar"
            claim = db.execute("INSERT OR IGNORE INTO avisos VALUES (?,?,?)", (event, state, int(time.time())))
        if not claim.rowcount or mode == "inicializar":
            continue
        try:
            sender.send(event, body)
        except (OSError, ValueError, TimeoutError, HTTPError) as exc:
            errors += 1
            print("Revisar evento", event, type(exc).__name__, file=sys.stderr)
            continue
        with db:
            db.execute("UPDATE avisos SET estado='enviado' WHERE evento=?", (event,))
        sent += 1
    pending = db.execute("SELECT count(*) FROM avisos WHERE estado='revisar'").fetchone()[0]
    print(f"{mode} | pendientes ML {len(questions)} | nuevas {len(seen)} | aceptadas {sent} "
          f"| errores {errors} | por revisar {pending}", flush=True)
    return int(bool(errors or failed or pending))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("modo", nargs="?", default="probar",
                        choices=["buscar", "probar", "inicializar", "enviar", "revisar", "reintentar", "confirmar"])
    parser.add_argument("--evento", help="ID_VENDEDOR:ID_PREGUNTA")
    parser.add_argument("--cada", type=int, default=0, help="Intervalo de ejecución en segundos")
    args = parser.parse_args()
    if args.cada and (args.cada < 60 or args.modo not in ("enviar", "buscar")):
        parser.error("--cada requiere buscar o enviar y al menos 60 segundos")
    if args.modo in ("confirmar", "reintentar") and not args.evento:
        parser.error("Falta --evento")
    os.umask(0o077)
    cfg = config()
    path = Path(cfg.get("DB_PATH") or "avisos.db")
    if not path.is_absolute():
        path = HERE / path
    with closing(history(path)) as db:
        if args.modo in ("confirmar", "reintentar"):
            sql = "DELETE FROM avisos" if args.modo == "reintentar" else "UPDATE avisos SET estado='enviado'"
            with db:
                result = db.execute(sql + " WHERE evento=? AND estado='revisar'", (args.evento,))
            print("Registros actualizados:", result.rowcount)
            return int(not result.rowcount)
        while True:
            try:
                status = run(cfg, db, args.modo)
            except ImportError:
                print("Falta instalar cryptography. Ejecutá: python -m pip install -r requirements.txt", file=sys.stderr, flush=True)
                return 2
            except ValueError as exc:
                print("Configuración o datos inválidos:", str(exc), file=sys.stderr, flush=True)
                status = 2
            except (OSError, KeyError, TypeError, sqlite3.Error) as exc:
                print("Error de configuración, conexión o datos:", type(exc).__name__,
                      getattr(exc, "code", ""), file=sys.stderr)
                status = 2
            if not args.cada:
                return status
            time.sleep(args.cada)


if __name__ == "__main__":
    sys.exit(main())
