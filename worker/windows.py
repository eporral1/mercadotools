import json
import secrets
import socket
import subprocess
import sys
from urllib.request import build_opener

from avisos import HERE, NoRedirect, config, validate_url


def main():
    env = HERE / ".env"
    if not env.exists():
        template = (HERE / ".env.example").read_text(encoding="utf-8-sig")
        with env.open("x", encoding="utf-8") as file:
            file.write(template.replace("WORKER_API_KEY=", "WORKER_API_KEY=" + secrets.token_hex(32)))
        print("Configuración local creada. Copiá WORKER_API_KEY a Vercel antes de probar.")
    cfg = config()
    local_ready = False
    try:
        with socket.create_connection(("localhost", 3000), 2):
            local_ready = True
            print("Puerto 3000 local disponible. No se envió ningún mensaje.")
    except OSError:
        print("No se detectó el emisor en localhost:3000.")
    base = cfg["APP_URL"].rstrip("/")
    ready = False
    try:
        validate_url(base, True)
        with build_opener(NoRedirect).open(base + "/api/supabase/client-config", timeout=8) as r:
            missing = json.load(r).get("missing")
        if missing == []:
            print("Backend actualizado detectado.")
            ready = True
        elif isinstance(missing, list):
            print("Falta configurar en Vercel:", ", ".join(missing))
        else:
            print("Falta publicar el backend actualizado.")
    except (OSError, ValueError, AttributeError) as exc:
        print("No se pudo verificar la API web.", getattr(exc, "code", ""), "Revisá el despliegue.")
    if "--diagnostico" in sys.argv:
        return
    while True:
        print("\n1  Abrir configuración privada en el Bloc de notas")
        print("2  Probar sin enviar")
        print("3  Marcar las pendientes actuales para no avisarlas")
        print("4  Iniciar envíos reales cada 2 minutos")
        print("5  Revisar entregas dudosas\n0  Salir")
        option = input("Opción: ").strip()
        if option == "0":
            break
        if option == "1":
            subprocess.run(["notepad.exe", str(env)], check=False)
            print("Volvé a abrir el iniciador para actualizar el diagnóstico.")
            continue
        if option not in ("2", "3", "4", "5"):
            continue
        if not ready and option != "5":
            print("Primero verificá el backend y reiniciá este programa.")
            continue
        if option == "4":
            if not local_ready and cfg.get("WHATSAPP_URL") == "http://localhost:3000/send":
                print("Encendé el emisor y volvé a abrir el programa.")
                continue
            print("Se incluirán las preguntas pendientes sin marcar. Detené con Ctrl+C.")
            if input("Escribí ENVIAR para confirmar: ").strip() != "ENVIAR":
                continue
        modes = {"2": ["probar"], "3": ["inicializar"], "4": ["enviar", "--cada", "120"], "5": ["revisar"]}
        subprocess.run([sys.executable, str(HERE / "avisos.py"), *modes[option]], check=False)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Proceso detenido.")
