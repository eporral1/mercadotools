"""Adaptador del emisor actual. Reemplazable sin cambiar la consulta de MeLi."""


class WhatsApp:
    def __init__(self, cfg, post):
        self.url = cfg.get("WHATSAPP_URL") or "http://localhost:3000/send"
        self.token = cfg.get("WHATSAPP_TOKEN", "")
        self.post = post

    def send(self, event, body):
        return self.post(self.url, body, self.token, 15, event)
