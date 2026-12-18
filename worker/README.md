# Python independiente para Windows

Python consulta Supabase y Mercado Libre directamente y envía a tu endpoint de WhatsApp. Ejecutalo en tu PC con Python 3.10 o posterior.

## Preparación

Abrí PowerShell dentro de esta carpeta y ejecutá

    python -m pip install -r requirements.txt

Abrí MercadoTools.cmd y elegí 1. Completá el archivo .env privado.

- SUPABASE_URL es la URL de tu proyecto Supabase.
- SUPABASE_KEY es la clave secreta del servidor Supabase con permiso para leer y actualizar meli_tokens.
- DB_ENCRYPTION_KEY debe coincidir con la clave utilizada para cifrar los tokens existentes.
- MELI_CLIENT_ID y MELI_CLIENT_SECRET son las credenciales de tu aplicación Mercado Libre.
- WHATSAPP_URL es el endpoint completo que recibe numero y mensaje por POST.
- WHATSAPP_TOKEN se usa si el emisor requiere Bearer.
- SELLER_ID es opcional para limitar la consulta a un vendedor.

La tabla public.meli_tokens debe tener user_id, telefono, active, access_token, refresh_token, expires_at, expires_in, updated_at y refresh_until (timestamptz nullable). Si falta esta última columna, agregala con ALTER TABLE public.meli_tokens ADD COLUMN IF NOT EXISTS refresh_until timestamptz;

Elegí 2 para consultar sin enviar. La consulta puede renovar tokens vencidos. Elegí 4 para enviar cada dos minutos. La opción 3 marca pendientes actuales como omitidas. La opción 5 muestra envíos dudosos.

Detené otros procesos que renueven tokens de la misma cuenta. Si falla el guardado después de consumir un refresh token, puede ser necesario autorizar de nuevo la tienda. El archivo avisos.db conserva los identificadores notificados entre ejecuciones. Guardá .env y la base local fuera de Git.

Solo se prueban las conexiones reales al ejecutar con tus credenciales. Para pruebas simuladas usá python -m unittest discover -s . -v.
