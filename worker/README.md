# Avisos de MercadoTools

Python 3.10 o posterior con SQLite. Sin pip y sin abrir puertos. El proceso hace solicitudes salientes y usa el backend actualizado de MercadoTools. La web original no incluye el endpoint requerido.

## Instalación

1. Desplegá el backend del paquete completo según BETA.md. Pausá cualquier automatización previa para evitar duplicados.
2. Ejecutá Python en Windows o en un hosting con disco persistente, fuera de la raíz pública. Solo realiza solicitudes salientes. En Windows abrí MercadoTools.cmd y elegí 1 para editar la configuración.
3. Si todavía no existe .env, copiá .env.example a .env dentro de esta carpeta o configurá las variables desde el hosting. El entorno del proceso tiene prioridad. Usá una línea NOMBRE=valor sin comillas. Restringí el acceso al archivo y no lo subas a Git. En Linux usá chmod 600 .env.
4. Indicá APP_URL sin ruta y la misma WORKER_API_KEY privada que usa el backend. No copies claves de Supabase, Mercado Libre ni DB_ENCRYPTION_KEY. Para probar una sola cuenta configurá SELLER_ID con su ID numérico de Mercado Libre. Este filtro limita la consulta y no restringe los permisos de la clave.
5. Configurá WHATSAPP_URL con la URL HTTPS completa del endpoint externo, incluida su ruta, sin parámetros de consulta. Si usa autenticación Bearer indicá solo el valor en WHATSAPP_TOKEN. Si no la usa dejalo en blanco. No hay destino predeterminado. El adaptador actual requiere POST con numero y mensaje. Un 2xx con JSON de éxito, cuerpo vacío o texto OK indica aceptación por el emisor. No confirma entrega al teléfono.

## Primera ejecución

Desde esta carpeta, en Windows usá python y en Linux python3.

    python avisos.py probar

Consulta sin enviar ni marcar preguntas. El backend puede renovar tokens. Con una pregunta pendiente conocida verificá que aparezca en el contador y que no haya errores. Si el comando falla, revisá APP_URL, WORKER_API_KEY y las variables indicadas en /api/supabase/client-config, campo missing. Nunca compartas la respuesta completa ni tus credenciales.

Para ignorar las consultas antiguas ejecutá una sola vez lo siguiente antes de activar el proceso. Si querés recibir todas las pendientes omití este paso.

    python avisos.py inicializar

Elegí una sola de estas modalidades.

- Una vez con envío real, útil para probar con una tienda propia y su teléfono confirmado.

      python avisos.py enviar

- Proceso continuo supervisado por el hosting, cada dos minutos.

      python avisos.py enviar --cada 120

- Cron de Linux cada dos minutos, sin proceso permanente. Reemplazá las rutas por las reales. El ejecutable puede estar en otra ruta.

      */2 * * * * /usr/bin/python3 /home/usuario/mercadotools/worker/avisos.py enviar >> /home/usuario/mercadotools/avisos.log 2>&1

En Windows también podés usar el Programador de tareas con python.exe, la ruta completa de avisos.py y el argumento enviar. Con la PC apagada no se procesan avisos. Usá solo una instancia y conservá avisos.db entre despliegues. Si se elimina el archivo pueden repetirse preguntas pendientes.

## Incidencias

La base local solo guarda la combinación vendedor:pregunta, el estado y la fecha. Si se corta la conexión o el emisor devuelve un error, el evento queda reservado. Esto evita repetirlo a ciegas. El comando enviar devuelve 1 si quedan errores o envíos por revisar y 2 ante errores generales de consulta. El proceso continuo registra los fallos y sigue consultando.

    python avisos.py revisar

Verificá en el emisor si se aceptó el mensaje. Reemplazá 42:123 por el identificador de la lista. Si ya salió, marcá la entrega.

    python avisos.py confirmar --evento 42:123

Solo si comprobaste que no salió, habilitá un nuevo intento. Se hará en la próxima consulta si la pregunta sigue pendiente.

    python avisos.py reintentar --evento 42:123

El formato del proveedor queda aislado en whatsapp.py. La futura API oficial requerirá su propia integración, credenciales y configuración de mensajes. Para pruebas sin servicios reales ejecutá python -m unittest test_avisos desde esta carpeta.
