# MercadoTools · Prueba de una tienda por cuenta

Base d2304d1. Instalación local con Node 22.12 o posterior. El proyecto original tiene un conflicto de dependencias entre Vite y esbuild. Usá npm install --legacy-peer-deps y luego npm run dev. Para verificar usá npm run lint, npm run build y node --import tsx --test tests/accounts.mjs.

## Antes del despliegue

1. Pausá el circuito anterior de n8n. Conservá un respaldo privado de la tabla y de la configuración. Rotá el secreto de la aplicación MeLi que apareció en la exportación y descartá el token fijo. No compartas las claves.
2. Configurá en Vercel APP_URL (origen HTTPS exacto, sin ruta), MELI_CLIENT_ID, MELI_CLIENT_SECRET, MELI_COUNTRY=ar, SUPABASE_URL, SUPABASE_ANON_KEY (anon o publishable), SUPABASE_SERVICE_ROLE_KEY (o SUPABASE_SECRET_KEY), DB_ENCRYPTION_KEY (mismo valor estable del backend anterior) y N8N_API_KEY (secreto nuevo aleatorio de 32 bytes o más). Solo la clave pública de Supabase llega al navegador. No guardes claves privadas en VITE_* ni en el panel antiguo de ajustes.
3. Registrá en MeLi la URL exacta de APP_URL seguida de /auth/callback. En Supabase Auth habilitá email y contraseña con confirmación y permití el retorno a APP_URL/admin. Para probar en otro dominio configurá sus URLs por separado.
4. En una copia de prueba o en una ventana de mantenimiento ejecutá supabase/seguridad.sql. Restringe el acceso directo desde navegadores, agrega refresh_until para coordinar renovaciones y exige una sola tienda por usuario durante esta beta. No modifica los registros existentes. El flujo viejo con clave anon dejaría de acceder a la tabla. No vuelvas a habilitar la política abierta.
5. Desplegá esta versión. Usá /admin para iniciar sesión o crear cuenta. Si tenías un usuario anterior con contraseña desconocida, recuperá el acceso mediante Supabase Auth. Autorizá la tienda desde la sesión correcta. Solo se vincula el ID devuelto por MeLi. Si era una fila sin dueño, la conexión elimina el teléfono heredado y pausa las alertas. Ingresá tu número con código de país, revisalo y activá el interruptor. No hay validación de propiedad del teléfono por SMS.
6. No uses el panel técnico local para renovar credenciales. La conexión por vendedor se gestiona desde /admin y la renovación desde /api/internal/questions.

## n8n

Importá n8n/mercadotools.json desactivado. En MercadoTools comprobá el dominio y configurá una credencial HTTP Header Auth con nombre Authorization y valor Bearer seguido de un espacio y el secreto N8N_API_KEY. Este permiso permite consultar preguntas y teléfonos de todas las tiendas activas. Limitá el acceso al workflow. No requiere la clave de cifrado ni credenciales de Supabase ni de MeLi.

La ejecución manual completa consulta las tiendas activas y puede renovar tokens vencidos, pero no envía WhatsApp. Revisá Vista previa. La lista fallos debe estar vacía y el vendedor debe coincidir con el esperado. Si no hay preguntas pendientes, el contador queda en cero. Probá también con una pregunta conocida. No fijes datos de prueba en los nodos.

En WhatsApp configurá la URL privada de tu emisor y la autenticación correspondiente. El contrato es un POST JSON con numero y mensaje. Se reemplazó la dirección original por un dominio inválido deliberadamente. No publiques el workflow hasta verificar el número, el emisor y el dominio de la API. Cuando se active consultará cada dos minutos y enviará también las preguntas pendientes que existan al comenzar. No actives dos circuitos simultáneamente.

## Límites de esta beta

La consulta recupera la primera página de preguntas sin responder. El mensaje incluye el código de publicación y el texto. No muestra el nombre del comprador ni el título. La prevención de duplicados usa datos estáticos de n8n por vendedor y pregunta durante 30 días. Ejecuciones superpuestas, fallidas o reinicios del historial pueden repetir avisos. Para más volumen hacen falta paginación y registro durable de entregas. Si se pierde la escritura tras rotar un token de uso único, volvé a autorizar la tienda. Un bloqueo de renovación fallida vence en 90 segundos. No se probó contra servicios reales.

Referencias
- https://developers.mercadolibre.com.ar/es_ar/administra-proyectos-aplicaciones/autenticacion-y-autorizacion
- https://supabase.com/docs/guides/database/secure-data
- https://docs.n8n.io/code/cookbook/builtin/get-workflow-static-data/
