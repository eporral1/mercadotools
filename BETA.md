# MercadoTools · Prueba de una tienda por cuenta

Base d2304d1. Instalación local con Node 22.12 o posterior. El proyecto original tiene un conflicto de dependencias entre Vite y esbuild. Usá npm install --legacy-peer-deps y luego npm run dev. Para verificar usá npm run lint, npm run build y node --import tsx --test tests/accounts.mjs.

## Antes del despliegue

1. Pausá el circuito anterior. Conservá un respaldo privado de la tabla y de la configuración. Rotá el secreto de la aplicación MeLi que apareció en la exportación y descartá el token fijo. No compartas las claves.
2. Configurá en Vercel APP_URL (origen HTTPS exacto, sin ruta), MELI_CLIENT_ID, MELI_CLIENT_SECRET, MELI_COUNTRY=ar, SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY (o SUPABASE_ANON_KEY), SUPABASE_SECRET_KEY (o SUPABASE_SERVICE_ROLE_KEY), DB_ENCRYPTION_KEY (mismo valor estable del backend anterior) y WORKER_API_KEY (secreto nuevo aleatorio de 32 bytes o más). Solo la clave pública de Supabase llega al navegador. No guardes claves privadas en VITE_* ni en el panel antiguo de ajustes.
3. Registrá en MeLi la URL exacta de APP_URL seguida de /auth/callback. En Supabase Auth habilitá email y contraseña con confirmación y permití el retorno a APP_URL/admin. Para probar en otro dominio configurá sus URLs por separado.
4. En una copia de prueba o en una ventana de mantenimiento ejecutá supabase/seguridad.sql. Restringe el acceso directo desde navegadores, agrega refresh_until para coordinar renovaciones y exige una sola tienda por usuario durante esta beta. No modifica los registros existentes. El flujo viejo con clave anon dejaría de acceder a la tabla. No vuelvas a habilitar la política abierta.
5. Desplegá esta versión. Usá /admin para iniciar sesión o crear cuenta. Si tenías un usuario anterior con contraseña desconocida, recuperá el acceso mediante Supabase Auth. Autorizá la tienda desde la sesión correcta. Solo se vincula el ID devuelto por MeLi. Si era una fila sin dueño, la conexión elimina el teléfono heredado y pausa las alertas. Ingresá tu número con código de país, revisalo y activá el interruptor. No hay validación de propiedad del teléfono por SMS.
6. No uses el panel técnico local para renovar credenciales. La conexión por vendedor se gestiona desde /admin y la renovación desde /api/internal/questions.

## Configuración de Vercel y Python

Si ya usás SUPABASE_KEY, el backend clasifica el formato de esa clave y solo la usa para su rol. Configurá la que falta. Si era privada, considerá que la página anterior podía devolverla al navegador. Rotala en Supabase y actualizá los servicios que dependan de ella. Usá variables separadas y quitá la ambigua cuando termines la migración.

Generá WORKER_API_KEY en un entorno privado con python -c "import secrets;print(secrets.token_hex(32))". Cargá el mismo valor en Vercel y en el proceso Python. Tras desplegar verificá el campo missing en /api/supabase/client-config. Una lista vacía indica que hay variables configuradas y que se reconoció el formato de las claves. No valida permisos ni conectividad.

Instalá worker según worker/README.md. El endpoint POST /api/internal/questions requiere Authorization Bearer con WORKER_API_KEY. Solo devuelve preguntas y destinos de vendedores vinculados y activos, junto con los identificadores de tiendas fallidas. Esta clave da acceso a datos de todas las tiendas y debe mantenerse fuera del navegador.

## Límites de la beta

La consulta lee hasta diez páginas de 50 preguntas por tienda y reporta un fallo parcial si detecta más pendientes o páginas repetidas. Para volúmenes grandes usá un proceso por tienda con SELLER_ID, sin solapamientos, o dividí las consultas para no superar el tiempo del hosting. Si la escritura falla tras consumir un refresh token, volvé a autorizar la tienda. El bloqueo de renovación vence en 90 segundos. Solo se realizaron pruebas simuladas.

Verificación adicional desde la raíz del proyecto

    python -m unittest discover -s worker -v

Referencias

- https://developers.mercadolibre.com.ar/es_ar/administra-proyectos-aplicaciones/autenticacion-y-autorizacion
- https://developers.mercadolibre.com.ar/es_ar/saldo-de-la-cuenta/preguntas-y-respuestas
- https://supabase.com/docs/guides/api/api-keys
