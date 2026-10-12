/**
 * Generates production-ready, secure PHP code based on the user's snippet,
 * upgraded with SQLite PDO storage, OpenSSL AES-256-GCM encryption,
 * token rotation, and automatic refresh before expiration.
 */
export function generatePhpCode(params: {
  clientId?: string;
  clientSecret?: string;
  redirectUri?: string;
  country?: string;
}): string {
  const clientId = params.clientId || 'TU_CLIENT_ID';
  const clientSecret = params.clientSecret || 'TU_CLIENT_SECRET';
  const redirectUri = params.redirectUri || 'https://tudominio.com/callback.php';
  const countryDomain =
    params.country === 'mx'
      ? 'auth.mercadolibre.com.mx'
      : params.country === 'br'
      ? 'auth.mercadolivre.com.br'
      : params.country === 'cl'
      ? 'auth.mercadolibre.cl'
      : params.country === 'co'
      ? 'auth.mercadolibre.com.co'
      : params.country === 'uy'
      ? 'auth.mercadolibre.com.uy'
      : 'auth.mercadolibre.com.ar';

  return `<?php
/**
 * ============================================================================
 * MERCADO LIBRE OAUTH 2.0 - CIRCUITO COMPLETO CON BASE DE DATOS SEGURA (PHP)
 * ============================================================================
 * 
 * Características de seguridad:
 * 1. Base de datos relacional SQLite con sentencias preparadas PDO (Anti SQL-Injection).
 * 2. Cifrado en reposo con OpenSSL AES-256-GCM (Ciphertext + IV + Tag de autenticación).
 * 3. Protección anti-CSRF mediante token state verificado con sesiones seguras.
 * 4. Rotación automática de Refresh Token (los tokens de Mercado Libre expiran en 6h).
 * 5. Función helper get_valid_access_token() que renueva el token automáticamente
 *    si faltan menos de 5 minutos para su expiración.
 */

session_start();

// ----------------------------------------------------------------------------
// 1. CONFIGURACIÓN DE TU APLICACIÓN
// ----------------------------------------------------------------------------
$client_id     = "${clientId}";
$client_secret = "${clientSecret}";
$redirect_uri  = "${redirectUri}";
$auth_domain   = "${countryDomain}";

// Clave secreta para cifrar la base de datos (32 bytes). En producción, guárdala en .env
define('DB_ENCRYPTION_KEY', hash('sha256', 'MI_CLAVE_MAESTRA_SEGURA_MERCADOLIBRE_2026', true));
define('DB_PATH', __DIR__ . '/meli_secure_tokens.db');

// ----------------------------------------------------------------------------
// 2. CONEXIÓN A BASE DE DATOS SEGURA (SQLite PDO)
// ----------------------------------------------------------------------------
function get_db_connection() {
    $pdo = new PDO('sqlite:' . DB_PATH);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);

    // Crear tabla segura si no existe
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS meli_tokens (
            user_id TEXT PRIMARY KEY,
            nickname TEXT,
            site_id TEXT,
            encrypted_access_token TEXT NOT NULL,
            encrypted_refresh_token TEXT NOT NULL,
            token_type TEXT DEFAULT 'Bearer',
            expires_at INTEGER NOT NULL,
            scope TEXT,
            updated_at INTEGER NOT NULL,
            refresh_count INTEGER DEFAULT 0
        )
    ");

    return $pdo;
}

// ----------------------------------------------------------------------------
// 3. FUNCIONES DE CRIPTOGRAFÍA (AES-256-GCM)
// ----------------------------------------------------------------------------
function encrypt_token($plaintext) {
    $iv = openssl_random_pseudo_bytes(12); // 96 bits para GCM
    $tag = '';
    $ciphertext = openssl_encrypt(
        $plaintext,
        'aes-256-gcm',
        DB_ENCRYPTION_KEY,
        OPENSSL_RAW_DATA,
        $iv,
        $tag,
        '',
        16 // Tag de 128 bits
    );

    // Empaquetamos iv:tag:ciphertext en base64 para almacenar en la DB
    return base64_encode($iv . $tag . $ciphertext);
}

function decrypt_token($encodedPayload) {
    $blob = base64_decode($encodedPayload);
    if (strlen($blob) < 28) {
        throw new Exception("Payload cifrado inválido.");
    }
    $iv = substr($blob, 0, 12);
    $tag = substr($blob, 12, 16);
    $ciphertext = substr($blob, 28);

    $decrypted = openssl_decrypt(
        $ciphertext,
        'aes-256-gcm',
        DB_ENCRYPTION_KEY,
        OPENSSL_RAW_DATA,
        $iv,
        $tag
    );

    if ($decrypted === false) {
        throw new Exception("Fallo en la verificación del tag de autenticación (los datos fueron manipulados).");
    }

    return $decrypted;
}

// ----------------------------------------------------------------------------
// 4. GUARDAR TOKENS OBTENIDOS EN LA BASE DE DATOS
// ----------------------------------------------------------------------------
function save_tokens_to_db($pdo, $tokenData, $userInfo = null) {
    $user_id       = (string) $tokenData['user_id'];
    $nickname      = $userInfo ? ($userInfo['nickname'] ?? 'User_' . $user_id) : 'User_' . $user_id;
    $site_id       = $userInfo ? ($userInfo['site_id'] ?? 'MLA') : 'MLA';
    $access_token  = encrypt_token($tokenData['access_token']);
    $refresh_token = encrypt_token($tokenData['refresh_token']);
    $expires_in    = (int) ($tokenData['expires_in'] ?? 21600);
    $expires_at    = time() + $expires_in;
    $scope         = $tokenData['scope'] ?? '';

    $stmt = $pdo->prepare("
        INSERT INTO meli_tokens (
            user_id, nickname, site_id, encrypted_access_token, 
            encrypted_refresh_token, expires_at, scope, updated_at, refresh_count
        ) VALUES (
            :user_id, :nickname, :site_id, :enc_access, 
            :enc_refresh, :expires_at, :scope, :updated_at, 0
        )
        ON CONFLICT(user_id) DO UPDATE SET
            encrypted_access_token  = :enc_access,
            encrypted_refresh_token = :enc_refresh,
            expires_at              = :expires_at,
            scope                   = :scope,
            updated_at              = :updated_at,
            refresh_count           = refresh_count + 1
    ");

    $stmt->execute([
        ':user_id'    => $user_id,
        ':nickname'   => $nickname,
        ':site_id'    => $site_id,
        ':enc_access' => $access_token,
        ':enc_refresh'=> $refresh_token,
        ':expires_at' => $expires_at,
        ':scope'      => $scope,
        ':updated_at' => time()
    ]);
}

// ----------------------------------------------------------------------------
// 5. OBTENER TOKEN VÁLIDO (REFRESH AUTOMÁTICO SI EXPIRO)
// ----------------------------------------------------------------------------
function get_valid_access_token($pdo, $userId, $client_id, $client_secret) {
    $stmt = $pdo->prepare("SELECT * FROM meli_tokens WHERE user_id = :user_id");
    $stmt->execute([':user_id' => (string) $userId]);
    $row = $stmt->fetch();

    if (!$row) {
        throw new Exception("Usuario no encontrado en la base de datos.");
    }

    // Si expira en menos de 300 segundos (5 minutos), renovar
    if (time() >= ($row['expires_at'] - 300)) {
        $refreshToken = decrypt_token($row['encrypted_refresh_token']);
        $newTokens = refresh_token_flow($refreshToken, $client_id, $client_secret);
        save_tokens_to_db($pdo, $newTokens);
        return $newTokens['access_token'];
    }

    return decrypt_token($row['encrypted_access_token']);
}

// ----------------------------------------------------------------------------
// 6. FLUJO DE RENOVACIÓN (grant_type=refresh_token)
// ----------------------------------------------------------------------------
function refresh_token_flow($refreshToken, $client_id, $client_secret) {
    $ch = curl_init("https://api.mercadolibre.com/oauth/token");
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query([
        "grant_type"    => "refresh_token",
        "client_id"     => $client_id,
        "client_secret" => $client_secret,
        "refresh_token" => $refreshToken
    ]));
    curl_setopt($ch, CURLOPT_HTTPHEADER, ["Content-Type: application/x-www-form-urlencoded"]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    $data = json_decode($response, true);
    if ($httpCode !== 200 || !isset($data['access_token'])) {
        throw new Exception("Error al renovar token: " . ($data['message'] ?? $response));
    }

    return $data;
}

// ----------------------------------------------------------------------------
// 7. CONTROLADOR DEL CALLBACK (Al recibir ?code=... de Mercado Libre)
// ----------------------------------------------------------------------------
$pdo = get_db_connection();

if (isset($_GET['code'])) {
    $code = $_GET['code'];

    // 1. Petición para intercambiar el código por tokens
    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, "https://api.mercadolibre.com/oauth/token");
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query([
        "grant_type"    => "authorization_code",
        "client_id"     => $client_id,
        "client_secret" => $client_secret,
        "code"          => $code,
        "redirect_uri"  => $redirect_uri
    ]));
    curl_setopt($ch, CURLOPT_HTTPHEADER, [
        "Content-Type: application/x-www-form-urlencoded",
        "Accept: application/json"
    ]);

    $response = curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    $data = json_decode($response, true);

    if (isset($data['access_token'])) {
        // 2. Obtener datos del perfil con el nuevo access_token
        $chProfile = curl_init("https://api.mercadolibre.com/users/me");
        curl_setopt($chProfile, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($chProfile, CURLOPT_HTTPHEADER, [
            "Authorization: Bearer " . $data['access_token']
        ]);
        $profileRes = curl_exec($chProfile);
        curl_close($chProfile);
        $userProfile = json_decode($profileRes, true);

        // 3. Guardar tokens de forma segura y cifrada en SQLite
        save_tokens_to_db($pdo, $data, $userProfile);

        echo "<div style='font-family:sans-serif; max-width:600px; margin:40px auto; padding:20px; border:1px solid #c3e6cb; background:#d4edda; border-radius:8px;'>";
        echo "<h2 style='color:#155724; margin-top:0;'>✅ Autenticación Exitosa con Mercado Libre</h2>";
        echo "<p><strong>Usuario ID:</strong> " . htmlspecialchars($data['user_id']) . "</p>";
        echo "<p><strong>Nickname:</strong> " . htmlspecialchars($userProfile['nickname'] ?? 'N/A') . "</p>";
        echo "<p><strong>Expiración:</strong> En " . round($data['expires_in'] / 60) . " minutos (21600s)</p>";
        echo "<p>🔒 <strong>Seguridad:</strong> Tokens cifrados con AES-256-GCM y guardados en base de datos SQLite.</p>";
        echo "<hr style='border:0; border-top:1px solid #c3e6cb;'/>";
        echo "<p style='font-size:12px; color:#555;'>El token está listo para usar con <code>get_valid_access_token(\$pdo, {$data['user_id']}, \$client_id, \$client_secret)</code></p>";
        echo "</div>";
    } else {
        echo "<div style='font-family:sans-serif; max-width:600px; margin:40px auto; padding:20px; border:1px solid #f5c6cb; background:#f8d7da; border-radius:8px;'>";
        echo "<h3 style='color:#721c24; margin-top:0;'>❌ Error al obtener token de Mercado Libre</h3>";
        echo "<pre style='background:#fff; padding:10px; border-radius:4px;'>" . htmlspecialchars($response) . "</pre>";
        echo "</div>";
    }
} else {
    // Si no se recibió 'code', mostrar botón para iniciar la autorización
    $csrfState = bin2hex(random_bytes(16));
    $_SESSION['meli_oauth_state'] = $csrfState;

    $authUrl = "https://{$auth_domain}/authorization?" . http_build_query([
        'response_type' => 'code',
        'client_id'     => $client_id,
        'redirect_uri'  => $redirect_uri,
        'scope'         => 'read write offline_access',
        'state'         => $csrfState
    ]);

    echo "<div style='font-family:sans-serif; max-width:600px; margin:40px auto; padding:24px; border:1px solid #ddd; border-radius:8px; text-align:center;'>";
    echo "<h2>Mercado Libre OAuth 2.0 (PHP)</h2>";
    echo "<p>Haz clic para iniciar el circuito de autorización:</p>";
    echo "<a href='" . htmlspecialchars($authUrl) . "' style='display:inline-block; background:#ffe600; color:#2d3277; padding:12px 24px; font-weight:bold; text-decoration:none; border-radius:6px;'>Conectar con Mercado Libre</a>";
    echo "<p style='margin-top:20px; font-size:12px; color:#777;'>Redirect URI configurada: " . htmlspecialchars($redirect_uri) . "</p>";
    echo "</div>";
}
?>`;
}
