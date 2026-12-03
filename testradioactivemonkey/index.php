<?php
// Afgeschermde testversie van de website van Radio Active Monkey.
// Het wachtwoord staat hier alleen als hash. Nieuw wachtwoord? Maak een nieuwe hash met
// php -r 'echo password_hash("nieuw-wachtwoord", PASSWORD_DEFAULT);' en vervang PW_HASH.
const PW_HASH = '$2y$10$lZXq/x54Kxdpfpa0gALoceKED60AIGaUVC8b1/WfItN.wf.DdjUce';

header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: private, no-store');
session_name('ramtest');
session_set_cookie_params(['lifetime' => 0, 'path' => dirname($_SERVER['SCRIPT_NAME']) . '/', 'secure' => !empty($_SERVER['HTTPS']), 'httponly' => true, 'samesite' => 'Lax']);
session_start();

if (isset($_GET['uitloggen'])) { $_SESSION = []; session_destroy(); header('Location: ./'); exit; }

$fout = false;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $_SESSION['pogingen'] = ($_SESSION['pogingen'] ?? 0) + 1;
    if ($_SESSION['pogingen'] > 10) { usleep(2000000); }
    if (password_verify((string)($_POST['wachtwoord'] ?? ''), PW_HASH)) {
        session_regenerate_id(true);
        $_SESSION['ok'] = true; $_SESSION['pogingen'] = 0;
        header('Location: ./'); exit;
    }
    usleep(600000);
    $fout = true;
}

if (!empty($_SESSION['ok'])) {
    header('Content-Type: text/html; charset=utf-8');
    readfile(__DIR__ . '/site.html');
    exit;
}
?><!DOCTYPE html>
<html lang="nl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Testversie | Radio Active Monkey</title>
<link href="https://fonts.googleapis.com/css2?family=Anton&family=Archivo:wght@400;600;700&display=swap" rel="stylesheet">
<style>
html,body{margin:0;min-height:100%;background:#0A0A0B;color:#F2F2EE;font-family:Archivo,system-ui,sans-serif}
main{min-height:100vh;display:flex;flex-direction:column;justify-content:center;gap:16px;max-width:380px;margin:0 auto;padding:24px;box-sizing:border-box}
h1{margin:0;font-family:Anton,'Arial Narrow',sans-serif;font-weight:400;text-transform:uppercase;font-size:44px;line-height:.95}
p{margin:0;color:#A3A39D;font-size:15px;line-height:1.5}
form{display:flex;flex-direction:column;gap:12px;margin-top:8px}
label{font-size:13px;font-weight:600;color:#A3A39D}
input{min-height:52px;padding:0 16px;background:#131315;border:1px solid #3A3A40;border-radius:2px;color:#F2F2EE;font:inherit;font-size:16px}
input:focus{outline:2px solid #8CFF3F;outline-offset:1px;border-color:#8CFF3F}
button{min-height:52px;background:#8CFF3F;color:#0A0A0B;border:0;border-radius:2px;font:inherit;font-weight:700;font-size:15px;cursor:pointer}
button:hover{background:#B4FF85}
.fout{color:#FF8A8A}
</style>
</head>
<body>
<main>
  <h1>Radio Active Monkey</h1>
  <p>Deze testversie is nog niet openbaar. Vul het wachtwoord in om verder te gaan.</p>
  <form method="post">
    <label for="wachtwoord">Wachtwoord</label>
    <input id="wachtwoord" name="wachtwoord" type="password" autocomplete="current-password" required autofocus<?= $fout ? ' aria-invalid="true" aria-describedby="fout"' : '' ?>>
    <?php if ($fout): ?><p class="fout" id="fout" role="alert">Dit wachtwoord klopt niet. Probeer het opnieuw.</p><?php endif; ?>
    <button type="submit">Bekijk de website</button>
  </form>
</main>
</body>
</html>
