<?php
// Afgeschermde testversie van de website van VnW Dogs (Ulft).
// Het wachtwoord staat hier alleen als hash. Nieuw wachtwoord? Maak een nieuwe hash met
// php -r 'echo password_hash("nieuw-wachtwoord", PASSWORD_DEFAULT);' en vervang PW_HASH.
const PW_HASH = '$2y$10$SKYldk8vf/o.mHCLzB2aR.7Q12Sw1L50VPpZREJm78t7wl7gaJzJy';

header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: private, no-store');
session_name('vnwtest');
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
    $talen = ['en' => 'site-en.html', 'de' => 'site-de.html'];
    $pagina = $talen[$_GET['taal'] ?? ''] ?? 'site.html';
    header('Content-Type: text/html; charset=utf-8');
    readfile(__DIR__ . '/' . $pagina);
    exit;
}
?><!DOCTYPE html>
<html lang="nl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Testversie | VnW Dogs</title>
<link href="https://fonts.googleapis.com/css2?family=Barlow+Condensed:wght@700;800&family=Barlow:wght@400;600&display=swap" rel="stylesheet">
<style>
html,body{margin:0;min-height:100%;background:#0E100E;color:#D9DCD3;font-family:Barlow,system-ui,sans-serif}
main{min-height:100vh;display:flex;flex-direction:column;justify-content:center;gap:16px;max-width:380px;margin:0 auto;padding:24px;box-sizing:border-box}
h1{margin:0;font-family:'Barlow Condensed','Arial Narrow',sans-serif;font-weight:800;text-transform:uppercase;font-size:48px;line-height:.95;color:#FFFFFF}
h1 span{color:#C9893A}
p{margin:0;color:#B8BCB2;font-size:15px;line-height:1.5}
form{display:flex;flex-direction:column;gap:12px;margin-top:8px}
label{font-size:13px;font-weight:600;color:#B8BCB2;text-transform:uppercase;letter-spacing:.12em}
input{min-height:52px;padding:0 16px;background:#151814;border:1px solid #3A3F36;border-radius:0;color:#FFFFFF;font:inherit;font-size:16px}
input:focus{outline:2px solid #C9893A;outline-offset:1px;border-color:#C9893A}
button{min-height:52px;background:#C9893A;color:#0E100E;border:0;border-radius:0;font-family:'Barlow Condensed',sans-serif;font-weight:700;font-size:18px;letter-spacing:.12em;text-transform:uppercase;cursor:pointer}
button:hover{background:#E0A458}
.fout{color:#FF8A8A}
</style>
</head>
<body>
<main>
  <h1>VnW <span>Dogs</span></h1>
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
