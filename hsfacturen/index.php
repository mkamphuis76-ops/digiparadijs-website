<?php
// HS Facturen – afgeschermde factuur-app voor HS Advies & Begeleiding.
// Inloggen met wachtwoord (gecontroleerd op de server), daarna wordt app.html getoond.
// - PW_HASH is alleen het startwachtwoord. Na "Wachtwoord wijzigen" in de app staat de nieuwe hash
//   in een map buiten de website (niet in GitHub) en telt PW_HASH niet meer.
// - Na 5 foute pogingen wordt het IP-adres 15 minuten geblokkeerd.
// - Na 30 minuten zonder activiteit moet je opnieuw inloggen.
declare(strict_types=1);

const PW_HASH   = '$2y$10$c43ZIevfRCOBRP11ZSvMb.666kHZN9OF4kq6fzJj89gkrBD0iAVPC';
const IDLE_SEC  = 1800;
const MAX_FOUT  = 5;
const BLOK_SEC  = 900;
const MIN_LEN   = 12;
// Mailen van facturen via de iCloud-mail van Hazel (SMTP van Apple, met een app-specifiek wachtwoord)
const MAIL_ADRES     = 'hazelsmulders86@icloud.com';   // afzender, antwoorden en een kopie van elke factuur
const MAIL_NAAM      = 'HS Advies & Begeleiding';
const SMTP_HOST      = 'smtp.mail.me.com';
const SMTP_POORT     = 587;
const MAX_MAILS_UUR  = 20;

header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: private, no-store, max-age=0');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');

// Map voor gegevens die niet op de website en niet in GitHub mogen staan
$dir = is_writable(dirname(__DIR__, 2)) ? dirname(__DIR__, 2) . '/.hsfacturen' : __DIR__ . '/.hsf';
if (!is_dir($dir)) { @mkdir($dir, 0700, true); }
if (!is_file($dir . '/.htaccess')) { @file_put_contents($dir . '/.htaccess', "Require all denied\nDeny from all\n"); }

$pwFile = $dir . '/wachtwoord.json';
function huidige_hash(string $pwFile): string {
    if (is_readable($pwFile)) {
        $d = json_decode((string) @file_get_contents($pwFile), true);
        if (is_array($d) && !empty($d['hash'])) { return (string) $d['hash']; }
    }
    return PW_HASH;
}

// Teller voor foute pogingen per IP-adres (IP wordt alleen als onleesbare code bewaard)
$saltFile = $dir . '/.sleutel';
$salt = is_readable($saltFile) ? trim((string) @file_get_contents($saltFile)) : '';
if (strlen($salt) < 32) { $salt = bin2hex(random_bytes(32)); @file_put_contents($saltFile, $salt, LOCK_EX); @chmod($saltFile, 0600); }
$failFile = $dir . '/fout-' . hash_hmac('sha256', $_SERVER['REMOTE_ADDR'] ?? 'onbekend', $salt) . '.json';
function fouten(string $f): array {
    $t = is_readable($f) ? (json_decode((string) @file_get_contents($f), true) ?: []) : [];
    return array_values(array_filter($t, fn($x) => is_int($x) && $x > time() - BLOK_SEC));
}
function geblokkeerd(string $f): bool { return count(fouten($f)) >= MAX_FOUT; }
function fout_erbij(string $f): void { $t = fouten($f); $t[] = time(); @file_put_contents($f, json_encode($t), LOCK_EX); }
foreach ((array) glob($dir . '/fout-*.json') as $old) { if (is_file($old) && filemtime($old) < time() - BLOK_SEC) { @unlink($old); } }

session_name('hsfacturen');
session_set_cookie_params(['lifetime' => 0, 'path' => rtrim(dirname($_SERVER['SCRIPT_NAME']), '/') . '/', 'secure' => !empty($_SERVER['HTTPS']), 'httponly' => true, 'samesite' => 'Strict']);
session_start();
if (empty($_SESSION['csrf'])) { $_SESSION['csrf'] = bin2hex(random_bytes(32)); }
$csrf = $_SESSION['csrf'];
function csrf_ok(): bool { return hash_equals((string) ($_SESSION['csrf'] ?? ''), (string) ($_POST['csrf'] ?? '')); }
function h(string $s): string { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }
function naar(string $url): void { header('Location: ' . $url); exit; }

$melding = ''; $soort = 'fout';

if (isset($_GET['uitloggen'])) {
    $_SESSION = []; session_destroy();
    naar('./' . (($_GET['uitloggen'] === 'tijd') ? '?verlopen' : ''));
}
if (isset($_GET['verlopen'])) { $melding = 'Je was een tijdje niet actief. Log opnieuw in.'; $soort = 'info'; }

// Te lang niets gedaan: opnieuw inloggen
if (!empty($_SESSION['ok']) && (time() - (int) ($_SESSION['laatst'] ?? 0)) > IDLE_SEC) {
    $_SESSION = []; session_destroy(); naar('./?verlopen');
}

// Inloggen
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['actie'] ?? '') === 'inloggen') {
    if (!csrf_ok()) { $melding = 'De pagina was verlopen. Probeer het opnieuw.'; }
    elseif (geblokkeerd($failFile)) { $melding = 'Te veel foute pogingen. Probeer het over 15 minuten opnieuw.'; }
    elseif (password_verify((string) ($_POST['wachtwoord'] ?? ''), huidige_hash($pwFile))) {
        @unlink($failFile);
        session_regenerate_id(true);
        $_SESSION['ok'] = true; $_SESSION['laatst'] = time(); $_SESSION['csrf'] = bin2hex(random_bytes(32));
        naar('./');
    } else {
        fout_erbij($failFile); usleep(800000);
        $over = MAX_FOUT - count(fouten($failFile));
        $melding = $over > 0 ? 'Dit wachtwoord klopt niet. Probeer het opnieuw.' : 'Te veel foute pogingen. Probeer het over 15 minuten opnieuw.';
    }
}

if (!empty($_SESSION['ok'])) {
    $_SESSION['laatst'] = time();

    // Wachtwoord wijzigen
    if (isset($_GET['wachtwoord'])) {
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['actie'] ?? '') === 'wijzigen') {
            $oud = (string) ($_POST['oud'] ?? ''); $nieuw = (string) ($_POST['nieuw'] ?? ''); $nog = (string) ($_POST['nog'] ?? '');
            if (!csrf_ok()) { $melding = 'De pagina was verlopen. Probeer het opnieuw.'; }
            elseif (geblokkeerd($failFile)) { $melding = 'Te veel foute pogingen. Probeer het over 15 minuten opnieuw.'; }
            elseif (!password_verify($oud, huidige_hash($pwFile))) { fout_erbij($failFile); usleep(800000); $melding = 'Je huidige wachtwoord klopt niet.'; }
            elseif (mb_strlen($nieuw) < MIN_LEN) { $melding = 'Kies een nieuw wachtwoord van minstens ' . MIN_LEN . ' tekens.'; }
            elseif ($nieuw !== $nog) { $melding = 'De twee nieuwe wachtwoorden zijn niet hetzelfde.'; }
            elseif ($nieuw === $oud) { $melding = 'Het nieuwe wachtwoord is hetzelfde als het oude.'; }
            elseif (@file_put_contents($pwFile, json_encode(['hash' => password_hash($nieuw, PASSWORD_DEFAULT), 'gewijzigd' => date('c')]), LOCK_EX) === false) {
                $melding = 'Het wachtwoord kon niet worden opgeslagen op de server.';
            } else {
                @chmod($pwFile, 0600);
                session_regenerate_id(true); $_SESSION['csrf'] = bin2hex(random_bytes(32));
                $melding = 'Je wachtwoord is gewijzigd.'; $soort = 'ok';
            }
        }
        pagina('Wachtwoord wijzigen', '
          <h1>Wachtwoord wijzigen</h1>
          <p>Kies een wachtwoord van minstens ' . MIN_LEN . ' tekens dat je nergens anders gebruikt.</p>
          ' . melding($melding, $soort) . '
          <form method="post" action="./?wachtwoord">
            <input type="hidden" name="actie" value="wijzigen"><input type="hidden" name="csrf" value="' . h($_SESSION['csrf']) . '">
            <label for="oud">Huidig wachtwoord</label><input id="oud" name="oud" type="password" autocomplete="current-password" required>
            <label for="nieuw">Nieuw wachtwoord</label><input id="nieuw" name="nieuw" type="password" autocomplete="new-password" minlength="' . MIN_LEN . '" required>
            <label for="nog">Nieuw wachtwoord nog een keer</label><input id="nog" name="nog" type="password" autocomplete="new-password" minlength="' . MIN_LEN . '" required>
            <button type="submit">Wachtwoord opslaan</button>
          </form>
          <p class="terug"><a href="./">← Terug naar HS Facturen</a></p>');
        exit;
    }

    if (isset($_GET['ping'])) { http_response_code(204); exit; }

    // Factuur versturen (vanuit de app, met de PDF als bijlage)
    if (isset($_GET['verstuur']) && $_SERVER['REQUEST_METHOD'] === 'POST') {
        header('Content-Type: application/json; charset=utf-8');
        $in = json_decode((string) file_get_contents('php://input'), true);
        $antwoord = function (bool $ok, string $m = '', int $code = 200) { http_response_code($code); echo json_encode(['ok' => $ok, 'melding' => $m]); exit; };
        if (!is_array($in) || !hash_equals((string) ($_SESSION['csrf'] ?? ''), (string) ($in['csrf'] ?? ''))) { $antwoord(false, 'De pagina was verlopen. Ververs de pagina en probeer het opnieuw.', 403); }
        $aan = trim((string) ($in['aan'] ?? ''));
        $onderwerp = trim(str_replace(["\r", "\n"], ' ', (string) ($in['onderwerp'] ?? '')));
        $tekst = str_replace("\r", '', (string) ($in['tekst'] ?? ''));
        $naam = preg_replace('/[^A-Za-z0-9_.\-]+/', '_', (string) ($in['bestand'] ?? 'factuur.pdf'));
        $pdf = base64_decode((string) ($in['pdf'] ?? ''), true);
        if (!filter_var($aan, FILTER_VALIDATE_EMAIL) || preg_match('/[\r\n,;]/', $aan)) { $antwoord(false, 'Het e-mailadres van de klant klopt niet.', 400); }
        if ($onderwerp === '' || mb_strlen($onderwerp) > 200 || mb_strlen($tekst) > 5000) { $antwoord(false, 'Onderwerp of tekst ontbreekt of is te lang.', 400); }
        if ($pdf === false || strncmp($pdf, '%PDF', 4) !== 0 || strlen($pdf) > 5 * 1024 * 1024) { $antwoord(false, 'De PDF kon niet worden meegestuurd.', 400); }
        if (!preg_match('/\.pdf$/i', $naam)) { $naam .= '.pdf'; }
        // Niet te veel mails per uur
        $mailFile = $dir . '/mails.json';
        $tel = is_readable($mailFile) ? (json_decode((string) @file_get_contents($mailFile), true) ?: []) : [];
        $tel = array_values(array_filter($tel, fn($x) => is_int($x) && $x > time() - 3600));
        if (count($tel) >= MAX_MAILS_UUR) { $antwoord(false, 'Er zijn het afgelopen uur al veel facturen verstuurd. Probeer het later opnieuw.', 429); }

        $mail = mail_instellingen($dir);
        if ($mail === null) { $antwoord(false, 'Stel eerst je iCloud-mail in via "E-mail instellen" bovenaan de app.', 400); }

        $grens = 'hsf-' . bin2hex(random_bytes(12));
        $enc = fn(string $t) => '=?UTF-8?B?' . base64_encode($t) . '?=';
        $bericht  = 'Date: ' . date('r') . "\r\n";
        $bericht .= 'From: ' . $enc(MAIL_NAAM) . ' <' . $mail['adres'] . ">\r\n";
        $bericht .= 'To: <' . $aan . ">\r\n";
        $bericht .= 'Subject: ' . $enc($onderwerp) . "\r\n";
        $bericht .= 'Message-ID: <' . bin2hex(random_bytes(16)) . '@icloud.com>' . "\r\n";
        $bericht .= "MIME-Version: 1.0\r\n";
        $bericht .= 'Content-Type: multipart/mixed; boundary="' . $grens . "\"\r\n\r\n";
        $bericht .= "--$grens\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n";
        $bericht .= chunk_split(base64_encode(str_replace("\n", "\r\n", $tekst))) . "\r\n";
        $bericht .= "--$grens\r\nContent-Type: application/pdf; name=\"$naam\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"$naam\"\r\n\r\n";
        $bericht .= chunk_split(base64_encode($pdf)) . "\r\n--$grens--\r\n";
        // naar de klant, en een kopie (Bcc) naar Hazel zelf
        $fout = smtp_verstuur($mail['adres'], $mail['wachtwoord'], [$aan, $mail['adres']], $bericht);
        if ($fout !== '') { $antwoord(false, $fout, 502); }
        $tel[] = time(); @file_put_contents($mailFile, json_encode($tel), LOCK_EX);
        $antwoord(true);
    }

    // iCloud-mail instellen (app-specifiek wachtwoord, versleuteld bewaard buiten de website)
    if (isset($_GET['mail'])) {
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!csrf_ok()) { $melding = 'De pagina was verlopen. Probeer het opnieuw.'; }
            elseif (($_POST['actie'] ?? '') === 'wissen') { @unlink($dir . '/mail.json'); $melding = 'De iCloud-koppeling is verwijderd.'; $soort = 'ok'; }
            else {
                $ww = preg_replace('/\s+/', '', (string) ($_POST['appww'] ?? ''));
                if (!preg_match('/^[a-z]{4}-?[a-z]{4}-?[a-z]{4}-?[a-z]{4}$/i', $ww)) { $melding = 'Een app-specifiek wachtwoord van Apple ziet eruit als abcd-efgh-ijkl-mnop.'; }
                else {
                    $test = smtp_verstuur(MAIL_ADRES, $ww, [], '');
                    if ($test !== '') { $melding = $test; }
                    else { mail_opslaan($dir, MAIL_ADRES, $ww); $melding = 'Gelukt! Facturen worden nu verstuurd vanaf ' . MAIL_ADRES . '.'; $soort = 'ok'; }
                }
            }
        }
        $ingesteld = mail_instellingen($dir) !== null;
        pagina('E-mail instellen', '
          <h1>E-mail instellen</h1>
          <p>Facturen worden verstuurd vanaf <b>' . h(MAIL_ADRES) . '</b>. Daarvoor is een app-specifiek wachtwoord van Apple nodig (niet je gewone Apple-wachtwoord).</p>
          ' . melding($melding, $soort) . '
          <p class="status">' . ($ingesteld ? '✓ iCloud-mail is ingesteld.' : 'Nog niet ingesteld.') . '</p>
          <ol class="stappen">
            <li>Ga op je telefoon of computer naar <b>account.apple.com</b> en log in.</li>
            <li>Kies <b>Inloggen en beveiliging</b> → <b>App-specifieke wachtwoorden</b>.</li>
            <li>Maak een nieuw wachtwoord met als naam <b>HS Facturen</b>.</li>
            <li>Vul het hieronder in (bijvoorbeeld abcd-efgh-ijkl-mnop).</li>
          </ol>
          <form method="post" action="./?mail">
            <input type="hidden" name="actie" value="opslaan"><input type="hidden" name="csrf" value="' . h($_SESSION['csrf']) . '">
            <label for="appww">App-specifiek wachtwoord</label>
            <input id="appww" name="appww" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" required>
            <button type="submit">' . ($ingesteld ? 'Wachtwoord vervangen' : 'Opslaan en testen') . '</button>
          </form>' . ($ingesteld ? '
          <form method="post" action="./?mail" style="margin-top:.8rem">
            <input type="hidden" name="actie" value="wissen"><input type="hidden" name="csrf" value="' . h($_SESSION['csrf']) . '">
            <button type="submit" class="licht">Koppeling verwijderen</button>
          </form>' : '') . '
          <p class="terug"><a href="./">← Terug naar HS Facturen</a></p>');
        exit;
    }

    header('Content-Type: text/html; charset=utf-8');
    echo str_replace('__CSRF__', h($_SESSION['csrf']), (string) file_get_contents(__DIR__ . '/app.html'));
    exit;
}

pagina('Inloggen', '
  <h1>HS Facturen</h1>
  <p>Vul je wachtwoord in om verder te gaan.</p>
  ' . melding($melding, $soort) . '
  <form method="post" action="./">
    <input type="hidden" name="actie" value="inloggen"><input type="hidden" name="csrf" value="' . h($csrf) . '">
    <label for="wachtwoord">Wachtwoord</label>
    <input id="wachtwoord" name="wachtwoord" type="password" autocomplete="current-password" required autofocus>
    <button type="submit">Inloggen</button>
  </form>');

function melding(string $m, string $soort): string { return $m === '' ? '' : '<p class="melding ' . h($soort) . '" role="alert">' . h($m) . '</p>'; }

function pagina(string $titel, string $inhoud): void {
    header('Content-Type: text/html; charset=utf-8');
    echo '<!DOCTYPE html><html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>' . h($titel) . ' | HS Facturen</title>
<link rel="icon" type="image/png" href="data:image/png;base64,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"><link rel="apple-touch-icon" href="data:image/png;base64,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">
<meta name="apple-mobile-web-app-title" content="HS Facturen"><meta name="application-name" content="HS Facturen"><meta name="theme-color" content="#3a5d3c">
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#faf3e7;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:#33403f}
main{width:100%;max-width:400px;background:#fffdf9;padding:36px 30px;border:1px solid #e6dccb;border-radius:16px;box-shadow:0 10px 30px rgba(60,50,30,.08)}
.logo{display:block;width:64px;height:64px;border-radius:14px;margin:0 0 18px}
h1{font-size:1.45rem;margin:0 0 .4rem;color:#3a5d3c}
p{margin:0 0 1.2rem;color:#6e7a76;line-height:1.55}
label{display:block;font-weight:600;margin:0 0 .4rem;font-size:.95rem}
input[type=password]{width:100%;font:inherit;font-size:16px;padding:.8rem .9rem;border:1.5px solid #d9ccb6;border-radius:10px;min-height:50px;margin-bottom:1rem;background:#fff}
input:focus{outline:3px solid rgba(192,154,85,.5);outline-offset:1px;border-color:#3a5d3c}
button{width:100%;min-height:52px;border:0;border-radius:10px;background:#3a5d3c;color:#fff;font:inherit;font-weight:700;font-size:1rem;cursor:pointer}
button:hover{background:#2f4d31}
.melding{padding:.7rem .9rem;border-radius:10px;font-weight:600;margin:0 0 1rem}
.melding.fout{background:#fbe3df;color:#a3361f}.melding.info{background:#fff3d6;color:#7a5a12}.melding.ok{background:#eef3ea;color:#3a5d3c}
.status{font-weight:600;color:#3a5d3c}.stappen{margin:0 0 1.2rem;padding-left:1.2rem;color:#33403f;line-height:1.6}button.licht{background:#fff;color:#a3361f;border:1.5px solid #e8c9c2}button.licht:hover{background:#fbe3df}
.terug{margin:1.2rem 0 0}.terug a{color:#3a5d3c;font-weight:600}
</style></head><body><main><img class="logo" src="data:image/png;base64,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" alt="HS Advies &amp; Begeleiding">' . $inhoud . '</main></body></html>';
}

// ---- iCloud-mail: instellingen versleuteld bewaren en versturen via SMTP ----
function mail_sleutel(string $dir): string {
    $f = $dir . '/.mailsleutel';
    $k = is_readable($f) ? base64_decode(trim((string) @file_get_contents($f)), true) : false;
    if ($k === false || strlen($k) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
        $k = sodium_crypto_secretbox_keygen(); @file_put_contents($f, base64_encode($k), LOCK_EX); @chmod($f, 0600);
    }
    return $k;
}
function mail_opslaan(string $dir, string $adres, string $ww): void {
    $n = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $c = sodium_crypto_secretbox($ww, $n, mail_sleutel($dir));
    @file_put_contents($dir . '/mail.json', json_encode(['adres' => $adres, 'n' => base64_encode($n), 'c' => base64_encode($c)]), LOCK_EX);
    @chmod($dir . '/mail.json', 0600);
}
function mail_instellingen(string $dir): ?array {
    $f = $dir . '/mail.json';
    if (!is_readable($f)) { return null; }
    $d = json_decode((string) @file_get_contents($f), true);
    if (!is_array($d)) { return null; }
    $ww = @sodium_crypto_secretbox_open(base64_decode((string) $d['c']), base64_decode((string) $d['n']), mail_sleutel($dir));
    return $ww === false ? null : ['adres' => (string) $d['adres'], 'wachtwoord' => $ww];
}
// Verstuurt $bericht via iCloud. Zonder ontvangers wordt alleen het inloggen getest. Geeft '' terug als het gelukt is.
function smtp_verstuur(string $gebruiker, string $ww, array $aan, string $bericht): string {
    $host = getenv('HSF_SMTP_HOST') ?: SMTP_HOST; $poort = (int) (getenv('HSF_SMTP_POORT') ?: SMTP_POORT);
    $s = @stream_socket_client("tcp://$host:$poort", $errno, $errstr, 20);
    if (!$s) { return 'Kan geen verbinding maken met de mailserver van iCloud. Probeer het later opnieuw.'; }
    stream_set_timeout($s, 30);
    $lees = function () use ($s): array { $code = 0; $tekst = ''; while (($r = fgets($s, 1024)) !== false) { $tekst .= $r; $code = (int) substr($r, 0, 3); if (strlen($r) < 4 || $r[3] !== '-') { break; } } return [$code, $tekst]; };
    $zeg = function (string $cmd) use ($s, $lees): array { fwrite($s, $cmd . "\r\n"); return $lees(); };
    $stop = function (string $m) use ($s): string { @fwrite($s, "QUIT\r\n"); @fclose($s); return $m; };
    [$c] = $lees(); if ($c !== 220) { return $stop('De mailserver van iCloud reageert niet goed.'); }
    $naam = gethostname() ?: 'localhost';
    [$c, $t] = $zeg("EHLO $naam"); if ($c !== 250) { return $stop('De mailserver van iCloud reageert niet goed.'); }
    if (stripos($t, 'STARTTLS') !== false) {
        [$c] = $zeg('STARTTLS');
        if ($c !== 220 || !@stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)) { return $stop('Beveiligde verbinding met iCloud lukte niet.'); }
        [$c] = $zeg("EHLO $naam");
    } elseif (!getenv('HSF_SMTP_HOST')) { return $stop('De mailserver biedt geen beveiligde verbinding aan.'); }
    [$c] = $zeg('AUTH LOGIN'); if ($c !== 334) { return $stop('Inloggen bij iCloud lukte niet.'); }
    [$c] = $zeg(base64_encode($gebruiker)); if ($c !== 334) { return $stop('Inloggen bij iCloud lukte niet.'); }
    [$c] = $zeg(base64_encode($ww)); if ($c !== 235) { return $stop('iCloud accepteert het app-specifieke wachtwoord niet. Maak een nieuw wachtwoord aan en vul het in bij "E-mail instellen".'); }
    if (!$aan) { return $stop(''); }
    [$c] = $zeg("MAIL FROM:<$gebruiker>"); if ($c !== 250) { return $stop('iCloud weigert de afzender.'); }
    foreach ($aan as $r) { [$c] = $zeg("RCPT TO:<$r>"); if ($c !== 250 && $c !== 251) { return $stop('iCloud weigert het e-mailadres ' . $r . '.'); } }
    [$c] = $zeg('DATA'); if ($c !== 354) { return $stop('Versturen via iCloud lukte niet.'); }
    $data = preg_replace('/^\./m', '..', str_replace(["\r\n", "\n"], ["\n", "\r\n"], $bericht));
    fwrite($s, rtrim($data, "\r\n") . "\r\n.\r\n");
    [$c] = $lees(); if ($c !== 250) { return $stop('iCloud heeft de factuur niet geaccepteerd.'); }
    return $stop('');
}
