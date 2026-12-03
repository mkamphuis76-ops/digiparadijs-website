<?php
/*
 * Radio Active Monkey – bestellingen (testversie)
 * Ontvangt een bestelling uit de winkelwagen, rekent de prijs opnieuw uit op de server,
 * mailt de bestelling naar de winkel en stuurt de klant een bevestiging.
 * Online betalen zit er nog niet in: de klant krijgt later bericht over de betaling.
 */

date_default_timezone_set('Europe/Amsterdam');
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: private, no-store');

// ---- Instellingen ----------------------------------------------------------
$TO        = 'info@digiparadijs.nl';   // hier komen de bestellingen binnen
$FROM      = 'info@digiparadijs.nl';   // afzender: moet een adres op het eigen domein zijn
$FROM_NAME = 'Radio Active Monkey';
const PRIJS_PER_PACK   = 15.00;        // euro per 6-pack
const VERZEND_PER_PACK = null;         // euro per 6-pack, bijv. 6.95. null = nog niet bepaald
const MAX_PACKS        = 20;
const MAX_PER_UUR      = 5;            // bestellingen per sessie per uur
// ----------------------------------------------------------------------------

session_name('ramtest');
session_set_cookie_params(['lifetime' => 0, 'path' => dirname($_SERVER['SCRIPT_NAME']) . '/', 'secure' => !empty($_SERVER['HTTPS']), 'httponly' => true, 'samesite' => 'Lax']);
session_start();

function reply($data, $code = 200) { http_response_code($code); echo json_encode($data); exit; }
function field($key, $max = 2000) {
    $v = isset($_POST[$key]) ? (string) $_POST[$key] : '';
    $v = trim(str_replace("\0", '', $v));
    return function_exists('mb_substr') ? mb_substr($v, 0, $max, 'UTF-8') : substr($v, 0, $max);
}
function oneline($v) { return trim(preg_replace('/[\r\n\t]+/', ' ', $v)); }
function euro($n) { return '€ ' . number_format($n, 2, ',', '.'); }

// Alleen voor bezoekers die zijn ingelogd op de testversie
if (empty($_SESSION['ok'])) { reply(['ok' => false, 'error' => 'login'], 403); }
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') { reply(['ok' => false, 'error' => 'method'], 405); }

// Spambeveiliging: verborgen veld en minimale invultijd
if (field('website') !== '') { reply(['ok' => true, 'order' => 'RAM-' . date('ymd') . '-0000']); }
$started = (int) field('t', 20);
$nowMs = (int) round(microtime(true) * 1000);
if ($started <= 0 || ($nowMs - $started) < 3000 || ($nowMs - $started) > 86400000) { reply(['ok' => false, 'error' => 'invalid'], 400); }

// Maximaal aantal bestellingen per uur per sessie
$hits = array_values(array_filter((array) ($_SESSION['bestellingen'] ?? []), function ($t) { return $t > time() - 3600; }));
if (count($hits) >= MAX_PER_UUR) { reply(['ok' => false, 'error' => 'rate'], 429); }

// Velden
$aantal   = (int) field('aantal', 4);
$naam     = oneline(field('naam', 120));
$email    = oneline(field('email', 160));
$tel      = oneline(field('tel', 40));
$straat   = oneline(field('straat', 160));
$postcode = strtoupper(preg_replace('/\s+/', '', oneline(field('postcode', 12))));
$plaats   = oneline(field('plaats', 120));
$opm      = field('opmerking', 1500);

$fout = [];
if ($aantal < 1 || $aantal > MAX_PACKS) { $fout[] = 'aantal'; }
if ($naam === '' || preg_match('/[<>]/', $naam)) { $fout[] = 'naam'; }
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) { $fout[] = 'email'; }
if ($straat === '') { $fout[] = 'straat'; }
if (!preg_match('/^[1-9][0-9]{3}[A-Z]{2}$/', $postcode)) { $fout[] = 'postcode'; }
if ($plaats === '') { $fout[] = 'plaats'; }
if (preg_match_all('/https?:\/\/|www\./i', $opm) > 2) { $fout[] = 'opmerking'; }
if ($fout) { reply(['ok' => false, 'error' => 'velden', 'velden' => $fout], 400); }
$postcode = substr($postcode, 0, 4) . ' ' . substr($postcode, 4);

// Prijs altijd op de server uitrekenen
$subtotaal = $aantal * PRIJS_PER_PACK;
$verzend   = VERZEND_PER_PACK === null ? null : $aantal * VERZEND_PER_PACK;
$totaal    = $subtotaal + ($verzend ?? 0);
$order     = 'RAM-' . date('ymd') . '-' . strtoupper(bin2hex(random_bytes(2)));

$regels = [
    'Bestelnummer:  ' . $order,
    'Datum:         ' . date('d-m-Y H:i'),
    '',
    $aantal . ' × Radio Active Monkey Original, 6-pack (6 × 250 ml) à ' . euro(PRIJS_PER_PACK),
    'Subtotaal:     ' . euro($subtotaal),
    'Verzendkosten: ' . ($verzend === null ? 'nog te bepalen' : euro($verzend)),
    'Totaal:        ' . euro($totaal) . ($verzend === null ? ' + verzendkosten' : ''),
    '',
    'Naam:          ' . $naam,
    'E-mail:        ' . $email,
    'Telefoon:      ' . ($tel !== '' ? $tel : '-'),
    'Adres:         ' . $straat,
    '               ' . $postcode . ' ' . $plaats,
    '',
    'Opmerking:',
    $opm !== '' ? $opm : '(geen)',
];

function send($to, $subject, $body, $replyTo, $from, $fromName) {
    $s = function_exists('mb_encode_mimeheader') ? mb_encode_mimeheader($subject, 'UTF-8', 'B', "\r\n") : '=?UTF-8?B?' . base64_encode($subject) . '?=';
    $h  = 'From: =?UTF-8?B?' . base64_encode($fromName) . '?= <' . $from . ">\r\n";
    $h .= 'Reply-To: ' . $replyTo . "\r\n";
    $h .= "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n";
    return @mail($to, $s, $body, $h, '-f' . $from);
}

$winkel = implode("\r\n", array_merge(['Nieuwe bestelling via de testwebshop van Radio Active Monkey', ''], $regels, ['', 'Let op: de klant heeft nog niet betaald. Stuur zelf een betaalverzoek.']));
if (!send($TO, 'Nieuwe bestelling ' . $order . ' – ' . $naam, $winkel, $email, $FROM, $FROM_NAME)) {
    reply(['ok' => false, 'error' => 'mail'], 500);
}

$klant = implode("\r\n", array_merge([
    'Hoi ' . $naam . ',',
    '',
    'Bedankt voor je bestelling bij Radio Active Monkey. Hieronder staat wat je hebt besteld.',
    'Je hebt nog niet betaald: je krijgt van ons apart bericht over de betaling.',
    '',
], $regels, ['', 'Vragen? Antwoord gewoon op deze mail.', '', 'Unleash the monkey. Fuel the body. Ignite the mind.', '', 'Radio Active Monkey', 'RAM Energy is onderdeel van Aether Aero Industries', 'Achterveld, Nederland', 'KvK 08138773 · btw NL001952239B17']));
send($email, 'Je bestelling ' . $order . ' bij Radio Active Monkey', $klant, $TO, $FROM, $FROM_NAME);

$hits[] = time();
$_SESSION['bestellingen'] = $hits;
reply(['ok' => true, 'order' => $order]);
