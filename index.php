<?php
/**
 * FuryShield — веб-интерфейс.
 * Добавьте ?embed=1, чтобы показать компактный вид для встраивания во фрейм.
 */
require __DIR__ . '/src/bootstrap.php';

use FuryShield\Config;
use FuryShield\Lang;
use FuryShield\Scanner;
use FuryShield\Util;

$ui = Lang::ui();
$author = Scanner::author();
$embed = !empty($_GET['embed']);
$serverEnabled = (string) Config::get('admin_password', '') !== '';
$publicScan = (bool) Config::get('public_site_scan', true);
$siteLocked = !$publicScan;
$lang = htmlspecialchars((string) Config::get('lang', 'ru'), ENT_QUOTES, 'UTF-8');
$e = function ($s) {
    return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
};
// `код` в строках интерфейса
$code = function ($s) use ($e) {
    return preg_replace('/`([^`]+)`/', '<code>$1</code>', $e($s));
};
$ver = FS_VERSION;

$ancestors = trim((string) Config::get('frame_ancestors', "'self'")) ?: "'self'";
header('Content-Type: text/html; charset=utf-8');
header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors " . preg_replace('/[\r\n;]/', '', $ancestors));
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header('Cache-Control: no-cache');
if (Util::isHttps()) {
    header('Strict-Transport-Security: max-age=31536000');
}
$logo = '<svg viewBox="0 0 32 32" class="fs-logo" aria-hidden="true"><path class="fs-logo-body" d="M16 2.5 4.5 6.6v8.2c0 7 4.6 12.4 11.5 14.7 6.9-2.3 11.5-7.7 11.5-14.7V6.6Z"/><path class="fs-logo-mark" d="m10.8 16.2 3.6 3.6 6.8-7.4"/></svg>';
?>
<!DOCTYPE html>
<html lang="<?= $lang ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>FuryShield — <?= $e($ui['tagline']) ?></title>
<meta name="description" content="<?= $e($ui['subtitle']) ?>">
<link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="assets/style.css?v=<?= $ver ?>">
</head>
<body class="fs-app<?= $embed ? ' fs-embed' : '' ?>">

<header class="fs-top">
  <a class="fs-brand" href="./"><?= $logo ?>FuryShield</a>
  <span class="fs-ver">v<?= $ver ?></span>
</header>

<main class="fs-wrap">
  <section id="fs-home">
    <div class="fs-hero">
      <h1><?= $e($ui['tagline']) ?></h1>
      <p><?= $e($ui['subtitle']) ?></p>
    </div>

    <div class="fs-card">
      <div class="fs-tabs" role="tablist">
        <button type="button" role="tab" id="fs-tab-site" aria-selected="true" aria-controls="fs-form-site"><?= $e($ui['tab_site']) ?></button>
        <button type="button" role="tab" id="fs-tab-server" aria-selected="false" aria-controls="fs-form-server"><?= $e($ui['tab_server']) ?></button>
      </div>

<?php if (!Util::secretPersistent()): ?>
      <p class="fs-error"><?= $code($ui['err_storage']) ?></p>
<?php endif; ?>
      <form id="fs-form-site" role="tabpanel" aria-labelledby="fs-tab-site" novalidate>
<?php if ($siteLocked && !$serverEnabled): ?>
        <p class="fs-note"><?= $code($ui['server_disabled']) ?></p>
<?php else: ?>
        <label class="fs-label" for="fs-target"><?= $e($ui['target_label']) ?></label>
        <div class="fs-row">
          <input class="fs-input" id="fs-target" name="target" type="text" inputmode="url" autocomplete="url" autocapitalize="none" spellcheck="false" placeholder="<?= $e($ui['placeholder']) ?>" maxlength="300" required>
          <button class="fs-btn" type="submit"><?= $e($ui['btn_scan']) ?></button>
        </div>
<?php if ($siteLocked): ?>
        <div class="fs-field">
          <label class="fs-label" for="fs-site-pass"><?= $e($ui['password_label']) ?></label>
          <input class="fs-input" id="fs-site-pass" type="password" autocomplete="current-password">
          <p class="fs-note"><?= $e($ui['site_locked']) ?></p>
        </div>
<?php endif; ?>
        <label class="fs-check"><input type="checkbox" id="fs-consent"><span><?= $e($ui['consent']) ?></span></label>
<?php endif; ?>
      </form>

      <form id="fs-form-server" role="tabpanel" aria-labelledby="fs-tab-server" hidden novalidate>
        <p class="fs-note"><?= $e($ui['server_intro']) ?></p>
<?php if ($serverEnabled): ?>
        <label class="fs-label" for="fs-server-pass"><?= $e($ui['password_label']) ?></label>
        <div class="fs-row">
          <input class="fs-input" id="fs-server-pass" type="password" autocomplete="current-password" required>
          <button class="fs-btn" type="submit"><?= $e($ui['btn_server']) ?></button>
        </div>
<?php else: ?>
        <p class="fs-note"><?= $code($ui['server_disabled']) ?></p>
<?php endif; ?>
      </form>

      <div id="fs-verify" class="fs-verify" hidden></div>
      <div id="fs-error" class="fs-error" role="alert" hidden></div>
    </div>

    <div class="fs-features">
      <h2><?= $e($ui['what_title']) ?></h2>
<?php foreach ($ui['features'] as $feat): ?>
      <div class="fs-feature"><b><?= $e($feat[0]) ?></b><span><?= $e($feat[1]) ?></span></div>
<?php endforeach; ?>
    </div>
  </section>

  <section id="fs-progress" class="fs-card fs-progress" hidden aria-live="polite">
    <h2><?= $e($ui['progress_title']) ?>: <span id="fs-progress-target"></span></h2>
    <p class="fs-note"><?= $e($ui['progress_hint']) ?></p>
    <ul class="fs-steps" id="fs-steps"></ul>
  </section>

  <div id="fs-report"></div>
</main>

<footer class="fs-foot">
  <div id="fs-author"></div>
  <p class="fs-legal"><?= $e($ui['legal']) ?></p>
</footer>

<script type="application/json" id="fs-boot"><?= Util::jsonForHtml(['ui' => $ui, 'author' => $author, 'version' => $ver, 'lang' => $lang]) ?></script>
<script src="assets/report.js?v=<?= $ver ?>"></script>
<script src="assets/app.js?v=<?= $ver ?>"></script>
</body>
</html>
