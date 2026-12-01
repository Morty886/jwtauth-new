<?php
/**
 * Application autoloader.
 *
 * This is the file Nextcloud actually loads for an app: internally
 * (AppManager::registerAutoloading()) it does
 *
 *   if (file_exists($path . '/composer/autoload.php')) { require_once ...; }
 *   elseif (is_dir($path . '/lib')) { ... register PSR-4 for the app namespace ... }
 *
 * Note the `elseif`: as soon as this file exists, Nextcloud no longer
 * registers `OCA\JwtAuth\` => `lib/` itself, so we have to do both jobs here:
 *
 *   1. register the app's own namespace for `lib/`
 *   2. load the third-party dependencies installed into `vendor/`
 *
 * The app's own PSR-4 mapping is registered *first* and the vendor autoloader
 * is loaded inside a try/catch, so a broken/incomplete `vendor/` directory can
 * never prevent Nextcloud from resolving the app's own classes (which would
 * surface as `Class "OCA\JwtAuth\Controller\LoginController" does not exist`).
 */
declare(strict_types=1);

// 1) The app's own classes (PSR-4: `OCA\JwtAuth\` => `lib/`).
spl_autoload_register(static function (string $class): void {
	$prefix = 'OCA\\JwtAuth\\';

	if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
		return;
	}

	$relativePath = str_replace('\\', '/', substr($class, strlen($prefix)));
	$file = __DIR__ . '/../lib/' . $relativePath . '.php';

	if (is_file($file)) {
		require_once $file;
	}
});

// 2) Third-party dependencies (reallysimplejwt).
//    Guarded on purpose: if `vendor/` is missing (e.g. the app was copied to an
//    offline server without running `composer install`), we must not fatal
//    error the whole Nextcloud instance - the app will just fail to validate
//    tokens and log an error instead.
$vendorAutoload = __DIR__ . '/../vendor/autoload.php';
if (is_file($vendorAutoload)) {
	try {
		require_once $vendorAutoload;
	} catch (\Throwable $e) {
		// A broken vendor/ directory (platform check failure, corrupted files,
		// wrong PHP version at install time) must not take the app down.
		error_log('jwtauth: failed to load vendor/autoload.php: ' . $e->getMessage());
	}
}
