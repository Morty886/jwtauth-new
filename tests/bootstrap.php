<?php
// Minimal bootstrap for running PHPUnit tests without a full Nextcloud instance.
// Registers a PSR-4 autoloader for the app's classes under lib/.
$vendorAutoload = __DIR__ . '/../vendor/autoload.php';
if (is_file($vendorAutoload)) {
	require_once $vendorAutoload;
}

spl_autoload_register(function (string $class): void {
	$prefix = 'OCA\\JwtAuth\\';
	if (strpos($class, $prefix) === 0) {
		$path = __DIR__ . '/../lib/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
		if (file_exists($path)) {
			require_once $path;
		}
	}
});
