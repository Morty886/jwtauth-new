<?php
// Functional smoke test for JwtAuthTokenParser + composer/autoload.php.
// Runs with a plain PHP CLI, no Nextcloud and no PHPUnit required:
//
//   php tests/smoke_parser.php

$appRoot = dirname(__DIR__);

// --- 0. dependency: the real library when vendor/ exists, a stub otherwise ---
$vendorAutoload = $appRoot . '/vendor/autoload.php';
if (is_file($vendorAutoload)) {
	require $vendorAutoload;
	echo 'dependency: real rbdwllr/reallysimplejwt from vendor/' . PHP_EOL;
} else {
	require __DIR__ . '/stubs/reallysimplejwt.php';
	require __DIR__ . '/stubs/psr-log.php';
	echo 'dependency: stub reallysimplejwt (vendor/ not installed)' . PHP_EOL;
}

// --- 1. autoloader: composer/autoload.php must map OCA\JwtAuth\ to lib/ ---
require $appRoot . '/composer/autoload.php';

echo 'autoload OCA\JwtAuth\Helper\UrlGenerator: ' . (class_exists('OCA\\JwtAuth\\Helper\\UrlGenerator') ? 'OK' : 'FAIL') . PHP_EOL;
echo 'autoload OCA\JwtAuth\Helper\JwtAuthTokenParser: ' . (class_exists('OCA\\JwtAuth\\Helper\\JwtAuthTokenParser') ? 'OK' : 'FAIL') . PHP_EOL;
// LoginController extends OCP classes, so it can only be loaded inside Nextcloud.

$failures = 0;

// --- redirect path normalization ---
use OCA\JwtAuth\Helper\UrlGenerator;

$redirectCases = [
	// directory-style pages -> canonical trailing slash
	['/apps/files', '/apps/files/'],
	['/nextcloud/apps/files', '/nextcloud/apps/files/'],
	['/settings/admin', '/settings/admin/'],
	// already correct
	['/', '/'],
	['/apps/files/', '/apps/files/'],
	// file-like URLs stay as-is
	['/remote.php/webdav', '/remote.php/webdav'],
	['/ocs/v2.php/core/getapppassword', '/ocs/v2.php/core/getapppassword'],
	['/avatar.png', '/avatar.png'],
];
foreach ($redirectCases as [$in, $expected]) {
	$got = UrlGenerator::normalizeRedirectPath($in);
	$ok = $got === $expected;
	if (!$ok) {
		$failures++;
	}
	echo ($ok ? 'OK   ' : 'FAIL ') . 'redirect path ' . $in . ' -> ' . $got . ' (expected ' . $expected . ')' . PHP_EOL;
}

use OCA\JwtAuth\Helper\JwtAuthTokenParser;

$secret = 'd9Nn5Bwq1OWGLKVsmLc9yG+VG/w+4dA6wiLtEyGj';

class TestLogger implements \Psr\Log\LoggerInterface {
	public $messages = [];
	public function warning(string|\Stringable $message, array $context = []): void {
		$this->messages[] = (string) $message;
	}
}

function b64url(string $data): string {
	return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function makeToken(array $claims, string $secret, string $alg = 'HS256'): string {
	$header = b64url(json_encode(['alg' => $alg, 'typ' => 'JWT']));
	$payload = b64url(json_encode($claims));
	$signature = b64url(hash_hmac('sha256', $header . '.' . $payload, $secret, true));
	return $header . '.' . $payload . '.' . $signature;
}

$failures = 0;
function check(string $name, $expected, $actual, TestLogger $logger): void {
	global $failures;
	$ok = $expected === $actual;
	if (!$ok) {
		$failures++;
	}
	echo ($ok ? 'OK   ' : 'FAIL ') . $name . ' (got: ' . var_export($actual, true) . ')' . PHP_EOL;
	if ($logger->messages !== []) {
		echo '     log: ' . implode(' | ', $logger->messages) . PHP_EOL;
	}
	$logger->messages = [];
}

$now = time();

// valid
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
$uid = '1175685907806683136';
$token = makeToken(['uid' => $uid, 'iat' => $now, 'nbf' => $now - 5, 'exp' => $now + 10, 'iss' => 'pcloud-ai-mgt'], $secret);
check('valid token returns uid', $uid, $parser->parseValidatedToken($token), $logger);

// expired
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
$token = makeToken(['uid' => $uid, 'nbf' => $now - 60, 'exp' => $now - 30], $secret);
check('expired token rejected', null, $parser->parseValidatedToken($token), $logger);

// nbf far in the future
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
$token = makeToken(['uid' => $uid, 'nbf' => $now + 120, 'exp' => $now + 600], $secret);
check('nbf in the future rejected', null, $parser->parseValidatedToken($token), $logger);

// nbf slightly in the future -> leeway
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
$token = makeToken(['uid' => $uid, 'nbf' => $now + 10, 'exp' => $now + 600], $secret);
check('small nbf drift tolerated', $uid, $parser->parseValidatedToken($token), $logger);

// wrong secret
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
$token = makeToken(['uid' => $uid, 'nbf' => $now - 5, 'exp' => $now + 10], 'some-other-secret-value');
check('wrong secret rejected', null, $parser->parseValidatedToken($token), $logger);

// missing uid
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
$token = makeToken(['sub' => $uid, 'nbf' => $now - 5, 'exp' => $now + 10], $secret);
check('missing uid rejected', null, $parser->parseValidatedToken($token), $logger);

// numeric uid
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
$token = makeToken(['uid' => 12345, 'nbf' => $now - 5, 'exp' => $now + 10], $secret);
check('numeric uid accepted as string', '12345', $parser->parseValidatedToken($token), $logger);

// missing exp
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
$token = makeToken(['uid' => $uid, 'nbf' => $now - 5], $secret);
check('missing exp rejected', null, $parser->parseValidatedToken($token), $logger);

// missing nbf
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
$token = makeToken(['uid' => $uid, 'exp' => $now + 10], $secret);
check('missing nbf rejected', null, $parser->parseValidatedToken($token), $logger);

// garbage
$logger = new TestLogger();
$parser = new JwtAuthTokenParser($secret, $logger);
check('garbage token rejected', null, $parser->parseValidatedToken('not-a-jwt'), $logger);

// empty secret
$logger = new TestLogger();
$parser = new JwtAuthTokenParser('', $logger);
check('empty SharedSecret rejected', null, $parser->parseValidatedToken($token), $logger);

// --- AutoCreateUser config parsing ---
use OCA\JwtAuth\Helper\JwtAuthConfig;

$configCases = [
	['boolean true', ['AutoCreateUser' => true], true],
	['boolean false', ['AutoCreateUser' => false], false],
	['string "true"', ['AutoCreateUser' => 'true'], true],
	['string "1"', ['AutoCreateUser' => '1'], true],
	['missing key', [], false],
	['non-array value', 'garbage', false],
];
foreach ($configCases as [$name, $raw, $expected]) {
	$got = JwtAuthConfig::fromSystemValue($raw)->isAutoCreateUserEnabled();
	$configOk = $got === $expected;
	if (!$configOk) {
		$failures++;
	}
	echo ($configOk ? 'OK   ' : 'FAIL ') . 'AutoCreateUser ' . $name . ' -> ' . var_export($got, true) . PHP_EOL;
}

echo PHP_EOL . ($failures === 0 ? 'ALL PASSED' : $failures . ' FAILURE(S)') . PHP_EOL;
exit($failures === 0 ? 0 : 1);
