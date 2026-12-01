<?php
/**
 * Minimal stand-in for `rbdwllr/reallysimplejwt` used by tests/smoke_parser.php
 * when `vendor/` is not installed (e.g. on a machine without composer).
 *
 * Only the static `Token::validate()` call the app uses is implemented, with
 * the same semantics as `Tokens::validate()` in reallysimplejwt 4.x:
 * structure + algorithm-not-none + signature, returning bool (never throwing).
 *
 * If the real library is installed in `vendor/`, that one is used instead and
 * this file is never loaded.
 */
namespace ReallySimpleJWT;

class Token {
	public static function validate(string $token, string $secret): bool {
		$parts = explode('.', $token);
		if (count($parts) !== 3) {
			return false;
		}

		[$header, $payload, $signature] = $parts;

		$decodedHeader = json_decode(self::base64UrlDecode($header), true);
		if (!is_array($decodedHeader) || !isset($decodedHeader['alg'])) {
			return false;
		}

		$alg = $decodedHeader['alg'];
		if (!is_string($alg) || $alg === '' || strtolower($alg) === 'none') {
			return false;
		}

		$algorithms = [
			'HS256' => 'sha256',
			'HS384' => 'sha384',
			'HS512' => 'sha512',
		];
		if (!isset($algorithms[$alg])) {
			return false;
		}

		if (json_decode(self::base64UrlDecode($payload), true) === null) {
			return false;
		}

		$expected = self::base64UrlEncode(hash_hmac($algorithms[$alg], $header . '.' . $payload, $secret, true));

		return hash_equals($expected, $signature);
	}

	private static function base64UrlDecode(string $data): string {
		$data = strtr($data, '-_', '+/');
		$remainder = strlen($data) % 4;
		if ($remainder !== 0) {
			$data .= str_repeat('=', 4 - $remainder);
		}

		return (string) base64_decode($data, true);
	}

	private static function base64UrlEncode(string $data): string {
		return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
	}
}
