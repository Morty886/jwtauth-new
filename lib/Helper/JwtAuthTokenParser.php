<?php
declare(strict_types=1);

namespace OCA\JwtAuth\Helper;

use Psr\Log\LoggerInterface;

/**
 * Verifies a JWT issued by the Identity Provider and returns its `uid` claim.
 *
 * API note (rbdwllr/reallysimplejwt 4.x):
 *  - `Token::validate()` / `validateExpiration()` / `validateNotBefore()` are
 *    static methods that return a bool - they do NOT throw.
 *  - `Parse` (returned by `Token::parser()`) has no validation methods at all,
 *    it only parses. So validation and claim inspection are done separately
 *    here: the signature/structure via the library, the time claims and the
 *    `uid` claim by decoding the (already signature-verified) payload.
 */
class JwtAuthTokenParser {

	/**
	 * Tolerance for the `nbf` (not before) claim, in seconds.
	 *
	 * Tokens are intentionally short-lived (10 seconds is typical), so without
	 * a small grace period a few seconds of clock drift between the Identity
	 * Provider and Nextcloud would make every token "not valid yet".
	 */
	private const NOT_BEFORE_LEEWAY = 30;

	/**
	 * @var string
	 */
	private $secret;

	/**
	 * @var LoggerInterface|null
	 */
	private $logger;

	public function __construct(string $secret, ?LoggerInterface $logger = null) {
		$this->secret = $secret;
		$this->logger = $logger;
	}

	public function parseValidatedToken(string $token): ?string {
		if ($this->secret === '') {
			$this->log('SharedSecret is not configured');
			return null;
		}
		if ($token === '') {
			$this->log('no token provided in request');
			return null;
		}

		try {
			// Structure + algorithm + signature. A `false` here means the token
			// was tampered with / malformed, or the secrets differ.
			if (!\ReallySimpleJWT\Token::validate($token, $this->secret)) {
				$this->log('signature/structure validation failed - the token is malformed or SharedSecret differs from the Identity Provider\'s secret');
				return null;
			}

			$claims = $this->decodePayload($token);
			if ($claims === null) {
				$this->log('token signature is valid but the payload could not be decoded');
				return null;
			}

			$now = time();

			if (!array_key_exists('exp', $claims) || !is_numeric($claims['exp'])) {
				$this->log('token is valid but the expiration (exp) claim is missing');
				return null;
			}
			if ((int) $claims['exp'] < $now) {
				$this->log(sprintf(
					'token expired: exp=%d, server time=%d (drift: %d seconds) - check NTP sync between the Identity Provider and Nextcloud, and do not replay old URLs',
					(int) $claims['exp'],
					$now,
					$now - (int) $claims['exp']
				));
				return null;
			}

			if (!array_key_exists('nbf', $claims) || !is_numeric($claims['nbf'])) {
				$this->log('token is valid but the not-before (nbf) claim is missing');
				return null;
			}
			if ((int) $claims['nbf'] > $now + self::NOT_BEFORE_LEEWAY) {
				$this->log(sprintf(
					'token is not valid yet: nbf=%d, server time=%d (drift: %d seconds) - check NTP sync between the Identity Provider and Nextcloud',
					(int) $claims['nbf'],
					$now,
					(int) $claims['nbf'] - $now
				));
				return null;
			}

			if (!array_key_exists('uid', $claims)) {
				$this->log('token is valid but the uid claim is missing');
				return null;
			}

			// Some Identity Providers emit a numeric uid, so accept both.
			$uid = $claims['uid'];
			if (is_int($uid)) {
				$uid = (string) $uid;
			}
			if (!is_string($uid) || $uid === '') {
				$this->log('token is valid but the uid claim is not a non-empty string');
				return null;
			}

			return $uid;
		} catch (\Throwable $e) {
			// Malformed tokens and library errors must never bubble up.
			$this->log('unexpected error while parsing token: ' . get_class($e) . ' - ' . $e->getMessage());
			return null;
		}
	}

	/**
	 * Decode the payload segment of a JWT.
	 *
	 * Only called after the signature has been verified, so the claims can be
	 * trusted at that point.
	 *
	 * @return array<string, mixed>|null
	 */
	private function decodePayload(string $token): ?array {
		$parts = explode('.', $token);
		if (count($parts) !== 3) {
			return null;
		}

		$payload = strtr($parts[1], '-_', '+/');
		$remainder = strlen($payload) % 4;
		if ($remainder !== 0) {
			$payload .= str_repeat('=', 4 - $remainder);
		}

		$json = base64_decode($payload, true);
		if ($json === false) {
			return null;
		}

		$claims = json_decode($json, true);

		return is_array($claims) ? $claims : null;
	}

	private function log(string $message): void {
		if ($this->logger !== null) {
			$this->logger->warning('JWT Auth: ' . $message);
		}
	}

}
