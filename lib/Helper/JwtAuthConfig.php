<?php
declare(strict_types=1);

namespace OCA\JwtAuth\Helper;

/**
 * Typed access to the app's configuration values.
 *
 * Values live in the `jwtauth` system config array, e.g.:
 *   occ config:system:set jwtauth AutoCreateUser --value=true --type=boolean
 */
class JwtAuthConfig {

	/** @var bool */
	private $autoCreateUser;

	public function __construct(bool $autoCreateUser) {
		$this->autoCreateUser = $autoCreateUser;
	}

	/**
	 * Whether a JWT-authenticated user should be provisioned automatically
	 * when they do not exist in Nextcloud yet.
	 */
	public function isAutoCreateUserEnabled(): bool {
		return $this->autoCreateUser;
	}

	/**
	 * Build an instance from the raw `jwtauth` system config value.
	 *
	 * Accepts both a real boolean (written with `--type=boolean`) and the
	 * string forms "true"/"1"/"yes"/"on" for configs set without a type.
	 *
	 * @param mixed $appConfig
	 */
	public static function fromSystemValue($appConfig): self {
		$autoCreateUser = false;

		if (is_array($appConfig) && array_key_exists('AutoCreateUser', $appConfig)) {
			$autoCreateUser = filter_var(
				$appConfig['AutoCreateUser'],
				FILTER_VALIDATE_BOOLEAN
			);
		}

		return new self($autoCreateUser);
	}

}
