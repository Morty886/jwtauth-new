<?php
declare(strict_types=1);

namespace OCA\JwtAuth\AppInfo;

use OCA\JwtAuth\Helper\JwtAuthConfig;
use OCA\JwtAuth\Helper\JwtAuthTokenParser;
use OCA\JwtAuth\Helper\LoginPageInterceptor;
use OCA\JwtAuth\Helper\UrlGenerator;
use OCP\AppFramework\App;
use OCP\AppFramework\Bootstrap\IBootContext;
use OCP\AppFramework\Bootstrap\IBootstrap;
use OCP\AppFramework\Bootstrap\IRegistrationContext;
use OCP\IConfig;
use OCP\ISession;
use Psr\Log\LoggerInterface;

/**
 * Bootstrap-style application registration (the modern replacement for the
 * legacy `appinfo/app.php` loading, which is deprecated in newer Nextcloud
 * releases).
 */
class Application extends App implements IBootstrap {

	public function __construct(array $urlParams = []) {
		parent::__construct('jwtauth', $urlParams);
	}

	public function register(IRegistrationContext $context): void {
		$this->registerAutoloaders();

		$context->registerService(JwtAuthTokenParser::class, function ($c) {
			$config = $c->get(IConfig::class);

			// Use getSystemValue with a default so that a missing configuration
			// value does not fatal-error the whole Nextcloud instance.
			$appConfig = $config->getSystemValue('jwtauth', []);

			return new JwtAuthTokenParser(
				is_array($appConfig) && isset($appConfig['SharedSecret'])
					? (string) $appConfig['SharedSecret']
					: '',
				$c->get(LoggerInterface::class)
			);
		});

		$context->registerService(JwtAuthConfig::class, function ($c) {
			$config = $c->get(IConfig::class);

			return JwtAuthConfig::fromSystemValue(
				$config->getSystemValue('jwtauth', [])
			);
		});

		$context->registerService(UrlGenerator::class, function ($c) {
			$config = $c->get(IConfig::class);

			$appConfig = $config->getSystemValue('jwtauth', []);

			return new UrlGenerator(
				is_array($appConfig) && isset($appConfig['AutoLoginTriggerUri'])
					? (string) $appConfig['AutoLoginTriggerUri']
					: '',
				is_array($appConfig) && isset($appConfig['LogoutConfirmationUri'])
					? (string) $appConfig['LogoutConfirmationUri']
					: ''
			);
		});

		$context->registerService(LoginPageInterceptor::class, function ($c) {
			return new LoginPageInterceptor(
				$c->get(UrlGenerator::class),
				$c->get(ISession::class)
			);
		});
	}

	public function boot(IBootContext $context): void {
		// boot() runs on every request (console commands included - the
		// interceptor itself skips CLI). This is what intercepts `/login`.
		// The interceptor is registered on the app container, so query the
		// app container rather than the server container.
		$context->getAppContainer()->get(LoginPageInterceptor::class)->intercept();
	}

	/**
	 * Make sure both autoloaders are in place, whatever Nextcloud did (or did
	 * not) load before us.
	 *
	 * `composer/autoload.php` normally handles this (Nextcloud requires it when
	 * it exists), but relying on it alone has bitten us before: if that file is
	 * missing from a partially-synced deployment, Nextcloud falls back to
	 * registering `OCA\JwtAuth\` => `lib/`, yet the vendor dependencies
	 * (reallysimplejwt) stay unavailable - and vice versa. Registering both
	 * here is idempotent (`require_once` + a static guard), so it is safe to
	 * run on every request.
	 */
	private function registerAutoloaders(): void {
		static $registered = false;

		if ($registered) {
			return;
		}
		$registered = true;

		$appRoot = dirname(__DIR__, 2);

		// 1) The app's own classes (`OCA\JwtAuth\` => `lib/`). This is the same
		//    mapping `composer/autoload.php` registers; duplicating it is
		//    harmless (the first autoloader that finds the file wins) and it
		//    keeps routing working even if that file is absent.
		spl_autoload_register(static function (string $class) use ($appRoot): void {
			$prefix = 'OCA\\JwtAuth\\';

			if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
				return;
			}

			$file = $appRoot . '/lib/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';

			if (is_file($file)) {
				require_once $file;
			}
		});

		// 2) The app's composer dependencies (reallysimplejwt).
		$vendorAutoload = $appRoot . '/vendor/autoload.php';

		if (is_file($vendorAutoload)) {
			require_once $vendorAutoload;
		}
	}

}
