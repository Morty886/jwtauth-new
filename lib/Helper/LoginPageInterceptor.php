<?php
declare(strict_types=1);

namespace OCA\JwtAuth\Helper;

/**
 * LoginPageInterceptor intercepts requests to the `/login` page and redirects them to an auto-login endpoint on the Identity Provider side.
 *
 * This acts as a middleware, but in a hacky way, so that it triggers for core routes (`/login`).
 * Regular application middlewares only work for routes belonging to the app itself, which is not good enough for us.
 */
class LoginPageInterceptor {

	/**
	 * @var UrlGenerator
	 */
	private $urlGenerator;

	/**
	 * @var \OCP\ISession
	 */
	private $session;

	public function __construct(
		UrlGenerator $urlGenerator,
		\OCP\ISession $session
	) {
		$this->urlGenerator = $urlGenerator;
		$this->session = $session;
	}

	/**
	 * Determine whether a request path is the Nextcloud login page itself.
	 *
	 * Only the login page is matched - sub-paths like `/login/v2` (the
	 * Login Flow v2 API used by the desktop/mobile clients), `/login/v2/poll`
	 * or `/login/confirm` (password confirmation) must NOT be intercepted,
	 * otherwise client logins would receive an HTML redirect instead of JSON.
	 */
	public static function isLoginPagePath(string $requestPath): bool {
		// Matches `/login`, `/login/`, `/index.php/login` and
		// `/subdir/index.php/login`, but not `/login/v2`, `/login/confirm`, etc.
		return preg_match('#(^|/)login/?$#', $requestPath) === 1;
	}

	public function intercept(): void {
		if (php_sapi_name() === 'cli') {
			// Ignore command-line requests (console commands, etc.).
			return;
		}

		$requestUri = $_SERVER['REQUEST_URI'] ?? '/';

		// Work with the path component only, so that query strings don't affect matching.
		$requestPath = (string) (parse_url($requestUri, PHP_URL_PATH) ?: '/');

		if (!self::isLoginPagePath($requestPath)) {
			// Not a login page. We don't care.
			return;
		}

		// We may sometimes need to see the regular login page.
		// We can access it with a `forceStay` query parameter to skip this interceptor.
		if (isset($_GET['forceStay'])) {
			return;
		}

		if (isset($_GET['clear'])) {
			// After a `/logout`, users end up at `/login?clear=1`.
			//
			// What Nextcloud wants to do is clear stuff from the JS side using a script (on the login page).
			// To ensure it doesn't skip it, `ReloadExecutionMiddleware` checks some `clearingExecutionContexts`
			// session marker.
			//
			// If we let Nextcloud render the page at `/login?clear=1`, it'd clear things nicely.
			// But it would also send us to `/login` after that and that would trigger another auto-login sequence.
			// .. which we don't want.
			//
			// So we can't let the clearing page render. We need to clear things by ourselves.

			// Remove the marker to prevent `ReloadExecutionMiddleware` from kicking in later.
			$this->session->remove('clearingExecutionContexts');

			$logoutConfirmationUrl = $this->urlGenerator->generateLogoutConfirmationUrl();
			if ($logoutConfirmationUrl === '') {
				// No logout confirmation page configured.
				// Sending the user to the homepage would trigger another auto-login,
				// but this is the least surprising fallback we have.
				$logoutConfirmationUrl = '/';
			}

			$nonce = bin2hex(random_bytes(32));

			header(sprintf("Content-Security-Policy: script-src 'nonce-%s'", $nonce));

			// This is the actual clearing logic found in Nextcloud's `login.js`,
			// followed by a JS-based redirect to the Identity Provider's logged-out-confirmation page.
			$html = sprintf(
				'
				<!doctype html>
				<html>
					<head>
						<script nonce="%s">
							try {
								window.localStorage.clear();
								window.sessionStorage.clear();
								console.debug("Browser storage cleared");
							} catch (e) {
								console.error("Could not clear browser storage", e);
							}

							window.location.href = %s;
						</script>
					</head>

					<body>
						<p>Redirecting you to: %s</p>
					</body>
				</html>
				',
				$nonce,
				json_encode($logoutConfirmationUrl),
				htmlspecialchars($logoutConfirmationUrl, ENT_QUOTES, 'UTF-8')
			);

			echo $html;
			exit;
		}

		// Finally, this is likely a genuine hit to the `/login` page.
		// We don't want the Nextcloud login page to be used at all,
		// so we forward such requests to the Identity Provider, triggering the auto-login sequence.

		// This represents the user wants to go after logging in. We pass it around.
		$targetPath = (isset($_GET['redirect_url']) ? $_GET['redirect_url'] : '/');

		$targetPathSanitized = \filter_var($targetPath, \FILTER_SANITIZE_URL);
		if ($targetPathSanitized === false) {
			$targetPath = '/';
		} else {
			$targetPath = $targetPathSanitized;
		}

		$this->redirectToUrlAndDie($this->urlGenerator->generateAutoLoginUrl($targetPath));
	}

	private function redirectToUrlAndDie(string $url): void {
		header('Location: ' . $url);
		echo sprintf('Redirecting you to: %s', htmlspecialchars($url, ENT_QUOTES, 'UTF-8'));
		exit;
	}

}
