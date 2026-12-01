<?php
declare(strict_types=1);

namespace OCA\JwtAuth\Controller;

use OC\Authentication\Token\IProvider;
use OC\User\Session as UserSession;
use OCA\JwtAuth\Helper\JwtAuthConfig;
use OCA\JwtAuth\Helper\JwtAuthTokenParser;
use OCA\JwtAuth\Helper\UrlGenerator;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\Attribute\PublicPage;
use OCP\AppFramework\Http\Attribute\UseSession;
use OCP\AppFramework\Http\DataDisplayResponse;
use OCP\AppFramework\Http\RedirectResponse;
use OCP\Files\IRootFolder;
use OCP\IRequest;
use OCP\ISession;
use OCP\IURLGenerator;
use OCP\IUser;
use OCP\IUserManager;
use OCP\IUserSession;
use Psr\Log\LoggerInterface;

class LoginController extends Controller {

	/**
	 * Value of `IToken::SCOPE_SKIP_PASSWORD_VALIDATION`.
	 *
	 * The constant only exists since Nextcloud 30 (`OCP\Authentication\Token\IToken`),
	 * while this app supports 28+, so the literal is used instead of a
	 * constant lookup that would fatal on older releases.
	 */
	private const SCOPE_SKIP_PASSWORD_VALIDATION = 'password-unconfirmable';

	/**
	 * @var IUserSession
	 */
	private $userSession;

	/**
	 * @var ISession
	 */
	private $session;

	/**
	 * @var IUserManager
	 */
	private $userManager;

	/**
	 * @var IProvider
	 */
	private $tokenProvider;

	/**
	 * @var IURLGenerator
	 */
	private $urlGenerator;

	/**
	 * @var LoggerInterface
	 */
	private $logger;

	/**
	 * @var JwtAuthTokenParser
	 */
	private $jwtAuthTokenParser;

	/**
	 * @var JwtAuthConfig
	 */
	private $jwtAuthConfig;

	/**
	 * @var IRootFolder
	 */
	private $rootFolder;

	public function __construct(
		$AppName,
		IRequest $request,
		IUserSession $userSession,
		ISession $session,
		IUserManager $userManager,
		IURLGenerator $urlGenerator,
		IProvider $tokenProvider,
		LoggerInterface $logger,
		JwtAuthTokenParser $jwtAuthTokenParser,
		JwtAuthConfig $jwtAuthConfig,
		IRootFolder $rootFolder
	) {
		parent::__construct($AppName, $request);

		$this->userSession = $userSession;
		$this->session = $session;
		$this->userManager = $userManager;
		$this->urlGenerator = $urlGenerator;
		$this->tokenProvider = $tokenProvider;
		$this->logger = $logger;
		$this->jwtAuthTokenParser = $jwtAuthTokenParser;
		$this->jwtAuthConfig = $jwtAuthConfig;
		$this->rootFolder = $rootFolder;
	}

	#[PublicPage]
	#[NoCSRFRequired]
	#[UseSession]
	public function auth(string $token = '', string $targetPath = '/') {
		$username = $this->jwtAuthTokenParser->parseValidatedToken($token);
		if ($username === null) {
			// It could be that the JWT token has expired.
			// Redirect to the homepage, which likely redirects to /login
			// and starts the whole flow over again.
			//
			// Hopefully we have better luck next time.
			$this->logger->warning('JWT Auth: no valid token provided, redirecting to home page to restart the login flow', [
				'token_provided' => ($token !== ''),
			]);
			return new RedirectResponse('/');
		}

		$redirectUrl = '/';
		$targetPathParsed = parse_url($targetPath);
		if (is_array($targetPathParsed)
			&& isset($targetPathParsed['path'])
			&& is_string($targetPathParsed['path'])
			&& $targetPathParsed['path'] !== ''
		) {
			// Give directory-style pages their canonical trailing slash, so
			// no intermediate 301 (which drops the port / web root) is needed.
			$redirectUrl = UrlGenerator::normalizeRedirectPath($targetPathParsed['path']);
		}

		// Build an absolute redirect URL.
		//
		// A bare `Location: /apps/files/` header would be resolved by the
		// browser against whatever host:port the login request came in on,
		// losing the configured port and web root. getAbsoluteURL() instead
		// uses `overwritehost` / `overwriteprotocol` / $WEBROOT, and it also
		// strips a web root that is already part of the given path, so both
		// `/apps/files` and `/nextcloud/apps/files` end up correct.
		$redirectUrl = $this->urlGenerator->getAbsoluteURL($redirectUrl);

		$user = $this->userManager->get($username);

		if ($user === null && $this->jwtAuthConfig->isAutoCreateUserEnabled()) {
			// Provision the user on demand. Authentication was already handled
			// by the Identity Provider, so we assign an unguessable random
			// password. Nextcloud's user backends reject an empty/null password
			// ("A valid password must be provided" since NC 28+), and nobody
			// needs to know this one because all logins go through SSO.
			try {
				$createdUser = $this->userManager->createUser(
					$username,
					$this->generateRandomPassword()
				);

				if ($createdUser instanceof IUser) {
					$user = $createdUser;
					$this->logger->info('JWT Auth: auto-created user', [
						'user' => $username,
					]);
				} else {
					// Another request may have created the user in the meantime.
					$user = $this->userManager->get($username);
					if ($user === null) {
						$this->logger->warning('JWT Auth: automatic user creation failed', [
							'user' => $username,
						]);
					}
				}
			} catch (\Throwable $e) {
				$this->logger->error(
					'JWT Auth: exception while auto-creating user ' . $username . ': ' . $e->getMessage(),
					['exception' => $e]
				);
			}
		}

		if ($user === null) {
			$this->logger->warning('JWT Auth: tried to log in with a user which does not exist', [
				'user' => $username,
				'auto_create_user' => $this->jwtAuthConfig->isAutoCreateUserEnabled(),
			]);
			return new DataDisplayResponse(
				'Tried to log in with a user which does not exist.',
				Http::STATUS_BAD_REQUEST
			);
		}

		if ($this->userSession->getUser() === $user) {
			// Already logged in. No need to log in once again.
			return new RedirectResponse($redirectUrl);
		}

		if ($this->userSession->getUser() !== null) {
			// If there is an old session, it would cause our login attempt to not work.
			// We'd be setting some session cookies, but other old ones would remain
			// and the old session would be in use.
			//
			// We work around this by destroying the old session before proceeding.
			$this->userSession->logout();
		}

		try {
			$this->establishSession($user, $username);
		} catch (\Throwable $e) {
			$this->logger->error('JWT Auth: failed to establish the session for user ' . $username . ': ' . $e->getMessage(), [
				'exception' => $e,
			]);
			return new DataDisplayResponse(
				'Failed to establish a session.',
				Http::STATUS_INTERNAL_SERVER_ERROR
			);
		}

		return new RedirectResponse($redirectUrl);
	}

	/**
	 * Generate a password for an auto-provisioned account.
	 *
	 * Nextcloud requires a non-empty password when creating a user. Since the
	 * account is only ever used through this SSO flow, a random value that no
	 * human knows is sufficient. The mixed character classes keep password
	 * policy apps (minimum length, upper/lower/digit/symbol) satisfied.
	 */
	private function generateRandomPassword(): string {
		return bin2hex(random_bytes(24)) . 'Aa1!';
	}

	/**
	 * 确保用户家目录（data/<uid>/files）已创建。
	 * createUser() 只创建账号记录，files 应用的 getStorageInfo() 在家目录缺失时
	 * 会直接抛 "The root directory of the user's files is missing"（500）。
	 * 实测 IRootFolder::getUserFolder() 对缺失目录只读不建，故用 View::mkdir 兜底
	 * （物理目录 + 文件缓存一起初始化）。失败不阻断登录，只记录日志。
	 */
	private function ensureUserHome(IUser $user): void {
		$uid = $user->getUID();
		try {
			// 初始化用户挂载点（NC 35 稳定 API；注意不存在 Filesystem::setupFS()）
			\OC\Files\Filesystem::initMountPoints($uid);

			// 显式创建 files 根目录：View::mkdir 会同时写物理目录与文件缓存，
			// files 应用的 getStorageInfo() 依赖缓存中的根目录条目
			$view = new \OC\Files\View('/' . $uid);
			if (!$view->is_dir('/files')) {
				$view->mkdir('/files');
				$this->logger->info('JWT Auth: created missing user home', ['user' => $uid]);
			}
		} catch (\Throwable $e) {
			$this->logger->error(
				'JWT Auth: failed to initialize user home for ' . $uid . ': ' . $e->getMessage(),
				['exception' => $e]
			);
		}
	}

	/**
	 * Log the user in without a password.
	 *
	 * This mirrors what the (actively maintained) community SSO apps do on
	 * modern Nextcloud releases:
	 *
	 *   1. rotate the session id (session fixation protection)
	 *   2. create a real session token bound to the session id
	 *   3. mark that token as "password cannot be confirmed", so the periodic
	 *      credential re-check in \OC\User\Session does not log the user out
	 *   4. completeLogin(), which sets the user in the session, fires the login
	 *      events/hooks and prepares the user (home folder, etc.)
	 *
	 * Step 4 is the reason we talk to `\OC\User\Session` (the implementation
	 * behind IUserSession) instead of just setting session keys by hand: only
	 * completeLogin() triggers the login pipeline.
	 *
	 * @throws \Throwable
	 */
	private function establishSession(IUser $user, string $loginName): void {
		if (!($this->userSession instanceof UserSession)) {
			throw new \RuntimeException('unexpected IUserSession implementation: ' . get_class($this->userSession));
		}

		// 确保用户家目录与骨架文件已初始化。
		// createUser() 只创建账号记录，家目录依赖首次文件访问时懒创建；
		// 而 files 应用的 getStorageInfo() 在目录缺失时会直接抛
		// "The root directory of the user's files is missing"（500），
		// 故在登录时显式创建（对历史残缺账号同样有效）。
		$this->ensureUserHome($user);

		$this->session->regenerateId();

		// A passwordless session token (null password). NC never tries to
		// re-validate a password for such tokens.
		if (!$this->userSession->createSessionToken($this->request, $user->getUID(), $loginName)) {
			throw new \RuntimeException('could not create a session token');
		}

		$token = $this->tokenProvider->getToken($this->session->getId());

		$scope = $token->getScopeAsArray();
		$scope[self::SCOPE_SKIP_PASSWORD_VALIDATION] = true;
		$token->setScope($scope);
		$this->tokenProvider->updateToken($token);

		// Avoid "please confirm your password" prompts later on.
		$this->session->set('last-password-confirm', time());

		// The session id has already been rotated above, so don't rotate again.
		$this->userSession->completeLogin(
			$user,
			[
				'loginName' => $loginName,
				'password' => '',
				'token' => $token,
			],
			false
		);
	}

}
