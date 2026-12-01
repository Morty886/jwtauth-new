<?php
declare(strict_types=1);

namespace OCA\JwtAuth\Tests\Unit;

use OCA\JwtAuth\Helper\LoginPageInterceptor;
use PHPUnit\Framework\TestCase;

class LoginPagePathTest extends TestCase {

	public function loginPathProvider(): array {
		return [
			// The login page itself - must be intercepted.
			['/login', true],
			['/login/', true],
			['/index.php/login', true],
			['/nextcloud/login', true],
			['/nextcloud/index.php/login', true],

			// Login Flow v2 (desktop/mobile clients) - must NOT be intercepted.
			['/login/v2', false],
			['/index.php/login/v2', false],
			['/login/v2/poll', false],
			['/login/v2/flow', false],

			// Other login sub-paths - must NOT be intercepted.
			['/login/confirm', false],
			['/loginchallenge', false],
			['/loginx', false],

			// Everything else - must NOT be intercepted.
			['/', false],
			['/apps/files/', false],
			['/settings/admin', false],
			['/loginflow/v2', false],
		];
	}

	/**
	 * @dataProvider loginPathProvider
	 */
	public function testIsLoginPagePath(string $path, bool $expected): void {
		$this->assertSame($expected, LoginPageInterceptor::isLoginPagePath($path));
	}

}
