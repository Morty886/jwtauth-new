# Nextcloud JWT Auth 应用

一个 [Nextcloud](https://nextcloud.com/) 应用，让用户无需经过 Nextcloud 登录页即可自动登录（[单点登录 / SSO](https://zh.wikipedia.org/wiki/%E5%96%AE%E4%B8%80%E7%99%BB%E5%85%A5)）。

**说明**：本移植版支持 Nextcloud v28+（已在 v35.0.2 上测试）。原版应用只支持 Nextcloud v17，且依赖在 Nextcloud v18 中已被移除的 `OC\Authentication\Login\*` 内部 API；登录流程已重写为使用 `\OC\User\Session::createSessionToken()` + `completeLogin()`（无密码会话令牌），这也是目前仍在维护的社区 SSO 应用所采用的方案。应用通过 `IBootstrap` 注册（不再使用旧式 `app.php`），控制器注解使用 PHP 属性（attributes）。

**重定向行为**：登录后的跳转目标会被规范化为带尾部斜杠的标准形式（`/apps/files` -> `/apps/files/`；含点号的 URL 保持不变，例如 `/remote.php/webdav`）。这样可以避免在 Nextcloud 的 web 根目录部署在基于路径的反向代理后面时，nginx 额外生成的 301 跳转（它既不遵循 `overwritehost` 也不保留 web 根目录前缀）。

使用本应用需要另一个系统来生成临时 [JWT](https://jwt.io/) 令牌，作为登录凭证。
JWT Auth 应用会安全地校验这些令牌，并让用户无感地登录进 Nextcloud。

**注意**：要求 Nextcloud v28+（见本文档顶部的说明）。


## 工作流程

1. 用户访问任意需要认证的 Nextcloud 页面

2. 如果用户未登录，Nextcloud 会将其重定向到 Nextcloud 的登录页（`/login`）

3. JWT Auth 应用拦截该请求，并把用户转发到你自己的另一套系统（[身份提供方](#身份提供方要求) 的 **自动登录触发端点**）

4. 如果用户尚未登录该系统，则按流程先登录身份提供方

5. 身份提供方将用户重定向到一个特殊的 Nextcloud URL（属于 JWT Auth 应用），URL 中以 [JWT](https://jwt.io/) 令牌的形式携带登录信息

6. JWT Auth 应用校验该 JWT 令牌，校验通过后让用户无感（无需任何操作）登录进 Nextcloud

7. JWT Auth 应用将用户重定向回最初想访问的页面（即第 1 步中的页面）


## 使用前提

- 待登录的用户必须已存在于 Nextcloud 中。你可以提前手动创建，也可以通过 Nextcloud 的 [用户供给 API（User Provisioning API）](https://docs.nextcloud.com/server/16/admin_manual/configuration_user/instruction_set_for_users.html) 从另一套系统创建。另外也可以开启下文的 `AutoCreateUser` 选项，让用户在首次 JWT 登录时自动创建。

- 另一套协助处理用户登录请求的 web 系统，我们称之为 **身份提供方（Identity Provider）**。


## 身份提供方要求

所谓身份提供方，是你自己的另一套 web 系统，它需要提供 2 个端点：

- **自动登录触发端点**（例如 `https://your-other-system/nextcloud/auto-login?targetPath=/apps/files/`）—— 用户未登录 Nextcloud 且需要开启新的登录会话时，会被送到这里。该端点负责先让用户在身份提供方完成认证，然后把用户重定向到 JWT Auth 应用（例如 `https://your-nextcloud/apps/jwtauth/?token=JWT_TOKEN_HERE&targetPath=/apps/files/`）。参见[下方示例实现](#示例自动登录触发端点)。

- **已登出 Nextcloud 确认页**（例如 `https://your-other-system/nextcloud/logged-out`）—— 用户在 Nextcloud 界面中执行登出操作后会被送到这里。如果把用户重定向回 Nextcloud 首页（或登录页），会再次触发自动登录流程，这违背了用户想要登出的意图。因此我们阻止这种自动登录，改为把用户送到你的系统，由你提供一个确认页（例如："你已登出 Nextcloud，但仍登录在主系统中。再次访问 Nextcloud 会自动重新登录。"）


### 示例：自动登录触发端点

下面是一个 [Symfony](https://symfony.com/) 控制器，演示身份提供方的自动登录触发端点大致如何实现：

```php
<?php
namespace App\NextcloudBundle\Controller;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\Routing\Annotation\Route;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;

class NextcloudAutoLoginController extends AbstractController {

	/**
	 * @Route("/nextcloud/auto-login", name="nextcloud.auto_login", methods={"GET"})
	 */
	public function autoLogin(
		Request $request,
		\App\NextcloudBundle\Helper\JwtAuthTokenGenerator $jwtAuthTokenGenerator,
	): RedirectResponse {
		// 用户想要访问的 Nextcloud 相对 URL。
		$targetPath = (string) $request->query->get('targetPath', '/');

		$targetPathSanitized = \filter_var($targetPath, \FILTER_SANITIZE_URL);
		if ($targetPathSanitized === false) {
			$targetPath = '/';
		} else {
			$targetPath = $targetPathSanitized;
		}

		/** @var \App\UserBundle\Entity\User|null $user */
		$user = $this->getUser();

		if ($user === null) {
			// 用户尚未登录我们的系统。
			// 先发起登录流程，登录完成后会回到这里。
			return $this->redirectToRoute('user.login', [
				'next' => $this->generateUrl('nextcloud.auto_login', [
					'targetPath' => $targetPath,
				]),
			]);
		}

		$userId = $user->getNextcloudUserId();

		// 控制 JWT 令牌的有效时长。
		// 两套系统的时钟需要保持同步，偏差不能超过这里指定的秒数。
		$leewaySeconds = 10;

		$token = $jwtAuthTokenGenerator->generateTokenForUserId($userId, $leewaySeconds);

		$redirectUrl = sprintf(
			'https://your-nextcloud/apps/jwtauth/?token=%s&targetPath=%s',
			urlencode($token),
			urlencode($targetPath)
		);

		return $this->redirect($redirectUrl);
	}

}
```

还需要下面这个 `JwtAuthTokenGenerator` 辅助类来生成令牌：

```php
<?php
namespace App\NextcloudBundle\Helper;

class JwtAuthTokenGenerator {

	/**
	 * @var string
	 */
	private $sharedSecret;

	/**
	 * @var string
	 */
	private $issuer;

	public function __construct(string $sharedSecret, string $issuer) {
		$this->sharedSecret = $sharedSecret;
		$this->issuer = $issuer;
	}

	public function generateTokenForUserId(string $userId, int $leewaySeconds): string {
		$timeNow = time();

		$payload = [
			'uid' => $userId,

			'iat' => $timeNow,
			'nbf' => $timeNow - $leewaySeconds,
			'exp' => $timeNow + $leewaySeconds,

			'iss' => $this->issuer,
		];

		return \ReallySimpleJWT\Token::customPayload($payload, $this->sharedSecret);
	}

}
```

`$issuer` 的值目前无关紧要。

`$sharedSecret` 必须足够强 —— 至少 12 个字符，且至少包含一个特殊字符（`*&!@%^#$`）。
它必须与应用配置的 `SharedSecret` 值一致（见下文）。

如果你用其他方式生成 JWT 令牌（不是 [PHP](https://php.net/)，或不是 [rbdwllr/reallysimplejwt](https://packagist.org/packages/rbdwllr/reallysimplejwt) 库），请注意：过期时间声明（`nbf`、`exp`）是必需的，缺少它们会导致 JWT 令牌校验失败。


## 应用配置项

JWT Auth 应用支持以下配置项：

- `AutoLoginTriggerUri` - 指向身份提供方 **自动登录触发端点** 的完整 URL（例如 `https://your-other-system/nextcloud/auto-login?targetPath=__TARGET_PATH__`）。其中 `__TARGET_PATH__` 占位符会被替换为用户想要访问的 Nextcloud 资源的相对路径（例如 `https://your-other-system/nextcloud/auto-login?targetPath=/apps/files/`）。

- `LogoutConfirmationUri` - 指向身份提供方 **已登出 Nextcloud 确认页** 的完整 URL（例如 `https://your-other-system/nextcloud/logged-out`）。

- `SharedSecret` - 用于签署 JWT 令牌的密钥字符串（至少 12 个字符，且至少包含一个特殊字符（`*&!@%^#$`））。该密钥由 Nextcloud 端的 JWT Auth 应用与身份提供方系统共享，两套系统必须使用相同的密钥值，否则 JWT 令牌会被判定无效。

- `AutoCreateUser`（可选，默认 `false`）- 设为 `true` 时，通过 JWT 认证成功但尚不存在于 Nextcloud 中的用户会被自动创建。由于 Nextcloud 创建用户时要求密码非空，应用会为其分配一个**随机且无人知晓的密码**；该账号实际上只能通过这套 SSO 流程登录，管理员之后也可以按需重置密码。为 `false`（默认值）时，此类登录会被拒绝并提示 `Tried to log in with a user which does not exist.`，账号必须提前准备好（手动创建或通过用户供给 API）。

更多信息见[安装](#安装)一节。


## 安装

本应用尚未上架 Nextcloud [应用商店](https://apps.nextcloud.com/)，因此需要**手动安装**。

将代码放置到 `apps/jwtauth` 目录即可。
例如：`git clone https://github.com/Morty886/jwtauth-new.git apps/jwtauth`。

然后使用 [composer](https://getcomposer.org/) 安装依赖：`cd apps/jwtauth; make composer; cd ..`

应用运行时只需要一个依赖（`rbdwllr/reallysimplejwt`），除 Nextcloud 本身要求的 PHP 扩展外无需额外扩展。

**离线安装**：应用运行时不需要访问网络，最简单的方式是在有外网的机器上装好依赖，然后把整个 `apps/jwtauth` 目录（**包括 `vendor/`**）复制到目标服务器。如果 `vendor/` 缺失，应用会记录错误日志且 JWT 校验会失败（Nextcloud 其他功能不受影响），所以请务必确认 `apps/jwtauth/vendor/autoload.php` 存在：

```bash
ls apps/jwtauth/vendor/rbdwllr/reallysimplejwt/src/Token.php   # 必须存在
php -r 'require "apps/jwtauth/vendor/autoload.php"; var_dump(class_exists("ReallySimpleJWT\\Token"));'
```

`vendor/` 已列入 `.gitignore`，因此新 `git clone` 出来的目录**永远不包含它** —— 它总是需要你自己生成（通过 composer，或者从别处复制）。

**依赖是如何被加载的**：Nextcloud 在注册应用的自动加载器时会加载 `composer/autoload.php`（如果存在）—— 它**不会**去看 `appinfo/autoload.php`。因此本应用自带 `composer/autoload.php`，由它加载 `vendor/autoload.php` 并注册 `OCA\JwtAuth\` => `lib/` 的映射。`Application::register()` 中也会再加载一次 vendor 自动加载器，作为第二重保险。

**关于测试**：PHPUnit 被有意排除在 composer 依赖之外（生产服务器用不到它，而且它的依赖图需要 `ext-tokenizer` 扩展）。本地运行单元测试前需要先安装它：

```bash
composer require --dev phpunit/phpunit ^9.6
make test
```

另外还有一个零依赖的冒烟测试，用普通 PHP CLI 即可运行（不需要 Nextcloud、composer 和 PHPUnit）。它验证 JWT 解析逻辑（过期 / 尚未生效 / 密钥错误 / 缺少声明 / 数字型 uid）以及应用的自动加载器：

```bash
php tests/smoke_parser.php   # 或者: make smoke
```

之后，配置所需的[应用配置项](#应用配置项)。示例：

```bash
./occ config:system:set jwtauth AutoLoginTriggerUri --value="https://your-other-system/nextcloud/auto-login?targetPath=__TARGET_PATH__"

./occ config:system:set jwtauth LogoutConfirmationUri --value="https://your-other-system/nextcloud/logged-out"

./occ config:system:set jwtauth SharedSecret --value="jJJ@wPHNNnLVLd!@__wkqLFbLd9tT!VXjkC973xMR!7cjvz4WfFgWRstH"

# 可选：JWT 登录的用户首次登录时自动创建账号（默认是拒绝登录）。
./occ config:system:set jwtauth AutoCreateUser --value=true --type=boolean
```

最后启用应用：`./occ app:enable jwtauth`。

从这一刻起，Nextcloud 的 `/login` 页面将不再可用。
（如需访问原生登录页，可以带上 `/login?forceStay=1` 参数。）

其他所有对 `/login` 页面的请求都会被自动拦截并转发到你的身份提供方系统（例如 `https://your-other-system/nextcloud/auto-login`），完成认证后再回到 Nextcloud。
