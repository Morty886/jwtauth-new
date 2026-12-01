<?php
/**
 * Minimal stand-in for `psr/log` used by tests/smoke_parser.php when `vendor/`
 * is not installed. Only the `warning()` method the app actually calls is
 * declared; if the real interface exists, this file does nothing.
 */
namespace Psr\Log;

if (!interface_exists(LoggerInterface::class)) {
	interface LoggerInterface {
		public function warning(string|\Stringable $message, array $context = []): void;
	}
}
