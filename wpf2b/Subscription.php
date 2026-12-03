<?php declare(strict_types=1);
/**
 * One parent hook the addon listens to
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 *
 * @phpstan-type HookType 'action'|'filter'
 */
final class Subscription
{
    /**
     * @param HookType $type
     * @param callable $callback
     */
    public function __construct(
        public readonly string $hook,
        public readonly string $type,
        public readonly mixed $callback,
        public readonly int $acceptedArgs = 1,
        public readonly int $priority = 10,
        public readonly string $since = '0',
        public readonly bool $skipWhenParentRecords = true,
    ) {
    }
}
