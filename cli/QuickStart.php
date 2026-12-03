<?php
/**
 * Quick Start CLI toggle registration for Blocklist.
 *
 * @package wp-fail2ban-addon-blocklist/cli
 * @since   3.1.0
 */
declare(strict_types=1);

namespace WP_fail2ban\Addon\Blocklist\cli;

use WP_fail2ban\Addon\Blocklist\lib\Enabled;

defined('ABSPATH') or defined('WP_CLI') or exit; // @codeCoverageIgnore

/**
 * @phpstan-import-type QuickStartCliToggleMapType from \WP_fail2ban\Types\cli\QuickStart
 */
abstract class QuickStart
{
    /**
     * Advertise Blocklist for WP-CLI Quick Start enable/disable.
     *
     * Registered only from the CLI tree on the Freemius-ready boot path so
     * inactive or not-booted installs do not claim the toggle. 5.5 / 5.6
     * never register this filter.
     *
     * @since  3.1.0
     *
     * @param  QuickStartCliToggleMapType $handlers
     * @throws void
     * @return QuickStartCliToggleMapType
     */
    public static function quickstart_cli_toggles(array $handlers): array
    {
        $handlers['blocklist'] = [
            'enabled_class'   => Enabled::class,
            'option_constant' => 'WP_FAIL2BAN_ADDON_BLOCKLIST_OPTION_ENABLED',
            'title'           => 'Blocklist',
        ];

        return $handlers;
    }
}
