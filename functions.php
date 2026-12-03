<?php declare(strict_types=1);
/**
 * Functions
 *
 * @package wp-fail2ban-addon-blocklist
 * @since 1.0.0
 */

namespace WP_fail2ban\Addon\Blocklist;

defined('ABSPATH') or exit; // @codeCoverageIgnore


if (!defined('PHPUNIT_COMPOSER_INSTALL')) {
    /**
     * Activation hook
     *
     * Activation succeeds even when the parent is older than 5.4 so the addon
     * can be updated before the main plugin. Startup is gated separately.
     *
     * @since 1.0.0
     *
     * @return void
     */
    \register_activation_hook(WP_FAIL2BAN_ADDON_BLOCKLIST_FILE, function () {
        add_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4, '');
        add_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6, '');
        add_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, WP_FAIL2BAN_ADDON_BLOCKLIST_STATS_DEFAULT);
    });
}
