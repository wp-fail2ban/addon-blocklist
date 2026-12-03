<?php
/**
 * Register Blocklist WP-CLI commands and Quick Start toggles.
 *
 * Loaded only from the Freemius-ready `cli_init` callback in Init. A normal
 * HTTP request never defines WP_CLI, so it never reads this tree.
 *
 * @package wp-fail2ban-addon-blocklist/cli
 * @since   3.1.0
 */
declare(strict_types=1);

namespace WP_fail2ban\Addon\Blocklist\cli;

use WP_fail2ban\Addon\Blocklist\cli\Command\StatusCommand;

defined('ABSPATH') or defined('WP_CLI') or exit; // @codeCoverageIgnore

if (!class_exists('WP_CLI', false)) {
    return;
}

\WP_CLI::add_command('fail2ban blocklist', StatusCommand::class);

// Quick Start lives on the 6.x parent only. Plugin\lib\Enabled is the shared
// switch abstract; 5.5 / 5.6 never ship it, so they never get this filter.
if (class_exists(\WP_fail2ban\Plugin\lib\Enabled::class)) {
    add_filter('wp_fail2ban_quickstart_cli_toggles', [QuickStart::class, 'quickstart_cli_toggles']);
}
