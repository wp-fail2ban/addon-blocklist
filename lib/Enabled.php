<?php
/**
 * Enable / disable switch
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */
declare(strict_types=1);

namespace WP_fail2ban\Addon\Blocklist\lib;

use WP_fail2ban\Plugin\lib\Enabled as PluginEnabled;

defined('ABSPATH') or exit; // @codeCoverageIgnore

/**
 * Thin Blocklist on/off state for Quick Start and the settings tab.
 *
 * Extends the shared 6.x plugin abstract. Freemius opt-in remains a separate
 * gate for whether the add-on can run. 5.5 / 5.6 never load this class: those
 * lines treat the add-on as always enabled.
 *
 * @since  3.0.0
 */
abstract class Enabled extends PluginEnabled
{
    /**
     * wp-config.php constant that locks the switch.
     *
     * @since  3.0.0
     */
    public const CONSTANT = 'WP_FAIL2BAN_ADDON_BLOCKLIST_ENABLED';

    /**
     * @since  3.1.0
     * @throws void
     */
    public static function optionName(): string
    {
        return WP_FAIL2BAN_ADDON_BLOCKLIST_OPTION_ENABLED;
    }
}
