<?php declare(strict_types=1);
/**
 * WP fail2ban premium actions
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib\actions;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 *
 */
abstract class Abstract_WP_fail2ban
{
    /**
     * @since 0.9.3
     *
     * @return void
     *
     * @wp-f2b-hard \(WPf2b\+\+/blocklist\) Immediately block connections
     * @wp-f2b-soft \(WPf2b\+\+/blocklist\) Consider blocking connections
     */
    public static function wp_fail2ban_register_plugin(): void
    {
        do_action('wp_fail2ban_register_plugin', WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG, '<b>WPf2b++</b> | Blocklist');
        do_action('wp_fail2ban_register_message', WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG, [
            'slug'          => 'wpbl_block_hard',
            'fail'          => 'hard',
            'priority'      => LOG_NOTICE,
            'event_class'   => 'block',
            'event_desc'    => __('Immediate', 'wpf2b-addon-blocklist'),
            'event_id'      => 0x0004,
            'message'       => 'Immediately block connections',
            'vars'          => []
        ]);
        do_action('wp_fail2ban_register_message', WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG, [
            'slug'          => 'wpbl_block_soft',
            'fail'          => 'soft',
            'priority'      => LOG_NOTICE,
            'event_class'   => 'block',
            'event_desc'    => __('Recommended', 'wpf2b-addon-blocklist'),
            'event_id'      => 0x0008,
            'message'       => 'Consider blocking connections',
            'vars'          => []
        ]);
    }
}
