<?php declare(strict_types=1);
/**
 * Addon
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\admin\menu;

use WP_fail2ban\Addon\Blocklist\wpf2b\Port;

class Addon
{
    /**
     * Compatibility: Add a page to the admin menu
     *
     * @since 3.0.0
     *
     * @param string $page_title The text to be displayed in the title tags of the page when the menu
     *                           is selected.
     * @param string $capability The capability required for this menu to be displayed to the user.
     * @param string $menu_slug  The slug name to refer to this menu by. Should be unique for this menu
     *                           and only include lowercase alphanumeric, dashes, and underscores characters
     * @param callable $function The function to be called to output the content for this page.
     *
     * @throws void
     * @return false|null|string The resulting page's hook_suffix, or false if the user does not have the capability required,
     *                           or null if the function does not exist (should not happen).
     */
    public static function add_page(string $page_title, ?string $capability, string $menu_slug, $function)
    {
        $port = Port::tryGet();

        return null === $port
            ? false
            : $port->addAddonPage($page_title, $capability, $menu_slug, $function);
    }
}
