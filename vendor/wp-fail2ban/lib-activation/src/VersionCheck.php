<?php declare(strict_types=1);
/**
 * Version Check
 *
 * @package   wp-fail2ban/lib/activation
 * @author    Charles Lecklider <wordpress@invis.net>
 * @copyright 2021- Charles Lecklider
 * @license   AGPL-3.0-or-later
 * @since     2.1.0   Extends AbstractVersion
 * @since     2.0.0   New namespace
 * @since     1.0.0
 */

namespace WP_fail2ban\Lib\Activation;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Deactivate the add-on when the parent is missing or too old.
 *
 * @since  1.0.0
 */
abstract class VersionCheck extends AbstractVersion
{
    /**
     * Handle exceptions.
     *
     * Deactivate the add-on, die with an error message.
     *
     * @since  1.0.0
     *
     * @param  \Exception   $e
     * @param  string       $file
     *
     * @return bool     Always `false`; for testing.
     */
    public static function exception_handler(\Exception $e, string $file): bool
    {
        deactivate_plugins(plugin_basename($file));
        $msg = sprintf(
            '%s<p>Click <a href="%s">here</a> to return to the plugins page.</p>',
            $e->getMessage(),
            network_admin_url('plugins.php')
        );
        wp_die($msg);

        return false; // @phpstan-ignore deadCode.unreachable (For testing)
    }

    /**
     * Simple helper.
     *
     * Do the checks and catch the result. For simple add-ons.
     *
     * @since  1.0.0
     *
     * @param  array<string>    $vers   Array of minimum versions; sorted, asc.
     * @param  string           $title  Plugin title.
     * @param  string           $file   Main plugin file.
     *
     * @codeCoverageIgnore
     */
    public static function check(array $vers, string $title, string $file): void
    {
        try {
            self::check_raw($vers, $title);

        } catch (\Exception $e) {
            self::exception_handler($e, $file);
        }
    }
}
