<?php declare(strict_types=1);
/**
 * IP Decoder
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.2.1
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore


class Debugger
{
    protected static ?bool $is_debug = null;

    protected static function set_debug(?bool $debug): ?bool
    {
        self::$is_debug = $debug;

        return $debug;
    }

    /**
     * Are we debugging?
     *
     * For remote debugging of users' sites.
     *
     * @since  2.2.1
     *
     * @return bool
     */
    public static function is_debug(): bool
    {
        return (is_null(self::$is_debug))
            ? (defined('WP_FAIL2BAN_ADDON_BLOCKLIST_DEBUG') && true === WP_FAIL2BAN_ADDON_BLOCKLIST_DEBUG)
            : self::$is_debug;
    }

    /**
     * Log a message
     *
     * @since  2.2.1
     *
     * @param  string   $msg
     * @param  bool|float|int|string|null    ...$args
     * @return bool
     */
    public static function message(string $msg, ...$args): bool
    {
        if (self::is_debug()) {
            $fmt = sprintf('(%s) %s', WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG, $msg);

            return Syslog::getInstance()->single(LOG_DEBUG, vsprintf($fmt, $args));
        }

        return false;
    }
}

