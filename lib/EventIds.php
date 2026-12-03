<?php declare(strict_types=1);
/**
 * Parent event ids owned by the addon
 *
 * These integers are the fail2ban / REST wire protocol. They must stay equal to
 * the parent plugin's Event::* (and WPF2B_EVENT_* compat) values. Owning them
 * here means the addon does not load parent constants, so a 6.3-only id can be
 * named without breaking a 6.2 runtime.
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 */
final class EventIds
{
    public const AUTH_FAIL                 = 0x00010002;
    public const AUTH_BLOCK_USER_ENUM      = 0x00410008;
    public const AUTH_BLOCK_USERNAME_LOGIN = 0x00410020;
    public const AUTH_EMPTY_USER           = 0x00010012;

    public const COMMENT            = 0x00020001;
    public const COMMENT_SPAM       = 0x00220000;
    public const COMMENT_NOT_FOUND  = 0x00020006;
    public const COMMENT_CLOSED     = 0x0002000a;
    public const COMMENT_TRASH      = 0x00020012;
    public const COMMENT_DRAFT      = 0x00020022;
    public const COMMENT_PASSWORD   = 0x000a0042;

    public const REST_AUTH_FAIL = 0x00110002;

    public const XMLRPC_BLOCKED        = 0x00440000;
    public const XMLRPC_MULTI_AUTH_FAIL = 0x0005000a;
    public const XMLRPC_PINGBACK       = 0x00040005;
    public const XMLRPC_PINGBACK_ERROR = 0x00040006;
    public const XMLRPC_AUTH_FAIL      = 0x00050002;

    /**
     * Multi-pingback from the same IP. Parent emits this from 6.3.0.
     *
     * @since  3.0.0
     */
    public const XMLRPC_PINGBACK_MULTI = 0x00440004;

    /**
     * Event ids the free queue and premium GET care about on every supported parent.
     *
     * @since  3.0.0
     *
     * @return list<int>
     */
    public static function interesting(): array
    {
        return [
            self::AUTH_FAIL,
            self::AUTH_BLOCK_USER_ENUM,
            self::AUTH_BLOCK_USERNAME_LOGIN,
            self::AUTH_EMPTY_USER,
            self::COMMENT_SPAM,
            self::REST_AUTH_FAIL,
            self::XMLRPC_BLOCKED,
            self::XMLRPC_MULTI_AUTH_FAIL,
            self::XMLRPC_PINGBACK,
            self::XMLRPC_PINGBACK_ERROR,
            self::XMLRPC_AUTH_FAIL,
        ];
    }

    /**
     * Interesting ids for a running parent version.
     *
     * @since  3.0.0
     *
     * @return list<int>
     */
    public static function interestingFor(string $parentVersion): array
    {
        $ids = self::interesting();
        if (version_compare($parentVersion, '6.3.0', '>=')) {
            $ids[] = self::XMLRPC_PINGBACK_MULTI;
        }

        return $ids;
    }

    /**
     * Running parent version for since-gating.
     *
     * Placeholders (e.g. test trees with `__VERSION__`) are not comparable, so
     * treat them as current and include the full set for that major.
     *
     * @since  3.0.0
     */
    public static function parentVersion(): string
    {
        if (!defined('WP_FAIL2BAN_VER')) {
            return '0';
        }

        $ver = WP_FAIL2BAN_VER;
        if (1 !== preg_match('/^\d+/', $ver)) {
            return '999.0.0';
        }

        return $ver;
    }
}
