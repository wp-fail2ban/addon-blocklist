<?php declare(strict_types=1);
/**
 * @package WP_fail2ban\Addon\Blocklist
 * @since  3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

trait LastErrorTrait
{
    private static string $last_error = '';

    /**
     * @param string      $msg   Error message
     * @return void
     */
    private static function set_last_error(string $msg): void
    {
        self::$last_error = $msg;
    }

    /**
     * @return string  Last error
     */
    public static function get_last_error(): string
    {
        return self::$last_error;
    }

    /**
     * @return void
     */
    public static function clear_last_error(): void
    {
        self::$last_error = '';
    }
}