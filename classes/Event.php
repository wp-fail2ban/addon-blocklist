<?php declare(strict_types=1);
/**
 * Event class
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */
namespace    com\wp_fail2ban\addons\Blocklist;

use function org\lecklider\charles\wordpress\wp_fail2ban\remote_addr;

defined('ABSPATH') or exit;

/**
 * Event
 *
 * @since 1.0.0
 */
abstract class Event
{
    const MAX_EVENTS = 16384 * 16;

    /**
     * Save Event
     *
     * @since   1.0.0
     *
     * @param   int     $id     Event ID.
     * @return  bool
     */
    public static function save(int $id): bool
    {
        return (null === ($enc = self::encode(time(), remote_addr(), $id)))
            ? true
            : self::write_db($enc);
    }

    /**
     * Encode event for storage
     *
     * @since   0.9.4   Skip 0.0.0.0
     * @since   1.0.0
     *
     * @param   int         $time   UNIX time
     * @param   long|string $ip     IPv4 address
     * @param   int         $id     Event ID
     * @return  string|null
     */
    public static function encode(int $time, $ip, int $id): ?string
    {
        $lIP = (is_string($ip))
            ? ip2long($ip)
            : $ip;
        return (0 == $lIP)
            ? null
            : base64_encode(pack('NNN', $time, $lIP, $id));
    }

    /**
     * SQL to save event
     *
     * @since  0.9.4
     *
     * @param  string   $event
     * @param  bool     $testing
     * @return string
     */
    protected static function write_sql(string $event, bool $testing = false): string
    {
        global $wpdb;

        return (is_multisite() || $testing)
            ? sprintf(
                "UPDATE `{$wpdb->sitemeta}` SET meta_value = CONCAT(meta_value, '%s') WHERE meta_key = '%s' AND site_id = %d;",
                $event,
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4,
                get_current_network_id()
            )
            : sprintf(
                "UPDATE `{$wpdb->options}` SET option_value = CONCAT(option_value, '%s') WHERE option_name = '%s';",
                $event,
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4
            );
    }

    /**
     * SQL to trim events
     *
     * In case something goes wrong with the backend, this ensures we don't fill the row.
     *
     * @since   1.0.0
     *
     * @param   bool    $testing
     * @return  string
     */
    protected static function trim_sql(bool $testing = false): string
    {
        global $wpdb;

        return (is_multisite() || $testing)
            ? sprintf(
                "UPDATE `{$wpdb->sitemeta}` SET meta_value = SUBSTRING(meta_value FROM 16 FOR %d) WHERE meta_key = '%s' AND LENGTH(meta_value) >= %d AND site_id = %d;",
                self::MAX_EVENTS - 16,
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4,
                self::MAX_EVENTS,
                get_current_network_id()
            )
            : sprintf(
                "UPDATE `{$wpdb->options}` SET option_value = SUBSTRING(option_value FROM 16 FOR %d) WHERE option_name = '%s' AND LENGTH(option_value) >= %d;",
                self::MAX_EVENTS - 16,
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4,
                self::MAX_EVENTS
            );
    }

    /**
     * Write event to the database
     *
     * @since   1.0.0
     *
     * @param   string  $event  Encoded event
     * @return  bool
     */
    protected static function write_db(string $event): bool
    {
        global $wpdb;

        $write_sql = self::write_sql($event);
        $trim_sql = self::trim_sql();

        if (false === $wpdb->query('START TRANSACTION;')) {
            // TODO: major problem!
            error_log('Cannot start transaction'); // @codeCoverageIgnore

        } elseif (1 === $wpdb->query($write_sql)) {
            $wpdb->query($trim_sql); // usually does nothing

            return (1 === $wpdb->query('COMMIT;'));

        } else {
            $wpdb->query('ROLLBACK;');
        }

        return false;
    }
}

