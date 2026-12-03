<?php declare(strict_types=1);
/**
 * Event class
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

use WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Event
 *
 * @since 1.0.0
 */
abstract class Event
{
    use LastErrorTrait;

    const MAX_EVENTS = 16384;

    /**
     * Drop WordPress option/object-cache entries for a Free queue key.
     *
     * Direct SQL updates bypass update_option()/update_site_option(), so a
     * stale cache can restore a batch that was already returned to BNS.
     *
     * @since  3.1.0
     *
     * @param  string   $key
     * @throws void
     * @return void
     */
    public static function invalidateQueueCache(string $key): void
    {
        if (is_multisite()) {
            wp_cache_delete(get_current_network_id().':'.$key, 'site-options');
            wp_cache_delete(get_current_network_id().':notoptions', 'site-options');
        } else {
            wp_cache_delete($key, 'options');
            wp_cache_delete('alloptions', 'options');
        }
    }

    /**
     * Option / sitemeta key for an address family.
     *
     * @since  3.1.0
     *
     * @param  int  $version
     * @throws \RuntimeException
     * @return string
     */
    protected static function queueKey(int $version): string
    {
        switch ($version) {
            case 4:
                return WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4;
            case 6:
                return WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6;
            default:
                throw new \RuntimeException('Invalid version.');
        }
    }

    /**
     * Save Event
     *
     * @since  3.0.0    Use parent port
     * @since  2.0.0    Refactor for IPv6
     * @since  1.0.0
     *
     * @param  int      $id     Event ID.
     * @throws void
     * @return bool
     */
    public static function save(int $id): bool
    {
        $t = time();

        $port = Port::tryGet();
        if (null === $port) {
            self::set_last_error('Parent port not installed');
            return false;
        }

        if (null === ($ip = $port->remoteAddr())) {
            self::set_last_error('Failed to get remote address');

        } elseif (null === ($ver = $ip->getVersion())) {
            self::set_last_error('Failed to get remote address version'); // @codeCoverageIgnore

        } elseif (null === ($enc = Encoder::getInstance()->encode46($t, (string)$ip, $id))) {
            self::set_last_error('Failed to encode event'); // @codeCoverageIgnore

        } else {
            try {
                return self::write_db($enc, $ver);
            } catch (\RuntimeException $e) {
                // nothing to do
            }
        }

        return false;
    }

    /**
     * SQL to save event
     *
     * @since  2.0.0    Add $version
     * @since  0.9.4
     *
     * @param  string   $event
     * @param  int      $version
     * @param  bool     $testing
     *
     * @throws \RuntimeException
     *
     * @return string
     */
    protected static function write_sql(string $event, int $version, bool $testing = false): string
    {
        global $wpdb;

        $key = self::queueKey($version);

        if (is_multisite() || $testing) {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $sql = <<<'SQL'
UPDATE %i
   SET meta_value = CONCAT(meta_value, %s)
 WHERE meta_key = %s
   AND site_id = %d;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
            $prepared = $wpdb->prepare($sql, $wpdb->sitemeta, $event, $key, get_current_network_id());
        } else {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $sql = <<<'SQL'
UPDATE %i
   SET option_value = CONCAT(option_value, %s)
 WHERE option_name = %s;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
            $prepared = $wpdb->prepare($sql, $wpdb->options, $event, $key);
        }

        if (!is_string($prepared)) {
            throw new \RuntimeException('Failed to prepare write SQL.');
        }

        return $prepared;
    }

    /**
     * SQL to trim events
     *
     * Keep the newest MAX_EVENTS aligned records when the blob overflows.
     *
     * @since  3.1.0    Retain the newest suffix (MySQL 1-based SUBSTRING)
     * @since  2.0.0    Add $version, exception
     * @since  1.0.0
     *
     * @param  int      $version
     * @param  bool     $testing
     *
     * @throws  \RuntimeException
     *
     * @return string
     */
    protected static function trim_sql(int $version, bool $testing = false): string
    {
        global $wpdb;

        switch ($version) {
            case 4:
                $key = WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4;
                $len = 16;
                break;
            case 6:
                $key = WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6;
                $len = 24;
                break;
            default:
                throw new \RuntimeException('Invalid version.');
        }
        $maxLen = self::MAX_EVENTS * $len;

        if (is_multisite() || $testing) {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $sql = <<<'SQL'
UPDATE %i
   SET meta_value = SUBSTRING(meta_value FROM (LENGTH(meta_value) - %d) + 1 FOR %d)
 WHERE meta_key = %s
   AND LENGTH(meta_value) > %d
   AND site_id = %d;
SQL;
            $prepared = $wpdb->prepare(
                // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
                $sql,
                $wpdb->sitemeta,
                $maxLen,
                $maxLen,
                $key,
                $maxLen,
                get_current_network_id()
            );
        } else {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $sql = <<<'SQL'
UPDATE %i
   SET option_value = SUBSTRING(option_value FROM (LENGTH(option_value) - %d) + 1 FOR %d)
 WHERE option_name = %s
   AND LENGTH(option_value) > %d;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
            $prepared = $wpdb->prepare($sql, $wpdb->options, $maxLen, $maxLen, $key, $maxLen);
        }

        if (!is_string($prepared)) {
            throw new \RuntimeException('Failed to prepare trim SQL.');
        }

        return $prepared;
    }

    /**
     * Write event to the database
     *
     * @since  3.1.0    Roll back on trim query error; invalidate option cache
     * @since  2.0.0    Add $version
     * @since  1.0.0
     *
     * @param  string   $event  Encoded event
     *
     * @throws  \RuntimeException
     *
     * @return bool
     */
    protected static function write_db(string $event, int $version): bool
    {
        global $wpdb;

        $write_sql = self::write_sql($event, $version);
        $trim_sql = self::trim_sql($version);
        $key = self::queueKey($version);

        if (false === $wpdb->query('START TRANSACTION;')) {
            // TODO: major problem!
            error_log('Cannot start transaction'); // @codeCoverageIgnore

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $write_sql returned from write_sql()/prepare().
        } elseif (1 == $wpdb->query($write_sql)) { // @phpstan-ignore equal.notAllowed (Must be ==)
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $trim_sql returned from trim_sql()/prepare().
            $trimmed = $wpdb->query($trim_sql); // 0 rows matched is fine; false is an error
            if (false === $trimmed) {
                $wpdb->query('ROLLBACK;');
                return false;
            }

            if (1 == $wpdb->query('COMMIT;')) { // @phpstan-ignore equal.notAllowed (Must be ==)
                self::invalidateQueueCache($key);
                return true;
            }

        } else {
            $wpdb->query('ROLLBACK;');
        }

        return false;
    }
}
