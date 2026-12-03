<?php declare(strict_types=1);
/**
 * Blocklist activity status (poll document + queue counts)
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore

/**
 * @phpstan-import-type BlockListStatsType from \WP_fail2ban\Addon\Blocklist\Types\BlockListStats
 * @phpstan-import-type BlocklistStatusDocument from \WP_fail2ban\Addon\Blocklist\Types\BlocklistStatus
 * @phpstan-import-type BlocklistQueueCounts from \WP_fail2ban\Addon\Blocklist\Types\BlocklistStatus
 * @phpstan-import-type BlocklistSyncStats from \WP_fail2ban\Addon\Blocklist\Types\BlocklistStatus
 */
class BlocklistStatus
{
    /**
     * Build the Blocklist activity document for GET wp-fail2ban/v1/blocklist/status.
     *
     * This endpoint exists so the Blocklist Network Service (and local Site Health)
     * can see that Blocklist is working. It is not a way to inspect the site.
     *
     * Only fields that describe Blocklist behaviour may be added. Never include:
     * - WordPress, PHP, server, or parent-plugin versions
     * - site URL, admin email, users, roles, plugins, or themes
     * - Freemius identity, plan, license, public key, or secret
     * - ignored addresses, queued address bytes, or event rows
     * - fail2ban paths, jail files, or other host configuration
     *
     * The handler must not call update_stats(), must not read event queue payloads,
     * and must not write a "last status poll" of its own.
     *
     * @since  3.0.0
     *
     * @throws void
     * @return BlocklistStatusDocument
     */
    public static function document(): array
    {
        /** @var BlockListStatsType $stats */
        $stats = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, WP_FAIL2BAN_ADDON_BLOCKLIST_STATS_DEFAULT);

        return [
            'version'   => WP_FAIL2BAN_ADDON_BLOCKLIST_VER,
            'edition'   => self::edition(),
            'queue'     => self::queueCounts($stats),
            'events'    => self::syncStats($stats, 'GET'),
            'addresses' => self::syncStats($stats, 'POST'),
        ];
    }

    /**
     * Whether the response body matches the documented status document.
     *
     * @since  3.0.0
     *
     * @param  mixed $body Decoded JSON
     * @return bool
     */
    public static function isDocument($body): bool
    {
        if (!is_array($body)) {
            return false;
        }

        foreach (['version', 'edition', 'queue', 'events', 'addresses'] as $key) {
            if (!array_key_exists($key, $body)) {
                return false;
            }
        }

        if (!is_string($body['version']) || !is_string($body['edition'])) {
            return false;
        }

        if (!is_array($body['queue']) ||
            !array_key_exists('inet4', $body['queue']) ||
            !array_key_exists('inet6', $body['queue']))
        {
            return false;
        }

        return is_array($body['events']) && is_array($body['addresses']);
    }

    /**
     * Counts of events waiting to be collected.
     *
     * @since  3.0.0
     *
     * @param  BlockListStatsType $stats
     * @throws void
     * @return BlocklistQueueCounts
     */
    public static function queueCounts(array $stats): array
    {
        $inet4 = $inet6 = 0;

        $port = \WP_fail2ban\Addon\Blocklist\wpf2b\Port::tryGet();
        if (null !== $port) {
            if ($port->canUsePremiumCode()) {
                self::queueCountsPremium($stats, $inet4, $inet6);
            } else {
                self::queueCountsFree($inet4, $inet6);
            }
        }

        return [
            'inet4' => $inet4,
            'inet6' => $inet6,
        ];
    }

    /**
     * @since  3.0.0
     *
     * @throws void
     * @return string
     */
    protected static function edition(): string
    {
        $port = \WP_fail2ban\Addon\Blocklist\wpf2b\Port::tryGet();
        if (null === $port) {
            return 'unknown';
        }

        return $port->canUsePremiumCode() ? 'premium' : 'free';
    }

    /**
     * Sync counters for one direction (GET = events, POST = addresses).
     *
     * @since  3.0.0
     *
     * @param  BlockListStatsType $stats
     * @param  string             $method GET|POST
     * @return BlocklistSyncStats
     */
    protected static function syncStats(array $stats, string $method): array
    {
        $last  = $stats['last'][$method] ?? null;
        $total = $stats['total'][$method] ?? null;

        return [
            'last' => [
                'time'    => is_array($last) ? $last['time'] : null,
                'id'      => is_array($last) ? intval($last['id'] ?? 0) : 0,
                'entries' => is_array($last) ? intval($last['entries'] ?? ($last['count'] ?? 0)) : 0,
            ],
            'total' => [
                'requests' => is_array($total) ? intval($total['requests'] ?? 0) : 0,
                'entries'  => is_array($total) ? intval($total['entries'] ?? 0) : 0,
            ],
        ];
    }

    /**
     * @since  3.0.0
     *
     * @param  int &$inet4
     * @param  int &$inet6
     * @return void
     */
    protected static function queueCountsFree(int &$inet4, int &$inet6): void
    {
        $inet4 = (is_string($ips = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4, '')))
            ? (0 === ($len = strlen($ips)) % 16)
                ? (int) ($len / 16)
                : 0
            : 0;

        $inet6 = (is_string($ips = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6, '')))
            ? (0 === ($len = strlen($ips)) % 24)
                ? (int) ($len / 24)
                : 0
            : 0;
    }

    /**
     * @since  3.0.0
     *
     * @param  BlockListStatsType $stats
     * @param  int                &$inet4
     * @param  int                &$inet6
     * @throws void
     * @return void
     */
    protected static function queueCountsPremium(array $stats, int &$inet4, int &$inet6): void
    {
        global $wpdb;

        $events = RestRoute::getInstance()->getEvents();
        if ([] === $events) {
            return;
        }

        $lastId = intval($stats['last']['GET']['id'] ?? 0);
        $table = $wpdb->base_prefix.'fail2ban_log';
        $in = implode(',', array_map(static fn (): string => '%d', $events));

        // IPv6 is always 16 bytes, but for whatever reason IPv4 varies.
        // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
        $format4 = sprintf(
            <<<'SQL'
SELECT COUNT(ipv6)
  FROM %%i
 WHERE 16 > LENGTH(ipv6)
   AND event IN (%s)
   AND ID > %%d;
SQL
            ,
            $in
        );
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $format4 is the nowdoc format string above.
        $sql4 = $wpdb->prepare($format4, $table, ...[...$events, $lastId]);
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql4 returned from prepare() above.
        $inet4 = is_string($sql4) ? intval($wpdb->get_var($sql4)) : 0;

        // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
        $format6 = sprintf(
            <<<'SQL'
SELECT COUNT(ipv6)
  FROM %%i
 WHERE 16 = LENGTH(ipv6)
   AND event IN (%s)
   AND ID > %%d;
SQL
            ,
            $in
        );
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $format6 is the nowdoc format string above.
        $sql6 = $wpdb->prepare($format6, $table, ...[...$events, $lastId]);
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql6 returned from prepare() above.
        $inet6 = is_string($sql6) ? intval($wpdb->get_var($sql6)) : 0;
    }
}
