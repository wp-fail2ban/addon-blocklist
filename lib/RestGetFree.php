<?php declare(strict_types=1);
/**
 * REST GET Free
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Handle REST Get for Free version.
 *
 * Abuse of a Trait to work around the lack of partial classes in PHP.
 *
 * @since  2.0.0
 */
trait RestGetFree
{
    /**
     * Get SQL for reading events (Free version)
     *
     * @since  2.0.0    Add $meta_key
     * @since  1.0.0
     *
     * @param  string   $meta_key           meta_key
     * @param  bool     $forceMultisite     Force multisite
     * @throws \RuntimeException  When $wpdb->prepare() fails
     * @return string
     */
    protected function getReadEventsSQL(string $meta_key, bool $forceMultisite = false): string
    {
        global $wpdb;

        if (is_multisite() || $forceMultisite) {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $sql = <<<'SQL'
SELECT meta_value AS value
  FROM %i
 WHERE meta_key = %s
   AND site_id = %d;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
            $prepared = $wpdb->prepare($sql, $wpdb->sitemeta, $meta_key, get_current_network_id());
        } else {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $sql = <<<'SQL'
SELECT option_value AS value
  FROM %i
 WHERE option_name = %s;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
            $prepared = $wpdb->prepare($sql, $wpdb->options, $meta_key);
        }

        if (!is_string($prepared)) {
            throw new \RuntimeException('Failed to prepare read-events SQL.');
        }

        return $prepared;
    }

    /**
     * SQL to clear a Free queue blob after it has been read for BNS.
     *
     * @since  3.1.0
     *
     * @param  string   $meta_key
     * @param  bool     $forceMultisite
     * @throws \RuntimeException  When $wpdb->prepare() fails
     * @return string
     */
    protected function getClearEventsSQL(string $meta_key, bool $forceMultisite = false): string
    {
        global $wpdb;

        if (is_multisite() || $forceMultisite) {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $sql = <<<'SQL'
UPDATE %i
   SET meta_value = ''
 WHERE meta_key = %s
   AND site_id = %d;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
            $prepared = $wpdb->prepare($sql, $wpdb->sitemeta, $meta_key, get_current_network_id());
        } else {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $sql = <<<'SQL'
UPDATE %i
   SET option_value = ''
 WHERE option_name = %s;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
            $prepared = $wpdb->prepare($sql, $wpdb->options, $meta_key);
        }

        if (!is_string($prepared)) {
            throw new \RuntimeException('Failed to prepare clear-events SQL.');
        }

        return $prepared;
    }

    /**
     * Read one Free queue family and clear it in the open transaction.
     *
     * A concurrent append after the read is cleared with the batch. Bytes are
     * only returned to the caller after COMMIT succeeds.
     *
     * @since  3.1.0    Clear via SQL; leave the blob queued when clear fails
     * @since  2.0.0
     *
     * @param  \WP_REST_Request $request
     * @param  string           $key
     * @throws \RuntimeException  When event SQL cannot be prepared or clear fails
     * @return string
     */
    protected function handleGetFreeIPvX(\WP_REST_Request $request, string $key): string
    {
        global $wpdb;

        $sql = self::getReadEventsSQL($key);

        /**
         * Bail if the query fails
         */
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql returned from getReadEventsSQL()/prepare().
        if (null === ($row = $wpdb->get_row($sql))) {
            add_site_option($key, '');
            return '';

        } else {
            $results = is_string($row->value) ? $row->value : '';

            /**
             * Keep the queue only for local blocklist development.
             * Requires WP_FAIL2BAN_ADDON_BLOCKLIST_DEBUG; the service never sends devel.
             */
            if (Debugger::is_debug() && !is_null($request->get_param('devel'))) {
                // noop

            } else {
                $clearSql = self::getClearEventsSQL($key);
                // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $clearSql returned from getClearEventsSQL()/prepare().
                if (false === $wpdb->query($clearSql)) {
                    throw new \RuntimeException('Failed to clear events.');
                }
            }

            return $results;
        }
    }

    /**
     * Handle GET requests for WPf2b Free
     *
     * @since  3.1.0    Assign response bytes only after a successful clear/commit
     * @since  2.0.0    Add $inet6
     * @since  1.0.0
     *
     * @param  \WP_REST_Request $request
     * @param  int                  &$last_id
     * @param  string               &$inet4
     * @param  string               &$inet6
     * @param  int                  &$cur_time
     * @throws void
     * @return bool
     *
     * @codeCoverageIgnore
     */
    protected function handleGetFree(\WP_REST_Request $request, int &$last_id, string &$inet4, string &$inet6, int &$cur_time): bool
    {
        global $wpdb;

        if (false === $wpdb->query('START TRANSACTION;')) {
            error_log(WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG.': Failed to start transaction');
            return false;
        }

        try {
            $ip4 = $this->handleGetFreeIPvX($request, WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4);
            $ip6 = $this->handleGetFreeIPvX($request, WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6);
        } catch (\RuntimeException $e) {
            error_log(WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG.': '.$e->getMessage());
            $wpdb->query('ROLLBACK;');
            return false;
        }

        if (false === $wpdb->query('COMMIT;')) {
            $wpdb->query('ROLLBACK;');
            error_log(WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG.': Failed to commit Free queue drain');
            return false;
        }

        Event::invalidateQueueCache(WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4);
        Event::invalidateQueueCache(WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6);

        $inet4 = $ip4;
        $inet6 = $ip6;

        return true;
    }
}
