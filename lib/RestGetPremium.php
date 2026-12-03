<?php declare(strict_types=1);
/**
 * REST GET Premium
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

use WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Handle REST GET for Premium version.
 *
 * Abuse of a Trait to work around the lack of partial classes in PHP.
 *
 * @since  2.0.0
 * 
 * @phpstan-import-type PremiumSqlRowType from \WP_fail2ban\Addon\Blocklist\Types\lib\RestRoute
 */
trait RestGetPremium
{
    /**
     * Get interesting events
     *
     * @since  3.0.0
     *
     * @throws void
     * @return list<int>
     */
    public function getEvents(): array
    {
        $port = Port::tryGet();

        return null === $port ? [] : $port->getInterestingEvents();
    }

    /**
     * Handle GET requests for WPf2b Premium
     *
     * @since  3.1.0    Return bool; full page advances only to the last returned ID
     * @since  2.0.0    Add inet6
     * @since  1.0.0
     *
     * @param  \WP_REST_Request $request
     * @param  int                  &$last_id
     * @param  string               &$inet4
     * @param  string               &$inet6
     * @param  int                  &$cur_time
     *
     * @throws void
     *
     * @return bool  False when the batch query fails (caller must not advance stats)
     */
    protected function handleGetPremium(\WP_REST_Request $request, int &$last_id, string &$inet4, string &$inet6, int &$cur_time): bool
    {
        global $wpdb;

        $sql = $this->handleGetPremium_SQL($last_id);
        if (null === $sql) {
            return true;
        }

        $incoming = $last_id;

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql returned from handleGetPremium_SQL()/prepare().
        $rows = $wpdb->get_results($sql);
        if (!is_array($rows)) {
            return false;
        }

        /** @var list<PremiumSqlRowType> $rows */
        $count = count($rows);
        if (0 < $count) {
            $inet4 = $this->encodeRows($this->filterRows4($rows));
            $inet6 = $this->encodeRows($this->filterRows6($rows));
        }

        $fullPage = (0 < $incoming) && (Event::MAX_EVENTS === $count);
        if ($fullPage) {
            $last_id = $this->maxRowId($rows);
        }

        $maxSql = $wpdb->prepare(
            'SELECT MAX(ID) AS last_id, UNIX_TIMESTAMP() AS cur_time FROM %i',
            $wpdb->base_prefix.'fail2ban_log'
        );
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $maxSql returned from prepare() above.
        if (is_string($maxSql) && is_object($row = $wpdb->get_row($maxSql))) {
            $cur_time = intval($row->cur_time ?? 0);
            if (!$fullPage) {
                $maxId = intval($row->last_id ?? 0);
                if (0 < $maxId) {
                    $last_id = $maxId;
                } elseif (0 < $count) {
                    $last_id = $this->maxRowId($rows);
                }
                // else keep $incoming (null MAX must not reset a positive cursor)
            }
        } elseif (!$fullPage && 0 < $count) {
            $last_id = $this->maxRowId($rows);
        }

        return true;
    }

    /**
     * Highest ID among a Premium batch.
     *
     * @since  3.1.0
     *
     * @param  list<PremiumSqlRowType> $rows
     * @throws void
     * @return int
     */
    protected function maxRowId(array $rows): int
    {
        $max = 0;
        foreach ($rows as $row) {
            $id = intval($row->ID ?? $row->id ?? 0);
            if ($id > $max) {
                $max = $id;
            }
        }

        return $max;
    }

    /**
     *
     * @since  3.0.0    Drop old `addr` column
     * @since  2.0.0    Add inet6
     * @since  1.0.0
     *
     * @param  int      $last_id
     *
     * @throws void
     *
     * @return string|null  Null when there are no interesting events to query
     */
    protected function handleGetPremium_SQL(int $last_id): ?string
    {
        global $wpdb;

        $events = $this->getEvents();
        if ([] === $events) {
            return null;
        }

        $table = $wpdb->base_prefix.'fail2ban_log';
        $in = implode(',', array_map(static fn (): string => '%d', $events));
        $limit = Event::MAX_EVENTS;

        if (0 === $last_id) {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $format = sprintf(
                <<<'SQL'
SELECT ID,
       UNIX_TIMESTAMP(dt) AS ut,
       event,
       INET6_NTOA(ipv6) AS addr
  FROM %%i
 WHERE event IN (%s) AND 1=1
 ORDER BY ID DESC
 LIMIT %d;
SQL
                ,
                $in,
                $limit
            );
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- $format is the nowdoc format string above.
            $prepared = $wpdb->prepare($format, $table, ...$events);
        } else {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $format = sprintf(
                <<<'SQL'
SELECT ID,
       UNIX_TIMESTAMP(dt) AS ut,
       event,
       INET6_NTOA(ipv6) AS addr
  FROM %%i
 WHERE event IN (%s) AND ID > %%d
 ORDER BY ID ASC
 LIMIT %d;
SQL
                ,
                $in,
                $limit
            );
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- $format is the nowdoc format string above.
            $prepared = $wpdb->prepare($format, $table, ...[...$events, $last_id]);
        }

        return is_string($prepared) ? $prepared : null;
    }

    /**
     * Encode IPv4 events to wire format
     *
     * @since  2.0.0
     *
     * @param  list<PremiumSqlRowType>    $rows
     * @return list<PremiumSqlRowType>
     */
    protected function filterRows4(array $rows): array
    {
        return array_values(array_filter($rows, function ($row) {
            return (!is_null($row->addr) && false !== strpos($row->addr, '.'));
        }));
    }

    /**
     * Encode IPv6 events to wire format
     *
     * @since  2.0.0
     *
     * @param  list<PremiumSqlRowType>    $rows
     * @return list<PremiumSqlRowType>
     */
    protected function filterRows6(array $rows): array
    {
        return array_values(array_filter($rows, function ($row) {
            return (!is_null($row->addr) && false !== strpos($row->addr, ':'));
        }));
    }

    /**
     * Encode events to wire format
     *
     * @since  2.0.0    Handle both IPv4 and IPv6
     * @since  1.0.0
     *
     * @param  list<PremiumSqlRowType>    $rows
     *
     * @throws void
     *
     * @return string
     */
    protected function encodeRows(array $rows): string
    {
        $encoded = '';
        foreach ($rows as $row) {
            if (!is_string($row->addr)) {
                continue;
            }

            $encoded .= Encoder::getInstance()->encode46(intval($row->ut), $row->addr, intval($row->event)) ?? '';
        }

        return $encoded;
    }
}
