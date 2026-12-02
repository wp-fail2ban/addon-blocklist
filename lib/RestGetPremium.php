<?php declare(strict_types=1);
/**
 * REST GET Premium
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

use WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined( 'ABSPATH' ) or exit; // @codeCoverageIgnore


/**
 * Handle REST GET for Premium version.
 *
 * Abuse of a Trait to work around the lack of partial classes in PHP.
 *
 * @since  2.0.0
 *
 * @phpstan-import-type PremiumSqlRowType from \WP_fail2ban\Addon\Blocklist\Types\lib\RestRoute
 */
trait RestGetPremium {

	/**
	 * Get interesting events
	 *
	 * @since  3.0.0
	 *
	 * @throws void
	 * @return list<int>
	 */
	public function getEvents(): array {
		$port = Port::tryGet();

		return null === $port ? array() : $port->getInterestingEvents();
	}

	/**
	 * Handle GET requests for WPf2b Premium
	 *
	 * @since  2.0.0    Add inet6
	 * @since  1.0.0
	 *
	 * @param  \WP_REST_Request $request
	 * @param  int              &$last_id
	 * @param  string           &$inet4
	 * @param  string           &$inet6
	 * @param  int              &$cur_time
	 *
	 * @throws void
	 *
	 * @return void
	 */
	protected function handleGetPremium( \WP_REST_Request $request, int &$last_id, string &$inet4, string &$inet6, int &$cur_time ): void {
		global $wpdb;

		$sql = $this->handleGetPremium_SQL( $last_id );
		if ( null === $sql ) {
			return;
		}

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql returned from handleGetPremium_SQL()/prepare().
		if ( is_array( $rows = $wpdb->get_results( $sql ) ) ) {
			/** @var list<PremiumSqlRowType> $rows */
			if ( 0 < count( $rows ) ) {
				$inet4 = $this->encodeRows( $this->filterRows4( $rows ) );
				$inet6 = $this->encodeRows( $this->filterRows6( $rows ) );
			}

			$maxSql = $wpdb->prepare(
				'SELECT MAX(ID) AS last_id, UNIX_TIMESTAMP() AS cur_time FROM %i',
				$wpdb->base_prefix . 'fail2ban_log'
			);
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $maxSql returned from prepare() above.
			if ( is_string( $maxSql ) && is_object( $row = $wpdb->get_row( $maxSql ) ) ) {
				$last_id  = intval( $row->last_id ?? 0 );
				$cur_time = intval( $row->cur_time ?? 0 );
			}
		}
	}

	/**
	 *
	 * @since  3.0.0    Drop old `addr` column
	 * @since  2.0.0    Add inet6
	 * @since  1.0.0
	 *
	 * @param  int $last_id
	 *
	 * @throws void
	 *
	 * @return string|null  Null when there are no interesting events to query
	 */
	protected function handleGetPremium_SQL( int $last_id ): ?string {
		global $wpdb;

		$events = $this->getEvents();
		if ( array() === $events ) {
			return null;
		}

		$table = $wpdb->base_prefix . 'fail2ban_log';
		$in    = implode( ',', array_map( static fn (): string => '%d', $events ) );

		if ( 0 === $last_id ) {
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
 LIMIT 16384;
SQL
				,
				$in
			);
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- $format is the nowdoc format string above.
			$prepared = $wpdb->prepare( $format, $table, ...$events );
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
 LIMIT 16384;
SQL
				,
				$in
			);
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- $format is the nowdoc format string above.
			$prepared = $wpdb->prepare( $format, $table, ...array( ...$events, $last_id ) );
		}

		return is_string( $prepared ) ? $prepared : null;
	}

	/**
	 * Encode IPv4 events to wire format
	 *
	 * @since  2.0.0
	 *
	 * @param  list<PremiumSqlRowType> $rows
	 * @return list<PremiumSqlRowType>
	 */
	protected function filterRows4( array $rows ): array {
		return array_values(
			array_filter(
				$rows,
				function ( $row ) {
					return ( ! is_null( $row->addr ) && false !== strpos( $row->addr, '.' ) );
				}
			)
		);
	}

	/**
	 * Encode IPv6 events to wire format
	 *
	 * @since  2.0.0
	 *
	 * @param  list<PremiumSqlRowType> $rows
	 * @return list<PremiumSqlRowType>
	 */
	protected function filterRows6( array $rows ): array {
		return array_values(
			array_filter(
				$rows,
				function ( $row ) {
					return ( ! is_null( $row->addr ) && false !== strpos( $row->addr, ':' ) );
				}
			)
		);
	}

	/**
	 * Encode events to wire format
	 *
	 * @since  2.0.0    Handle both IPv4 and IPv6
	 * @since  1.0.0
	 *
	 * @param  list<PremiumSqlRowType> $rows
	 *
	 * @throws void
	 *
	 * @return string
	 */
	protected function encodeRows( array $rows ): string {
		return array_reduce(
			$rows,
			function ( $carry, $row ) {
				return $carry . ( Encoder::getInstance()->encode46( intval( $row->ut ), $row->addr, intval( $row->event ) ) ?? '' );
			},
			''
		);
	}
}
