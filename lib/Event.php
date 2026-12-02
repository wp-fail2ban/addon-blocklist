<?php declare(strict_types=1);
/**
 * Event class
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

use WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined( 'ABSPATH' ) or exit; // @codeCoverageIgnore


/**
 * Event
 *
 * @since 1.0.0
 */
abstract class Event {

	use LastErrorTrait;

	const MAX_EVENTS = 16384;

	/**
	 * Save Event
	 *
	 * @since  3.0.0    Use parent port
	 * @since  2.0.0    Refactor for IPv6
	 * @since  1.0.0
	 *
	 * @param  int $id     Event ID.
	 * @throws void
	 * @return bool
	 */
	public static function save( int $id ): bool {
		$t = time();

		$port = Port::tryGet();
		if ( null === $port ) {
			self::set_last_error( 'Parent port not installed' );
			return false;
		}

		if ( null === ( $ip = $port->remoteAddr() ) ) {
			self::set_last_error( 'Failed to get remote address' );

		} elseif ( null === ( $ver = $ip->getVersion() ) ) {
			self::set_last_error( 'Failed to get remote address version' ); // @codeCoverageIgnore

		} elseif ( null === ( $enc = Encoder::getInstance()->encode46( $t, (string) $ip, $id ) ) ) {
			self::set_last_error( 'Failed to encode event' ); // @codeCoverageIgnore

		} else {
			try {
				return self::write_db( $enc, $ver );
			} catch ( \RuntimeException $e ) {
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
	 * @param  string $event
	 * @param  int    $version
	 * @param  bool   $testing
	 *
	 * @throws \RuntimeException
	 *
	 * @return string
	 */
	protected static function write_sql( string $event, int $version, bool $testing = false ): string {
		global $wpdb;

		switch ( $version ) {
			case 4:
				$key = WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4;
				break;
			case 6:
				$key = WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6;
				break;
			default:
				throw new \RuntimeException( 'Invalid version.' );
		}

		if ( is_multisite() || $testing ) {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
			$sql = <<<'SQL'
UPDATE %i
   SET meta_value = CONCAT(meta_value, %s)
 WHERE meta_key = %s
   AND site_id = %d;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
			$prepared = $wpdb->prepare( $sql, $wpdb->sitemeta, $event, $key, get_current_network_id() );
		} else {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
			$sql = <<<'SQL'
UPDATE %i
   SET option_value = CONCAT(option_value, %s)
 WHERE option_name = %s;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
			$prepared = $wpdb->prepare( $sql, $wpdb->options, $event, $key );
		}

		if ( ! is_string( $prepared ) ) {
			throw new \RuntimeException( 'Failed to prepare write SQL.' );
		}

		return $prepared;
	}

	/**
	 * SQL to trim events
	 *
	 * In case something goes wrong with the backend, this ensures we don't fill the row.
	 *
	 * @since  2.0.0    Add $version, exception
	 * @since  1.0.0
	 *
	 * @param  int  $version
	 * @param  bool $testing
	 *
	 * @throws  \RuntimeException
	 *
	 * @return string
	 */
	protected static function trim_sql( int $version, bool $testing = false ): string {
		global $wpdb;

		switch ( $version ) {
			case 4:
				$key = WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4;
				$len = 16;
				break;
			case 6:
				$key = WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6;
				$len = 24;
				break;
			default:
				throw new \RuntimeException( 'Invalid version.' );
		}
		$maxLen = self::MAX_EVENTS * $len;

		if ( is_multisite() || $testing ) {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
			$sql      = <<<'SQL'
UPDATE %i
   SET meta_value = SUBSTRING(meta_value FROM %d FOR %d)
 WHERE meta_key = %s
   AND LENGTH(meta_value) >= %d
   AND site_id = %d;
SQL;
			$prepared = $wpdb->prepare(
                // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
				$sql,
				$wpdb->sitemeta,
				$len,
				$maxLen - $len,
				$key,
				$maxLen,
				get_current_network_id()
			);
		} else {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
			$sql = <<<'SQL'
UPDATE %i
   SET option_value = SUBSTRING(option_value FROM %d FOR %d)
 WHERE option_name = %s
   AND LENGTH(option_value) >= %d;
SQL;
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $sql is the nowdoc format string above.
			$prepared = $wpdb->prepare( $sql, $wpdb->options, $len, $maxLen - $len, $key, $maxLen );
		}

		if ( ! is_string( $prepared ) ) {
			throw new \RuntimeException( 'Failed to prepare trim SQL.' );
		}

		return $prepared;
	}

	/**
	 * Write event to the database
	 *
	 * @since  2.0.0    Add $version
	 * @since  1.0.0
	 *
	 * @param  string $event  Encoded event
	 *
	 * @throws  \RuntimeException
	 *
	 * @return bool
	 */
	protected static function write_db( string $event, int $version ): bool {
		global $wpdb;

		$write_sql = self::write_sql( $event, $version );
		$trim_sql  = self::trim_sql( $version );

		if ( false === $wpdb->query( 'START TRANSACTION;' ) ) {
			// TODO: major problem!
			error_log( 'Cannot start transaction' ); // @codeCoverageIgnore

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $write_sql returned from write_sql()/prepare().
		} elseif ( 1 == $wpdb->query( $write_sql ) ) { // @phpstan-ignore equal.notAllowed (Must be ==)
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $trim_sql returned from trim_sql()/prepare().
			$wpdb->query( $trim_sql ); // usually does nothing

			return ( 1 == $wpdb->query( 'COMMIT;' ) ); // @phpstan-ignore equal.notAllowed (Must be ==)

		} else {
			$wpdb->query( 'ROLLBACK;' );
		}

		return false;
	}
}
