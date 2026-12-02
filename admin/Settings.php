<?php declare(strict_types=1);
/**
 * Admin
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */
namespace WP_fail2ban\Addon\Blocklist\admin;

use WP_fail2ban\Addon\Blocklist\lib\SingletonTrait;
use WP_fail2ban\Addon\Blocklist\wpf2b\Port;
use function WP_fail2ban\Addon\Blocklist\Freemius\wpf2b_addon_blocklist_fs_is_ready;

defined( 'ABSPATH' ) or exit;


class Settings {

	use SingletonTrait;

	protected function initialize(): void {
		if ( wpf2b_addon_blocklist_fs_is_ready() ) {
			add_filter( 'wp_fail2ban_init_tabs', array( $this, 'init_tabs' ) );

			$port = Port::tryGet();
			if ( null !== $port ) {
				add_filter( $port->settingsTabsFilter(), array( $this, 'settings' ), 100 );
			}
		}
	}

	/**
	 * Init tabs
	 *
	 * @since  1.0.0
	 *
	 * @param  bool $init
	 * @throws void
	 * @return bool
	 */
	public function init_tabs( bool $init ): bool {
		$port = Port::tryGet();
		if ( null !== $port ) {
			$port->createSettingsTab();
		}

		return $init;
	}

	/**
	 * Hook: settings tabs - for WordPress
	 *
	 * @since  1.0.0
	 *
	 * @param  list<string> $tabs   Array of tab slugs
	 * @return list<string>    Possibly modified array of tab slugs
	 */
	public function settings( array $tabs ): array {
		$tabs[] = 'addon-blocklist-settings';

		return $tabs;
	}
}
