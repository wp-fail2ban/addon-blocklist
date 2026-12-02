<?php declare(strict_types=1);
/**
 * Init
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */

namespace WP_fail2ban\Addon\Blocklist;

use WP_fail2ban\Addon\Blocklist\lib\EventIds;
use WP_fail2ban\Addon\Blocklist\lib\SingletonTrait;
use WP_fail2ban\Addon\Blocklist\lib\SiteHealth;
use WP_fail2ban\Addon\Blocklist\lib\actions\WordPress as WordPressActions;
use WP_fail2ban\Addon\Blocklist\wpf2b\Port;
use WP_fail2ban\Addon\Blocklist\wpf2b\Subscription;

defined( 'ABSPATH' ) or exit; // @codeCoverageIgnore


/**
 * Shared addon lifecycle. Parent-specific hooks come from the installed Port.
 *
 * @since  3.0.0
 */
class Init implements InitInterface {

	use SingletonTrait;

	/**
	 * Hook: plugins_loaded
	 *
	 * Run earlier than the standard hook.
	 *
	 * @since  1.0.0
	 *
	 * @throws \RuntimeException
	 * @return void
	 */
	public function plugins_loaded__early(): void {
		global $wpf2b_addon_blocklist_fs;

        // phpcs:disable Generic.Functions.FunctionCallArgumentSpacing
		if ( is_multisite() && ! is_main_site() ) {
			add_action( 'rest_api_init',  array( WordPressActions::class, 'rest_api_init_teapot' ) );

		} else {
			$freemius_ready = $wpf2b_addon_blocklist_fs->can_use_premium_code()
				|| ( $wpf2b_addon_blocklist_fs->is_registered() && $wpf2b_addon_blocklist_fs->is_tracking_allowed() );
			/**
			 * Whether Freemius is far enough along for the add-on to boot.
			 *
			 * Playground smoke sets this true without a live Freemius account.
			 *
			 * @param bool     $freemius_ready
			 * @param \Freemius $fs
			 */
			$freemius_ready = (bool) apply_filters(
				'WP_fail2ban.addon.blocklist:freemius_ready',
				$freemius_ready,
				$wpf2b_addon_blocklist_fs
			);

			if ( $freemius_ready ) {
				$this->plugins_loaded__early__hooks();

				add_action( 'plugins_loaded', array( $this, 'plugins_loaded' ) );
				add_action( 'init',           array( $this, 'init' ) );
			}
		}
        // phpcs:enable
	}

	/**
	 * @since  3.0.0
	 *
	 * @throws \RuntimeException
	 * @return void
	 */
	protected function plugins_loaded__early__hooks(): void {
		$port = Port::get();

		add_filter( $port->configLoadFilter(), array( self::class, 'loader' ) );
		add_filter( $port->wafTrustedCallersFilter(), array( self::class, 'update_option_callers' ) );
		add_filter( $port->wafProtectedOptionsFilter(), array( self::class, 'update_option_options' ) );
	}

	/**
	 * Hook: plugins_loaded
	 *
	 * @since  1.0.0
	 *
	 * @throws \RuntimeException
	 * @return void
	 */
	public function plugins_loaded(): void {
		$port         = Port::get();
		$parentVer    = EventIds::parentVersion();
		$skipRecorded = $port->canUsePremiumCode();

		foreach ( $port->subscriptions() as $subscription ) {
			if ( ! self::shouldRegister( $subscription, $parentVer, $skipRecorded ) ) {
				continue;
			}

			if ( 'filter' === $subscription->type ) {
				add_filter(
					$subscription->hook,
					$subscription->callback,
					$subscription->priority,
					$subscription->acceptedArgs
				);
			} else {
				add_action(
					$subscription->hook,
					$subscription->callback,
					$subscription->priority,
					$subscription->acceptedArgs
				);
			}
		}
	}

	/**
	 * Whether a catalogue entry applies to the running parent.
	 *
	 * @since  3.0.0
	 */
	public static function shouldRegister(
		Subscription $subscription,
		string $parentVersion,
		bool $parentAlreadyRecords
	): bool {
		if ( version_compare( $parentVersion, $subscription->since, '<' ) ) {
			return false;
		}
		if ( $subscription->skipWhenParentRecords && $parentAlreadyRecords ) {
			return false;
		}

		return true;
	}

	/**
	 * Hook: init
	 *
	 * @since  1.0.0
	 *
	 * @return void
	 */
	public function init(): void {
		add_action( 'rest_api_init', array( WordPressActions::class, 'rest_api_init' ) );

		/**
		 * @since  3.0.0    Relocate
		 * @since  2.1.0    Add our tests to Site Health
		 */
		add_filter( 'site_status_tests', array( SiteHealth::class, 'get_tests' ) );

		if ( is_admin() ) {
			admin\Admin::getInstance();
		}
	}

	/**
	 * Merge blocklist defines into the parent Config loader.
	 *
	 * @since  1.0.0
	 *
	 * @param  array<string, array<string, mixed>> $config
	 * @throws void
	 * @return array<string, array<string, mixed>>
	 */
	public static function loader( array $config ): array {
		$port = Port::tryGet();
		if ( null === $port ) {
			return $config;
		}

		return array_merge(
			$config,
			array(
				'WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS'  => array(
					'validate' => $port->validateIpsCallback(),
					'unset'    => false,
					'field'    => array(
						'addon',
						'blocklist',
						'ignore-ips',
					),
				),
				'WP_FAIL2BAN_ADDON_BLOCKLIST_LOG'         => array(
					'validate' => 'intval',
					'unset'    => false,
					'default'  => $port->facilityLogUser(),
					'field'    => array(
						'addon',
						'blocklist',
						'facility',
					),
				),
				'WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL' => array(
					'validate' => 'boolval',
					'unset'    => true,
					'default'  => false,
					'field'    => array(
						'addon',
						'blocklist',
						'shared-jail',
					),
				),
			)
		);
	}

	/**
	 * Add Blocklist callers to trusted list
	 *
	 * @since  2.2.2
	 *
	 * @param  array<callable-string> $callers
	 * @return array<callable-string>
	 */
	public static function update_option_callers( array $callers ): array {
		return array_merge(
			$callers,
			array(
				lib\RestRoute::class . '::update_stats',
			)
		);
	}

	/**
	 * Add Blocklist options to protected list
	 *
	 * @since  2.2.2
	 *
	 * @param  list<string> $options
	 * @return list<string>
	 */
	public static function update_option_options( array $options ): array {
		return array_merge(
			$options,
			array(
				WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4,
				WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6,
				WP_FAIL2BAN_ADDON_BLOCKLIST_STATS,
			)
		);
	}
}
