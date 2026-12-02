<?php declare(strict_types=1);
/**
 * Blocklist QuickStart status card
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b\v6\admin\settings\cards;

use WP_fail2ban\Plugin\admin\settings\cards\StatusCard;

use function WP_fail2ban\Addon\Blocklist\Freemius\wpf2b_addon_blocklist_fs;

defined( 'ABSPATH' ) or exit; // @codeCoverageIgnore

/**
 * Read-only card: checked when the site has opted into Freemius for Blocklist.
 *
 * @since  3.0.0
 */
class BlocklistCard extends StatusCard {

	/**
	 * {@inheritDoc}
	 *
	 * @since  3.0.0
	 */
	public function __construct() {
		parent::__construct(
			__( 'Blocklist', 'wpf2b-addon-blocklist' ),
			__( 'Collaborative preemptive blocklist.', 'wpf2b-addon-blocklist' ),
			'<p>' . __(
				'The Blocklist runs only after this site connects to Freemius. This control reports that choice; it cannot turn the Blocklist on or off.',
				'wpf2b-addon-blocklist'
			) . '</p>',
			'blocklist'
		);

		$this->helpContent = array(
			__(
				'Unlike the core WP fail2ban plugin, the Blocklist requires a Freemius connection so the Blocklist Network Service can identify this site and share a secure secret.',
				'wpf2b-addon-blocklist'
			),
			__(
				'Connect from the Blocklist add-on page under WP fail2ban. The settings tab for Ignore IPs and Advanced options appears only when advanced settings are enabled.',
				'wpf2b-addon-blocklist'
			),
		);
	}

	/**
	 * {@inheritDoc}
	 *
	 * @since  3.0.0
	 */
	public function isChecked(): bool {
		return self::isOptedIn();
	}

	/**
	 * Whether Freemius opt-in (or premium code) allows the Blocklist to run.
	 *
	 * Same Freemius-ready condition Init uses to gate network participation.
	 *
	 * @since  3.0.0
	 * @throws void
	 * @return bool
	 */
	public static function isOptedIn(): bool {
		$fs = wpf2b_addon_blocklist_fs();
		if ( null === $fs ) {
			return false;
		}

		return $fs->can_use_premium_code()
			|| ( $fs->is_registered() && $fs->is_tracking_allowed() );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @since  3.0.0
	 */
	protected function renderLeftBadge(): void {
		echo '<span class="addon">' . esc_html__( 'Add-on', 'wpf2b-addon-blocklist' ) . '</span>';
	}
}
