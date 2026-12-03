<?php declare(strict_types=1);
/**
 * Blocklist QuickStart card
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b\v6\admin\settings\cards;

use WP_fail2ban\Addon\Blocklist\lib\Enablement;
use WP_fail2ban\Plugin\admin\settings\cards\AbstractCard;
use WP_fail2ban\Plugin\lib\QuickStart;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Toggleable Quick Start card backed by the add-on enable option.
 *
 * Freemius opt-in remains a separate gate for whether the add-on can run.
 *
 * @since  3.0.0
 */
class BlocklistCard extends AbstractCard
{
    /**
     * Whether the input name has been retrieved.
     *
     * @since  3.1.0
     *
     * @var bool
     */
    protected bool $gotInputName = false;

    /**
     * {@inheritDoc}
     *
     * @since  3.0.0
     */
    public function __construct()
    {
        parent::__construct(
            __('Blocklist', 'wpf2b-addon-blocklist'),
            __('Block known attackers before they attack.', 'wpf2b-addon-blocklist'),
            '<p>'.__(
                'Uses attack reports from participating WP fail2ban sites to identify and block known hostile IPs. A Freemius connection is required before protection starts.',
                'wpf2b-addon-blocklist'
            ).'</p>',
            'blocklist'
        );

        if (Enablement::parentSwitchExists()) {
            $this->helpContent = [
                __(
                    'This card turns the add-on on or off. When it is off, the add-on registers no Blocklist hooks even after Freemius is connected.',
                    'wpf2b-addon-blocklist'
                ),
                __(
                    'Unlike the core WP fail2ban plugin, Blocklist also requires a Freemius connection so the Blocklist Network Service can identify this site and share a secure secret.',
                    'wpf2b-addon-blocklist'
                ),
                __(
                    'The same control appears on the Blocklist settings tab while advanced settings are enabled. A PHP constant in wp-config.php takes priority over the saved value and locks both controls.',
                    'wpf2b-addon-blocklist'
                ),
            ];
        } else {
            $this->helpContent = [
                __(
                    'Blocklist is on. This version of WP fail2ban locks the Quick Start switch on.',
                    'wpf2b-addon-blocklist'
                ),
                __(
                    'A Freemius connection is still required before protection starts.',
                    'wpf2b-addon-blocklist'
                ),
                __(
                    'Define WP_FAIL2BAN_ADDON_BLOCKLIST_ENABLED as false in wp-config.php to turn Blocklist off.',
                    'wpf2b-addon-blocklist'
                ),
            ];
        }

        $this->checked = Enablement::isEnabled();
        $this->checkboxDisabled = Enablement::isLocked();
    }

    /**
     * Get the tagline for the card.
     *
     * @since  3.1.0
     *
     * @throws void
     * @return string
     */
    public function getTagline(): string
    {
        return (version_compare(WP_FAIL2BAN_VER, '6.3.0', '>=')
            ? __('Block known attackers <em>before</em> they attack.', 'wpf2b-addon-blocklist')
            : parent::getTagline()
        );
    }

    /**
     * {@inheritDoc}
     *
     * @since  3.0.0
     */
    public function isChecked(): bool
    {
        return Enablement::isEnabled();
    }

    /**
     * {@inheritDoc}
     *
     * @since  3.0.0
     */
    public function setChecked(bool $checked): void
    {
        // State comes from the add-on option / constant, not Quick Start storage.
    }

    /**
     * {@inheritDoc}
     *
     * @since  3.0.0
     */
    public function isCheckboxDisabled(): bool
    {
        return !$this->gotInputName || Enablement::isLocked();
    }

    /**
     * Get the name of the input field for the checkbox.
     *
     * @since  3.1.0
     *
     * @throws void
     * @return string
     */
    protected function getInputName(): string
    {
        $this->gotInputName = true;

        return WP_FAIL2BAN_ADDON_BLOCKLIST_OPTION_ENABLED;
    }

    /**
     * {@inheritDoc}
     *
     * @since  3.0.0
     */
    public function render(): void
    {
        echo '<div class="'.esc_attr($this->getCardClass()).'">'."\n";
        $this->renderHeader();
        $this->renderDescription();
        $this->renderFooter();
        echo "</div>\n";
    }

    /**
     * {@inheritDoc}
     *
     * @since  3.0.0
     */
    protected function renderLeftBadge(): void
    {
        echo '<span class="addon">'.esc_html__('Add-on', 'wpf2b-addon-blocklist').'</span>';
    }
}
