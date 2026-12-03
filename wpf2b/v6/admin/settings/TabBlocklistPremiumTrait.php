<?php declare(strict_types=1);
/**
 * Admin
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */
namespace    WP_fail2ban\Addon\Blocklist\wpf2b\v6\admin\settings;

use          WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined('ABSPATH') or exit;

/**
 * Premium overrides for the generated free tab.
 */
trait TabBlocklistPremiumTrait
{
    /**
     * Custom Jail field
     *
     * Drive the facility select with settings.js via data-toggle.
     *
     * @since  3.0.0
     *
     * @return void
     */
    public function field_custom_jail(): void
    {
        $this->checkbox([
            'define' => 'WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL',
            'attrs' => [
                // Autogen abstract declares @throws void; ProgramException must reach the parent handler.
                'data-toggle' => $this->field_id('WP_FAIL2BAN_ADDON_BLOCKLIST_LOG'), // @phpstan-ignore throws.void
            ],
        ]);
    }

    /**
     * Ignore IPs field
     *
     * @since  1.0.0
     *
     * @return void
     */
    public function field_ignore_ips(): void
    {
        try {
            $port = Port::get();
            if ($port->isPlanOrTrial('bronze') && $port->canUsePremiumCode()) {
                printf(
                    '<fieldset><textarea class="code" cols="20" rows="10" name="%s" id="%s" %s>%s</textarea></fieldset>',
                    esc_attr($this->field_name('WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS')),
                    esc_attr($this->field_id('WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS')),
                    disabled($port->configNdef('WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS'), false, false),
                    esc_html($this->ignore_ips_value())
                );
                $this->description('WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS');

            } else {
                parent::field_ignore_ips();
            }
        } catch (\RuntimeException $e) {
            // Shouldn't be possible
        }
    }
}
