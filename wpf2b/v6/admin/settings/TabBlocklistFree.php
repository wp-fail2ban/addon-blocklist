<?php declare(strict_types=1);
/**
 * Admin
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\wpf2b\v6\admin\settings;

use          WP_fail2ban\Addon\Blocklist\lib\Enablement;
use          WP_fail2ban\Addon\Blocklist\wpf2b\Port;
use          WP_fail2ban\Plugin\admin\settings\TabLoggingBase;

defined('ABSPATH') or exit; // @codeCoverageIgnore

/**
 * @template TSanitizeInput of array|null
 * @extends TabLoggingBase<TSanitizeInput>
 */
class TabBlocklistFree extends TabLoggingBase
{
    use autogen\TabBlocklistTrait {
        admin_init as registerAutogenSettings;
    }

    /**
     * {@inheritDoc}
     */
    protected const HELP_LINK_SUPPORT = 'https://wp-fail2ban.com/support/';

    /**
     * Help sidebar reference link.
     *
     * @since  3.0.0
     * @throws void
     * @return string
     */
    protected function helpLinkReference(): string
    {
        return autogen\Linker::DOCS_LINK_BASE;
    }

    /**
     * Skip the enable row when the parent has no shared switch.
     *
     * The General section exists only for that row. Logging sections stay.
     *
     * @since  3.1.0
     *
     * @param  array<string, array<string, mixed>> $settings
     * @throws void
     * @return array<string, array<string, mixed>>
     */
    public function omitEnabledField(array $settings): array
    {
        if (isset($settings['addon-blocklist-general']['fields'])
            && is_array($settings['addon-blocklist-general']['fields'])
        ) {
            unset($settings['addon-blocklist-general']['fields']['enabled']);
            if ([] === $settings['addon-blocklist-general']['fields']) {
                unset($settings['addon-blocklist-general']);
            }
        }

        return $settings;
    }

    /**
     * Register settings, omitting the enable row on parents without the shared switch.
     *
     * @since  3.1.0
     * @throws void
     * @return void
     */
    public function admin_init(): void
    {
        if (!Enablement::parentSwitchExists()) {
            add_filter(
                'WP_fail2ban_Addon_Blocklist.admin.settings.TabBlocklist:admin_init#settings',
                [$this, 'omitEnabledField']
            );
        }

        $this->registerAutogenSettings();
    }

    /**
     * Field: Enabled
     *
     * Posts the add-on option directly so Quick Start and this tab share state.
     *
     * @since  3.0.0
     * @throws void
     * @return void
     */
    public function field_enabled(): void
    {
        $option = WP_FAIL2BAN_ADDON_BLOCKLIST_OPTION_ENABLED;
        $locked = Enablement::isLocked();
        printf(
            '<input type="hidden" name="%1$s" value="0">'.
            '<label><input class="wppd-ui-toggle" type="checkbox" name="%1$s" id="%1$s" value="1" %2$s %3$s> %4$s</label>',
            esc_attr($option),
            checked(Enablement::isEnabled(), true, false),
            disabled($locked, true, false),
            esc_html__('Participate in the Blocklist Network Service through WP fail2ban', 'wpf2b-addon-blocklist')
        );
        if ($locked) {
            printf(
                '<p class="description">%s</p>',
                esc_html__('This control is locked by WP_FAIL2BAN_ADDON_BLOCKLIST_ENABLED in wp-config.php.', 'wpf2b-addon-blocklist')
            );
        }
    }

    /**
     * {@inheritDoc}
     */
    public function field_logging_log_blocklist(): void
    {
        $port = Port::tryGet();
        if (null === $port) {
            return;
        }

        try {
            $enabled = $port->customJail() && $port->configNdef('WP_FAIL2BAN_ADDON_BLOCKLIST_LOG');
            printf(
                '<a name="%s"></a><label>%s: %s</label><p class="description">%s</p>',
                esc_attr($this->field_id('WP_FAIL2BAN_ADDON_BLOCKLIST_LOG')),
                // phpcs:ignore WordPress.WP.I18n.TextDomainMismatch -- shared parent UI label
                esc_html__('Use facility', 'wp-fail2ban'),
                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML from parent settings helper.
                $this->getLogFacilities('WP_FAIL2BAN_ADDON_BLOCKLIST_LOG', $enabled),
                esc_html($port->configDesc('WP_FAIL2BAN_ADDON_BLOCKLIST_LOG') ?? '')
            );
        } catch (\RuntimeException $e) {
            // noop — parent settings helpers can refuse to render
        }
    }

    /**
     * {@inheritDoc}
     */
    public function field_ignore_ips(): void
    {
        printf(
            '<fieldset><textarea class="code" cols="20" rows="10" disabled="disabled">%s</textarea></fieldset>',
            esc_html($this->ignore_ips_value())
        );
        $this->description('WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS');
    }

    /**
     * {@inheritDoc}
     */
    public function field_custom_jail(): void
    {
        $this->checkbox('WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL');
    }

    /**
     * Helper - multi-line string from ignore IPs list.
     *
     * @since  1.0.0
     *
     * @throws void
     */
    protected function ignore_ips_value(): string
    {
        $port = Port::tryGet();

        return null === $port ? '' : join("\n", $port->ignoreIps());
    }

    /**
     * Filter: provide form element descriptions
     *
     * @since  1.0.0
     *
     * @param  null     $null
     * @param  string   $define
     */
    public function getDesc($null, $define): ?string
    {
        switch ($define) {
            case 'WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS':
                return __('Ignored IPv4 and IPv6 addresses. Use full CIDR notation.', 'wpf2b-addon-blocklist');
            case 'WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL':
                return __('Use a custom <tt>fail2ban</tt> jail.', 'wpf2b-addon-blocklist');
            default:
                return $null;
        }
    }
}
