<?php declare(strict_types=1);
/**
 * Admin
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\wpf2b\v5\admin\settings;

use          WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined('ABSPATH') or exit; // @codeCoverageIgnore


trait TabSettingsFreeTrait
{
    /**
     * Link to documentation for WPf2b < 5.0
     *
     * @since  2.0.1    Override base
     *
     * @param  string   $define
     *
     * @return string
     */
    protected function doc_link(string $define): string
    {
        if (version_compare(WP_FAIL2BAN_VER_SHORT, '5.0', '>=')) {
            return parent::doc_link($define);

        } else {
            // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
            $link = <<<'HTML'
<a href="%s/defines/constants/%s.html"
   style="text-decoration: none;"
   target="_blank"
   title="%s">%s<span class="dashicons dashicons-external"
                      style="vertical-align: text-bottom"></span></a>
HTML;

            return sprintf(
                $link,
                esc_url(self::HELP_LINK_REFERENCE),
                rawurlencode($define),
                // phpcs:ignore WordPress.WP.I18n.TextDomainMismatch -- shared parent UI label
                esc_attr__('Documentation', 'wp-fail2ban'),
                esc_html($define)
            );
        }
    }

    /**
     * {@inheritDoc}
     *
     * @since  1.0.0
     *
     * @return void
     */
    public function current_screen(): void
    {
        $this->add_help_tab('ips', [
            $this->help_entry('ignore-ips', [
                __('A list of full IPv4 addresses in CIDR notation (/32 is assumed if missing), and/or IPv6 addresses (/128 is assumed if missing).', 'wpf2b-addon-blocklist'),
                __('Lines starting with "#" are comments.', 'wpf2b-addon-blocklist'),
                __('<strong>NB:</strong> Abbreviated CIDR like <code>127/8</code> is not supported. IPv6 addresses require <i>WP fail2ban</i> 5.0 or later.', 'wpf2b-addon-blocklist')
            ])
        ]);
        $this->add_help_tab('advanced', [
            $this->help_entry('custom-jail', [
                __('By default the Blocklist add-on uses the existing <tt>hard</tt> and <tt>soft</tt> jails. To use a custom jail enable this option.', 'wpf2b-addon-blocklist'),
                $this->see_also(['WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL'])
            ])
        ]);

        parent::current_screen();
    }

    /**
     * Section: IPs
     *
     * @since  1.0.0
     *
     * @return void
     */
    public function section_ips(): void
    {
        // noop
    }

    /**
     * Ignore IPs.
     *
     * @since  1.0.0
     *
     * @throws void
     * @return void
     */
    public function ignore_ips(): void
    {
        printf(
            '<fieldset><textarea class="code" cols="20" rows="10" disabled="disabled">%s</textarea></fieldset>',
            esc_html($this->ignore_ips_value())
        );
        $this->description('WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS');
    }

    /**
     * Section: Advanced
     *
     * @since  1.0.0
     *
     * @return void
     */
    public function section_advanced(): void
    {
        // noop
    }

    /**
     * Use custom jail.
     *
     * @since  1.0.0
     *
     * @return void
     */
    public function custom_jail(): void
    {
        $this->checkbox('WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL');
    }

    /**
     * Helper - multi-line string from ignore IPs list.
     *
     * @since  1.0.0
     *
     * @throws void
     *
     * @return string
     */
    protected function ignore_ips_value(): string
    {
        $port = Port::tryGet();

        return null === $port ? '' : join("\n", $port->ignoreIps());
    }

    /**
     * WP_FAIL2BAN_ADDON_BLOCKLIST_LOG
     *
     * @since  1.0.0
     *
     * @throws void
     * @return void
     */
    public function logging_log_blocklist(): void
    {
        $port = Port::tryGet();
        if (null === $port) {
            return;
        }

        try {
            printf(
                '<a name="%s"></a><label>%s: %s</label><p class="description">%s</p>',
                esc_attr($this->field_id('WP_FAIL2BAN_ADDON_BLOCKLIST_LOG')),
                // phpcs:ignore WordPress.WP.I18n.TextDomainMismatch -- shared parent UI label
                esc_html__('Use facility', 'wp-fail2ban'),
                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML from parent settings helper.
                $this->getLogFacilities('WP_FAIL2BAN_ADDON_BLOCKLIST_LOG', true),
                esc_html($port->configDesc('WP_FAIL2BAN_ADDON_BLOCKLIST_LOG') ?? '')
            );
        } catch (\RuntimeException $e) { // @phpstan-ignore catch.neverThrown (v5 getLogFacilities)
            // noop — v6 parent settings helpers can refuse to render
        }
    }

    /**
     * Filter: provide form element descriptions
     *
     * @since  1.0.0
     *
     * @param  null     $null
     * @param  string   $define
     *
     * @return string|null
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

