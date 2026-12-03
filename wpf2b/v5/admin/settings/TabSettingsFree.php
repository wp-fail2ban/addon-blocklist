<?php declare(strict_types=1);
/**
 * Admin
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\wpf2b\v5\admin\settings;

use          org\lecklider\charles\wordpress\wp_fail2ban\TabLoggingBase;

defined('ABSPATH') or exit; // @codeCoverageIgnore

class TabSettingsFree extends TabLoggingBase
{
    use TabSettingsFreeTrait;

    /**
     * Settings page slug
     *
     * @since 1.0.0
     */
    const SETTINGS_PAGE = 'wp-fail2ban-addon-blocklist-settings';

    /**
     * {@inheritDoc}
     */
    const HELP_LINK_DOCS = 'https://life-with.wp-fail2ban.com/add-ons/blocklist/configuration/advanced/';
    /**
     * {@inheritDoc}
     */
    const HELP_LINK_REFERENCE = 'https://docs.wp-fail2ban.com/projects/wp-fail2ban-blocklist/en/'.WP_FAIL2BAN_ADDON_BLOCKLIST_VER_MEDIUM;
    /**
     * {@inheritDoc}
     */
    const HELP_LINK_SUPPORT = 'https://wp-fail2ban.com/support/';

    /**
     * {@inheritDoc}
     */
    public function __construct()
    {
        // phpcs:disable Generic.Functions.FunctionCallArgumentSpacing
        $this->__['logging-log-blocklist']     = __('Blocklist', 'wpf2b-addon-blocklist');

        $this->__['ips']            = __('IPs',         'wpf2b-addon-blocklist');
        $this->__['ignore-ips']     = __('Ignore IPs',  'wpf2b-addon-blocklist');
        $this->__['advanced']       = __('Advanced',    'wpf2b-addon-blocklist');
        $this->__['custom-jail']    = __('Custom Jail', 'wpf2b-addon-blocklist');
        // phpcs:enable

        parent::__construct('addon-blocklist-settings', '++ Blocklist');
    }

    /**
     * Hook: admin_init
     *
     * @since 1.0.0
     *
     * @return void
     */
    public function admin_init(): void
    {
        // phpcs:disable Generic.Functions.FunctionCallArgumentSpacing
        add_settings_field('logging-log-blocklist',                     $this->__['logging-log-blocklist'],    [$this, 'logging_log_blocklist'],  'wp-fail2ban-logging', 'wp-fail2ban-logging');

        add_settings_section('addon-blocklist-settings-ips',            $this->__['ips'],         [$this, 'section_ips'], self::SETTINGS_PAGE);
        add_settings_field('blocklist-settings-ips-ignore',             $this->__['ignore-ips'],  [$this, 'ignore_ips'],  self::SETTINGS_PAGE, 'addon-blocklist-settings-ips');

        add_settings_section('addon-blocklist-settings-advanced',       $this->__['advanced'],    [$this, 'section_advanced'], self::SETTINGS_PAGE);
        add_settings_field('blocklist-settings-advanced-custom-jail',   $this->__['custom-jail'], [$this, 'custom_jail'],  self::SETTINGS_PAGE, 'addon-blocklist-settings-advanced');
        // phpcs:enable

        add_filter('org\lecklider\charles\wordpress\wp_fail2ban\Config::getDesc', [$this, 'getDesc'], 10, 2);
    }

}
