<?php declare(strict_types=1);
/**
 * Admin
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */
namespace    WP_fail2ban\Addon\Blocklist\wpf2b\v6\admin\settings;

use WP_fail2ban\Plugin\premium\admin\settings\TabBaseTrait;
use WP_fail2ban\Plugin\premium\admin\settings\TabLoggingBaseTrait;

defined('ABSPATH') or exit;

/**
 * @template TSanitizeInput of array|null
 * @extends TabBlocklistFree<TSanitizeInput>
 */
class TabBlocklistPremium extends TabBlocklistFree
{
    use TabBaseTrait;
    use TabLoggingBaseTrait;
    use TabBlocklistPremiumTrait;

    /**
     * Save settings
     *
     * The LOG facility lives on this tab (not Logging), so it must be
     * sanitized here with the other blocklist defines.
     *
     * @since  1.0.0
     *
     * @param  TSanitizeInput   $input
     * @return array<string, mixed>
     */
    public function sanitize(?array $input = null): array
    {
        $defines = [
            'WP_FAIL2BAN_ADDON_BLOCKLIST_LOG',
            'WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS',
            'WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL',
        ];

        /**
         * Allows editing the list of defines before they are sanitized
         *
         * @since 3.0.0
         * @internal
         * @param list<non-empty-string>  $defines  The defines
         */
        $defines = apply_filters('WP_fail2ban_Addon_Blocklist.admin.settings.TabSettingsPremium:sanitize#defines', $defines);

        return $this->sanitizeSettings('bronze', $defines, $input);
    }
}

