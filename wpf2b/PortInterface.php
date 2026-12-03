<?php declare(strict_types=1);
/**
 * Parent plugin port
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b;

use WP_fail2ban\Addon\Blocklist\lib\Address;
use WP_fail2ban\Addon\Blocklist\lib\IpRangeListBackend;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Version-specific access to the parent WP fail2ban plugin.
 *
 * @since  3.0.0
 *
 * @phpstan-import-type SyslogLevelType from \WP_fail2ban\Addon\Blocklist\Types\lib\Syslog
 */
interface PortInterface
{
    /**
     * @since  3.0.0
     */
    public function remoteAddr(): ?Address;

    /**
     * @since  3.0.0
     *
     * @throws void
     */
    public function createIp(string $ip): ?Address;

    /**
     * @since  3.0.0
     *
     * @param  string[]     $ranges
     * @param  string|null  $cacheTag
     */
    public function createIpRangeList(array $ranges, ?string $cacheTag = null): IpRangeListBackend;

    /**
     * Blocklist ignore-IP list, normalized for callers.
     *
     * @since  3.0.0
     *
     * @return list<string>
     */
    public function ignoreIps(): array;

    /**
     * Whether the addon uses a custom fail2ban jail.
     *
     * @since  3.0.0
     */
    public function customJail(): bool;

    /**
     * Default facility for LOG_USER-class defines.
     *
     * v6 follows the parent plugin's WPF2B_FACILITY_LOG_USER; v5 is LOG_USER.
     *
     * @since  3.0.0
     */
    public function facilityLogUser(): int;

    /**
     * Description for a parent Config define.
     *
     * @since  3.0.0
     *
     * @param  non-empty-string $define
     */
    public function configDesc(string $define): ?string;

    /**
     * Whether a parent Config define is not overridden by a PHP constant.
     *
     * @since  3.0.0
     *
     * @param  non-empty-string $define
     */
    public function configNdef(string $define): bool;

    /**
     * Parent premium capability. Always false on the free-only v5 tree.
     *
     * @since  3.0.0
     */
    public function canUsePremiumCode(): bool;

    /**
     * Whether the site is on (or trialling) a Freemius plan.
     *
     * Always false on the free-only v5 tree.
     *
     * @since  3.0.0
     *
     * @param  non-empty-string $plan
     */
    public function isPlanOrTrial(string $plan): bool;

    /**
     * Block-hard plugin message for REST POST logging.
     *
     * @since  3.0.0
     *
     * @throws void
     * @return object{class: string, priority: SyslogLevelType, message: string, plugin_id: int, event_id: int}|null
     */
    public function getBlockHardMessage(): ?object;

    /**
     * @since  3.0.0
     */
    public function getFail2banJailDir(): ?string;

    /**
     * @since  3.0.0
     */
    public function readme(string $verShort, string $path): void;

    /**
     * FQCN of Config::validate_ips for the config loader.
     *
     * @since  3.0.0
     */
    public function validateIpsCallback(): string;

    /**
     * @since  3.0.0
     *
     * @return list<int>
     */
    public function getInterestingEvents(): array;

    /**
     * Parent hooks the addon should register on plugins_loaded.
     *
     * @since  3.0.0
     *
     * @return list<Subscription>
     */
    public function subscriptions(): array;

    /**
     * Filter that merges addon defines into the parent Config loader.
     *
     * @since  3.0.0
     *
     * @return non-empty-string
     */
    public function configLoadFilter(): string;

    /**
     * Filter that extends the WAF trusted update_option callers list.
     *
     * @since  3.0.0
     *
     * @return non-empty-string
     */
    public function wafTrustedCallersFilter(): string;

    /**
     * Filter that extends the WAF protected options list.
     *
     * @since  3.0.0
     *
     * @return non-empty-string
     */
    public function wafProtectedOptionsFilter(): string;

    /**
     * Filter that registers the addon's settings tab slug.
     *
     * @since  3.0.0
     *
     * @return non-empty-string
     */
    public function settingsTabsFilter(): string;

    /**
     * @since  3.0.0
     */
    public function syslogOpen(string $facility): bool;

    /**
     * @since  3.0.0
     *
     * @param  SyslogLevelType  $priority
     */
    public function syslogWrite($priority, string $message, string $IP): bool;

    /**
     * @since  3.0.0
     */
    public function syslogClose(): bool;

    /**
     * @since  3.0.0
     *
     * @param  SyslogLevelType  $level
     */
    public function syslogSingle(int $level, string $msg, string $log = 'WP_FAIL2BAN_AUTH_LOG', ?string $remote_addr = null): bool;

    /**
     * @since  3.0.0
     *
     * @throws void
     */
    public function logEvent(int $plugin_id, int $event_id, string $IP): bool;

    /**
     * @since  3.0.0
     *
     * @param  callable     $function
     * @return false|null|string
     */
    public function addAddonPage(string $page_title, ?string $capability, string $menu_slug, $function);

    /**
     * Construct the settings tab for this parent version.
     *
     * @since  3.0.0
     */
    public function createSettingsTab(): void;
}
