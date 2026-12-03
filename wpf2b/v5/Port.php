<?php declare(strict_types=1);
/**
 * WPf2b 5.x parent port
 *
 * Supports 5.4 and 5.5; nothing this addon uses differs between them.
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b\v5;

use org\lecklider\charles\wordpress\wp_fail2ban\Config;
use org\lecklider\charles\wordpress\wp_fail2ban\IP;
use org\lecklider\charles\wordpress\wp_fail2ban\InvalidIpException;
use org\lecklider\charles\wordpress\wp_fail2ban\SiteHealth;
use org\lecklider\charles\wordpress\wp_fail2ban\Syslog;
use WP_fail2ban\Addon\Blocklist\lib\Address;
use WP_fail2ban\Addon\Blocklist\lib\EventIds;
use WP_fail2ban\Addon\Blocklist\lib\IpRangeListBackend;
use WP_fail2ban\Addon\Blocklist\lib\RecordEvent;
use WP_fail2ban\Addon\Blocklist\lib\actions\Abstract_WP_fail2ban;
use WP_fail2ban\Addon\Blocklist\wpf2b\AbstractPort;
use WP_fail2ban\Addon\Blocklist\wpf2b\Subscription;
use WP_fail2ban\Addon\Blocklist\wpf2b\v5\admin\settings\TabSettingsFree;

use function org\lecklider\charles\wordpress\wp_fail2ban\add_wpf2b_addon_page;
use function org\lecklider\charles\wordpress\wp_fail2ban\core\_remote_addr;
use function org\lecklider\charles\wordpress\wp_fail2ban\readme;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 */
class Port extends AbstractPort
{
    /**
     * {@inheritDoc}
     */
    public function remoteAddr(): ?Address
    {
        if (!isset($_SERVER['REMOTE_ADDR']) || '' === $_SERVER['REMOTE_ADDR']) {
            return null;
        }

        // Use uncached _remote_addr so successive calls see updated REMOTE_ADDR.
        $ip = _remote_addr();
        if (null === $ip) {
            return null;
        }

        return new Address((string) $ip, $ip->getVersion());
    }

    /**
     * {@inheritDoc}
     *
     * @throws void
     */
    public function createIp(string $ip): ?Address
    {
        try {
            $addr = new IP($ip, true);
        } catch (InvalidIpException|\RuntimeException $e) {
            return null;
        }

        return new Address((string) $addr, $addr->getVersion());
    }

    /**
     * {@inheritDoc}
     */
    public function createIpRangeList(array $ranges, ?string $cacheTag = null): IpRangeListBackend
    {
        return new IpRangeListAdapter($ranges, $cacheTag);
    }

    /**
     * {@inheritDoc}
     *
     * @throws void
     */
    public function ignoreIps(): array
    {
        try {
            $config = Config::load();
            if (null === $config) {
                return [];
            }

            $ignore = $config->getter('WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS');
        } catch (\UnexpectedValueException $e) {
            return [];
        }

        return self::normalizeIgnoreIps($ignore);
    }

    /**
     * {@inheritDoc}
     *
     * @throws void
     */
    public function customJail(): bool
    {
        try {
            $config = Config::load();
            if (null === $config) {
                return false;
            }

            return (bool) $config->getter('WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL');
        } catch (\UnexpectedValueException $e) {
            return false;
        }
    }

    /**
     * {@inheritDoc}
     */
    public function facilityLogUser(): int
    {
        return LOG_USER;
    }

    /**
     * {@inheritDoc}
     */
    public function configDesc(string $define): ?string
    {
        $config = Config::load();
        if (null === $config) {
            return null;
        }

        return $config->getDesc($define);
    }

    /**
     * {@inheritDoc}
     */
    public function configNdef(string $define): bool
    {
        $config = Config::load();
        if (null === $config) {
            return true;
        }

        return $config->getNdef($define);
    }

    /**
     * {@inheritDoc}
     *
     * Blocklist v3 treats wpf2b v5 as free-only.
     */
    public function canUsePremiumCode(): bool
    {
        return false;
    }

    /**
     * {@inheritDoc}
     */
    public function isPlanOrTrial(string $plan): bool
    {
        return false;
    }

    /**
     * {@inheritDoc}
     *
     * @throws void
     */
    public function getBlockHardMessage(): ?object
    {
        global $wp_fail2ban;

        $args = $wp_fail2ban['plugins'][WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG]['messages']['wpbl_block_hard'] ?? null;
        if (!is_array($args)) {
            return null;
        }

        $class = $args['class'] ?? null;
        $message = $args['message'] ?? null;
        $priority = $args['priority'] ?? null;
        $event_id = $args['event_id'] ?? null;
        $plugin_id = $wp_fail2ban['plugins'][WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG]['id'] ?? null;

        $levels = [LOG_DEBUG, LOG_INFO, LOG_NOTICE, LOG_WARNING, LOG_ERR, LOG_CRIT];
        if (!is_string($class)
            || !is_string($message)
            || !is_int($priority)
            || !in_array($priority, $levels, true)
            || !is_int($event_id)
            || !is_int($plugin_id)
        ) {
            return null;
        }

        return (object) [
            'class'     => $class,
            'priority'  => $priority,
            'message'   => $message,
            'plugin_id' => $plugin_id,
            'event_id'  => $event_id,
        ];
    }

    /**
     * {@inheritDoc}
     */
    public function getFail2banJailDir(): ?string
    {
        $jail_d = SiteHealth::get_fail2ban_path('jail.d');
        if (is_string($jail_d)) {
            return $jail_d;
        }

        return parent::getFail2banJailDir();
    }

    /**
     * {@inheritDoc}
     */
    public function readme(string $verShort, string $path): void
    {
        readme($verShort, $path);
    }

    /**
     * {@inheritDoc}
     */
    public function validateIpsCallback(): string
    {
        return Config::class.'::validate_ips';
    }

    /**
     * {@inheritDoc}
     */
    public function subscriptions(): array
    {
        // phpcs:disable Generic.Functions.FunctionCallArgumentSpacing
        return [
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\core\authenticate', 'action', RecordEvent::of(EventIds::AUTH_EMPTY_USER), 3, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\notify_post_author', 'action', RecordEvent::of(EventIds::COMMENT), 2, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\comment_id_not_found', 'action', RecordEvent::of(EventIds::COMMENT_NOT_FOUND), 1, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\comment_closed', 'action', RecordEvent::of(EventIds::COMMENT_CLOSED), 1, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\comment_on_trash', 'action', RecordEvent::of(EventIds::COMMENT_TRASH), 1, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\comment_on_draft', 'action', RecordEvent::of(EventIds::COMMENT_DRAFT), 1, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\comment_on_password_protected', 'action', RecordEvent::of(EventIds::COMMENT_PASSWORD), 1, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\log_spam_comment', 'action', RecordEvent::of(EventIds::COMMENT_SPAM), 2, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\block_users.block_username_login', 'action', RecordEvent::of(EventIds::AUTH_BLOCK_USERNAME_LOGIN), 3, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\_log_bail_user_enum', 'action', RecordEvent::of(EventIds::AUTH_BLOCK_USER_ENUM), 1, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\xmlrpc_login_error', 'action', RecordEvent::of(EventIds::XMLRPC_MULTI_AUTH_FAIL), 2, 10, '5.4.0'),
            new Subscription('org\lecklider\charles\wordpress\wp_fail2ban\feature\xmlrpc_pingback_error', 'filter', RecordEvent::of(EventIds::XMLRPC_PINGBACK_ERROR), 1, 5, '5.4.0'),
            new Subscription('wp_fail2ban_register', 'action', [Abstract_WP_fail2ban::class, 'wp_fail2ban_register_plugin'], 1, 10, '5.4.0', false),
        ];
        // phpcs:enable
    }

    /**
     * {@inheritDoc}
     */
    public function configLoadFilter(): string
    {
        return 'org\lecklider\charles\wordpress\wp_fail2ban\Config::load.config';
    }

    /**
     * {@inheritDoc}
     */
    public function wafTrustedCallersFilter(): string
    {
        return 'org\lecklider\charles\wordpress\wp_fail2ban\premium\feature\waf\UpdateOption::__construct.callers';
    }

    /**
     * {@inheritDoc}
     */
    public function wafProtectedOptionsFilter(): string
    {
        return 'org\lecklider\charles\wordpress\wp_fail2ban\premium\feature\waf\UpdateOption::__construct.options';
    }

    /**
     * {@inheritDoc}
     */
    public function settingsTabsFilter(): string
    {
        return 'org\lecklider\charles\wordpress\wp_fail2ban\settings.tabs';
    }

    /**
     * {@inheritDoc}
     */
    public function syslogOpen(string $facility): bool
    {
        return Syslog::open($facility);
    }

    /**
     * {@inheritDoc}
     */
    public function syslogWrite($priority, string $message, string $IP): bool
    {
        return Syslog::write($priority, $message, $IP);
    }

    /**
     * {@inheritDoc}
     */
    public function syslogClose(): bool
    {
        return Syslog::close();
    }

    /**
     * {@inheritDoc}
     */
    public function syslogSingle(int $level, string $msg, string $log = 'WP_FAIL2BAN_AUTH_LOG', ?string $remote_addr = null): bool
    {
        return Syslog::single($level, $msg, $log, $remote_addr);
    }

    /**
     * {@inheritDoc}
     */
    public function logEvent(int $plugin_id, int $event_id, string $IP): bool
    {
        return false;
    }

    /**
     * {@inheritDoc}
     */
    public function addAddonPage(string $page_title, ?string $capability, string $menu_slug, $function)
    {
        return add_wpf2b_addon_page($page_title, $capability, $menu_slug, $function);
    }

    /**
     * {@inheritDoc}
     */
    public function createSettingsTab(): void
    {
        new TabSettingsFree();
    }
}
