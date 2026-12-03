<?php declare(strict_types=1);
/**
 * WPf2b 6.x parent port
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b\v6;

use WP_fail2ban\Addon\Blocklist\lib\Address;
use WP_fail2ban\Addon\Blocklist\lib\EventIds;
use WP_fail2ban\Addon\Blocklist\lib\IpRangeListBackend;
use WP_fail2ban\Addon\Blocklist\lib\RecordEvent;
use WP_fail2ban\Addon\Blocklist\lib\actions\Abstract_WP_fail2ban;
use WP_fail2ban\Addon\Blocklist\wpf2b\AbstractPort;
use WP_fail2ban\Addon\Blocklist\wpf2b\Subscription;
use WP_fail2ban\Addon\Blocklist\wpf2b\v6\admin\settings\TabBlocklistFree;
use WP_fail2ban\Addon\Blocklist\wpf2b\v6\admin\settings\TabBlocklistPremium;
use WP_fail2ban\Addon\Blocklist\lib\Enablement;
use WP_fail2ban\Addon\Blocklist\wpf2b\v6\admin\settings\cards\BlocklistCard;
use WP_fail2ban\Plugin\admin\lib\about\About;
use WP_fail2ban\Plugin\admin\menu\Addon as MenuAddon;
use WP_fail2ban\Plugin\admin\settings\cards\AbstractCard;
use WP_fail2ban\Plugin\admin\settings\cards\CardInterface;
use WP_fail2ban\Plugin\Core;
use WP_fail2ban\Plugin\feature\Plugins;
use WP_fail2ban\Plugin\lib\Config;
use WP_fail2ban\Plugin\lib\exceptions\InvalidIpException;
use WP_fail2ban\Plugin\lib\IP;
use WP_fail2ban\Plugin\lib\Syslog;
use WP_fail2ban\Plugin\premium\lib\Logging;
use WP_fail2ban\Plugin\premium\WPf2b;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 */
class Port extends AbstractPort
{
    /**
     * Register admin-only QuickStart hooks when WordPress is in the admin.
     *
     * Port is installed on every request (including before Freemius opt-in), but
     * the card is only needed when QuickStart is rendered. Parents before 6.2
     * still fire wp_fail2ban_quickstart_cards — skip rather than registering
     * BlocklistCard there. Register the enable option here so QuickStart can
     * persist it even before Freemius opt-in boots Admin. 6.2 has no shared
     * switch, so the register call is a no-op there.
     * Unit tests construct the Port before Brain Monkey installs is_admin/add_filter.
     *
     * @since  3.0.0
     * @throws void
     */
    public function __construct()
    {
        if (\function_exists('is_admin') && is_admin()
            && \function_exists('add_filter')
            && $this->supportsQuickStartCard()
        ) {
            add_filter('wp_fail2ban_quickstart_cards', [$this, 'registerQuickStartCard']);
            if (\function_exists('add_action')) {
                add_action('admin_init', [Enablement::class, 'registerSetting']);
            }
        }
    }

    /**
     * Whether a parent version string is at least $minimum.
     *
     * A non-numeric placeholder such as __VERSION__ counts as new enough.
     *
     * @since  3.1.0
     * @throws void
     */
    public static function versionIsAtLeast(string $ver, string $minimum): bool
    {
        if ('' === $ver || 1 !== preg_match('/^[0-9]/', $ver)) {
            return true;
        }

        return version_compare($ver, $minimum, '>=');
    }

    /**
     * Running parent version, or an empty string when the constant is absent.
     *
     * @since  3.1.0
     * @throws void
     */
    protected static function runningParentVersion(): string
    {
        if (!defined('WP_FAIL2BAN_VER')) {
            return '';
        }

        $constants = get_defined_constants(false);
        $raw = $constants['WP_FAIL2BAN_VER'] ?? null;
        if (!is_scalar($raw) && null !== $raw) {
            return '';
        }

        return null === $raw ? '' : (string) $raw;
    }

    /**
     * Whether the loaded parent is at least $minimum.
     *
     * @since  3.1.0
     * @throws void
     */
    public static function parentIsAtLeast(string $minimum): bool
    {
        if (!defined('WP_FAIL2BAN_VER')) {
            return false;
        }

        return static::versionIsAtLeast(static::runningParentVersion(), $minimum);
    }

    /**
     * Whether the parent can host an add-on Quick Start card.
     *
     * 6.2 renders the card and disables the toggle. 6.0 and 6.1 do not get a card.
     *
     * @since  3.0.0
     * @throws void
     * @return bool
     */
    public function supportsQuickStartCard(): bool
    {
        return static::parentIsAtLeast('6.2.0') && \class_exists(AbstractCard::class);
    }

    /**
     * Append the Blocklist card to QuickStart.
     *
     * @since  3.0.0
     *
     * @param  array<string, CardInterface> $cards
     * @throws void
     * @return array<string, CardInterface>
     */
    public function registerQuickStartCard(array $cards): array
    {
        if (!$this->supportsQuickStartCard()) {
            return $cards;
        }

        $cards['blocklist'] = new BlocklistCard();

        return $cards;
    }

    /**
     * {@inheritDoc}
     */
    public function remoteAddr(): ?Address
    {
        $ip = Core::getInstance()->remote_addr();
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
        } catch (InvalidIpException $e) {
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
     */
    public function ignoreIps(): array
    {
        return self::normalizeIgnoreIps(
            Config::getInstance()->getter('WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS')
        );
    }

    /**
     * {@inheritDoc}
     */
    public function customJail(): bool
    {
        return (bool) Config::getInstance()->getter('WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL');
    }

    /**
     * {@inheritDoc}
     */
    public function facilityLogUser(): int
    {
        return WPF2B_FACILITY_LOG_USER;
    }

    /**
     * {@inheritDoc}
     */
    public function configDesc(string $define): ?string
    {
        return Config::getInstance()->getDesc($define);
    }

    /**
     * {@inheritDoc}
     */
    public function configNdef(string $define): bool
    {
        return Config::getInstance()->getNdef($define);
    }

    /**
     * {@inheritDoc}
     */
    public function canUsePremiumCode(): bool
    {
        return class_exists(WPf2b::class, false) && WPf2b::can_use_premium_code();
    }

    /**
     * {@inheritDoc}
     */
    public function isPlanOrTrial(string $plan): bool
    {
        return class_exists(WPf2b::class, false) && WPf2b::is_plan_or_trial($plan);
    }

    /**
     * {@inheritDoc}
     *
     * @throws void
     */
    public function getBlockHardMessage(): ?object
    {
        try {
            $plugin_message = Plugins::getInstance()->get_plugin_message(
                WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG,
                'wpbl_block_hard'
            );
        } catch (\InvalidArgumentException $e) {
            return null;
        }

        $priority = $plugin_message->priority;
        $levels = [LOG_DEBUG, LOG_INFO, LOG_NOTICE, LOG_WARNING, LOG_ERR, LOG_CRIT];
        if (!in_array($priority, $levels, true)) {
            return null;
        }

        return (object) [
            'class'     => $plugin_message->class,
            'priority'  => $priority,
            'message'   => $plugin_message->message,
            'plugin_id' => $plugin_message->plugin_id,
            'event_id'  => $plugin_message->event_id,
        ];
    }

    /**
     * {@inheritDoc}
     */
    public function readme(string $verShort, string $path): void
    {
        About::readme($verShort, $path);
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
            new Subscription('WP_fail2ban.Core:authenticate#empty_username', 'action', RecordEvent::of(EventIds::AUTH_EMPTY_USER), 4, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.Comments:notify_post_author', 'action', RecordEvent::of(EventIds::COMMENT), 3, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.Comments:comment_id_not_found', 'action', RecordEvent::of(EventIds::COMMENT_NOT_FOUND), 2, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.Comments:comment_closed', 'action', RecordEvent::of(EventIds::COMMENT_CLOSED), 2, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.Comments:comment_on_trash', 'action', RecordEvent::of(EventIds::COMMENT_TRASH), 2, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.Comments:comment_on_draft', 'action', RecordEvent::of(EventIds::COMMENT_DRAFT), 2, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.Comments:comment_on_password_protected', 'action', RecordEvent::of(EventIds::COMMENT_PASSWORD), 2, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.Spam:log_spam_comment', 'action', RecordEvent::of(EventIds::COMMENT_SPAM), 3, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.User:block_users#block_username_login', 'action', RecordEvent::of(EventIds::AUTH_BLOCK_USERNAME_LOGIN), 4, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.UserEnum:log_bail', 'action', RecordEvent::of(EventIds::AUTH_BLOCK_USER_ENUM), 1, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.XmlRpc:xmlrpc_login_error', 'action', RecordEvent::of(EventIds::XMLRPC_MULTI_AUTH_FAIL), 3, 10, '6.0.0'),
            new Subscription('WP_fail2ban.feature.XmlRpc:xmlrpc_pingback_error', 'filter', RecordEvent::of(EventIds::XMLRPC_PINGBACK_ERROR), 2, 5, '6.0.0'),
            new Subscription('WP_fail2ban.feature.XmlRpc:pingback_ping#multi', 'action', RecordEvent::of(EventIds::XMLRPC_PINGBACK_MULTI), 1, 10, '6.3.0'),
            new Subscription('wp_fail2ban_register', 'action', [Abstract_WP_fail2ban::class, 'wp_fail2ban_register_plugin'], 1, 10, '6.0.0', false),
        ];
        // phpcs:enable
    }

    /**
     * {@inheritDoc}
     */
    public function configLoadFilter(): string
    {
        return 'wp_fail2ban_load_config';
    }

    /**
     * {@inheritDoc}
     */
    public function wafTrustedCallersFilter(): string
    {
        return 'wp_fail2ban_waf_trusted_callers.update_option';
    }

    /**
     * {@inheritDoc}
     */
    public function wafProtectedOptionsFilter(): string
    {
        return 'WP_fail2ban.premium.feature.WAF.UpdateOption#options';
    }

    /**
     * {@inheritDoc}
     */
    public function settingsTabsFilter(): string
    {
        return 'WP_fail2ban.admin.Settings:settings#tabs';
    }

    /**
     * {@inheritDoc}
     */
    public function syslogOpen(string $facility): bool
    {
        return Syslog::getInstance()->open($facility);
    }

    /**
     * {@inheritDoc}
     */
    public function syslogWrite($priority, string $message, string $IP): bool
    {
        return Syslog::getInstance()->write($priority, $message, $IP);
    }

    /**
     * {@inheritDoc}
     */
    public function syslogClose(): bool
    {
        return Syslog::getInstance()->close();
    }

    /**
     * {@inheritDoc}
     */
    public function syslogSingle(int $level, string $msg, string $log = 'WP_FAIL2BAN_AUTH_LOG', ?string $remote_addr = null): bool
    {
        return Syslog::getInstance()->single($level, $msg, $log, $remote_addr);
    }

    /**
     * {@inheritDoc}
     *
     * @throws void
     */
    public function logEvent(int $plugin_id, int $event_id, string $IP): bool
    {
        if (!class_exists(Logging::class, false)) {
            return false;
        }

        try {
            $ip = new IP($IP, true);
        } catch (InvalidIpException $e) {
            return false;
        }

        return Logging::getInstance()->wp_fail2ban_event([
            'plugin'      => $plugin_id,
            'event'       => $event_id,
            'remote_addr' => $ip,
        ]);
    }

    /**
     * {@inheritDoc}
     */
    public function addAddonPage(string $page_title, ?string $capability, string $menu_slug, $function)
    {
        return MenuAddon::add_page($page_title, $capability, $menu_slug, $function);
    }

    /**
     * {@inheritDoc}
     */
    public function createSettingsTab(): void
    {
        if ($this->canUsePremiumCode()) {
            new TabBlocklistPremium();
        } else {
            new TabBlocklistFree();
        }
    }
}
