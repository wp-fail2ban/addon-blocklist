<?php
/**
 * Init
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */
declare(strict_types=1);

namespace    WP_fail2ban\Addon\Blocklist;

use          WP_fail2ban\Addon\Blocklist\lib\Enablement;
use          WP_fail2ban\Addon\Blocklist\lib\EventIds;
use          WP_fail2ban\Addon\Blocklist\lib\SingletonTrait;
use          WP_fail2ban\Addon\Blocklist\lib\SiteHealth;
use          WP_fail2ban\Addon\Blocklist\lib\actions\WordPress as WordPressActions;
use          WP_fail2ban\Addon\Blocklist\wpf2b\Port;
use          WP_fail2ban\Addon\Blocklist\wpf2b\Subscription;
use          WP_fail2ban\Plugin\lib\Enabled as PluginEnabled;
use function WP_fail2ban\Addon\Blocklist\Freemius\wpf2b_addon_blocklist_fs_is_ready;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Shared addon lifecycle. Parent-specific hooks come from the installed Port.
 *
 * @since  3.0.0
 */
class Init implements InitInterface
{
    use SingletonTrait;

    /**
     * Hook: plugins_loaded
     *
     * Run earlier than the standard hook.
     *
     * @since  1.0.0
     *
     * @throws \RuntimeException
     * @return void
     */
    public function plugins_loaded__early(): void
    {
        global $wpf2b_addon_blocklist_fs;

        // phpcs:disable Generic.Functions.FunctionCallArgumentSpacing
        if (is_multisite() && !is_main_site()) {
            add_action('rest_api_init',  [WordPressActions::class, 'rest_api_init_teapot']);

        } else {
            add_action('init', [$this, 'init_admin']);

            $freemius_ready = wpf2b_addon_blocklist_fs_is_ready();

            if ($freemius_ready) {
                $this->plugins_loaded__early__hooks();

                add_action('plugins_loaded', [$this, 'plugins_loaded']);
                add_action('init',           [$this, 'init']);
            }
        }
        // phpcs:enable
    }

    /**
     * @since  3.0.0
     *
     * @throws \RuntimeException
     * @return void
     */
    protected function plugins_loaded__early__hooks(): void
    {
        $port = Port::get();

        add_filter($port->configLoadFilter(), [self::class, 'loader']);
        add_filter($port->wafTrustedCallersFilter(), [self::class, 'update_option_callers']);
        add_filter($port->wafProtectedOptionsFilter(), [self::class, 'update_option_options']);

        // CLI tree: register.php owns add_command and the Quick Start toggle.
        // Load only when WP_CLI exists; Init itself has no command logic.
        if (class_exists('WP_CLI', false)) {
            add_action('cli_init', static function (): void {
                require_once __DIR__.'/cli/register.php';
            });
        }
    }

    /**
     * Whether this parent exposes the shared enable switch.
     *
     * 6.3 ships {@see PluginEnabled}. Older parents do not. The runtime gate is
     * {@see Enablement::isEnabled()}, which reads the constant without loading
     * the thin Enabled subclass when that parent class is absent.
     *
     * @since  3.1.0
     *
     * @throws void
     * @return bool
     */
    public static function usesEnabledSwitch(): bool
    {
        return Enablement::parentSwitchExists();
    }

    /**
     * Hook: plugins_loaded
     *
     * Register Blocklist subscriptions only while the add-on is enabled.
     * Freemius readiness is already required to reach this method; Admin stays
     * available either way so the switch can be turned back on. Without the
     * shared switch the add-on stays on unless its constant is defined and false.
     *
     * @since  1.0.0
     *
     * @throws \RuntimeException
     * @return void
     */
    public function plugins_loaded(): void
    {
        if (!Enablement::isEnabled()) {
            return;
        }

        $port = Port::get();
        $parentVer = EventIds::parentVersion();
        $skipRecorded = $port->canUsePremiumCode();

        foreach ($port->subscriptions() as $subscription) {
            if (!self::shouldRegister($subscription, $parentVer, $skipRecorded)) {
                continue;
            }

            if ('filter' === $subscription->type) {
                add_filter(
                    $subscription->hook,
                    $subscription->callback,
                    $subscription->priority,
                    $subscription->acceptedArgs
                );
            } else {
                add_action(
                    $subscription->hook,
                    $subscription->callback,
                    $subscription->priority,
                    $subscription->acceptedArgs
                );
            }
        }
    }

    /**
     * Whether a catalogue entry applies to the running parent.
     *
     * @since  3.0.0
     */
    public static function shouldRegister(
        Subscription $subscription,
        string $parentVersion,
        bool $parentAlreadyRecords
    ): bool {
        if (version_compare($parentVersion, $subscription->since, '<')) {
            return false;
        }
        if ($subscription->skipWhenParentRecords && $parentAlreadyRecords) {
            return false;
        }

        return true;
    }

    /**
     * Admin UI: menu, widgets, Freemius connect / splash.
     *
     * Not gated on Freemius opt-in — otherwise there is no connect page.
     * Note that we need to call this from init, not admin_init.
     *
     * @since  3.0.1
     *
     * @return void
     */
    public function init_admin(): void
    {
        if (is_admin()) {
            admin\Admin::getInstance();
        }
    }

    /**
     * Hook: init — network participation (Freemius-ready only)
     *
     * Feature endpoints and Site Health run only while enabled.
     *
     * @since  1.0.0
     *
     * @return void
     */
    public function init(): void
    {
        if (Enablement::isEnabled()) {
            add_action('rest_api_init', [WordPressActions::class, 'rest_api_init']);

            /**
             * @since  3.0.0    Relocate
             * @since  2.1.0    Add our tests to Site Health
             */
            add_filter('site_status_tests', [SiteHealth::class, 'get_tests']);
        }
    }

    /**
     * Merge blocklist defines into the parent Config loader.
     *
     * @since  1.0.0
     *
     * @param  array<string, array<string, mixed>>    $config
     * @throws void
     * @return array<string, array<string, mixed>>
     */
    public static function loader(array $config): array
    {
        $port = Port::tryGet();
        if (null === $port) {
            return $config;
        }

        return array_merge(
            $config,
            [
                'WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS' => [
                    'validate'  => $port->validateIpsCallback(),
                    'unset'     => false,
                    'field'     => [
                        'addon',
                        'blocklist',
                        'ignore-ips'
                    ]
                ],
                'WP_FAIL2BAN_ADDON_BLOCKLIST_LOG' => [
                    'validate'  => 'intval',
                    'unset'     => false,
                    'default'   => $port->facilityLogUser(),
                    'field'     => [
                        'addon',
                        'blocklist',
                        'facility'
                    ]
                ],
                'WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL' => [
                    'validate'  => 'boolval',
                    'unset'     => true,
                    'default'   => false,
                    'field'     => [
                        'addon',
                        'blocklist',
                        'shared-jail'
                    ]
                ]
            ]
        );
    }

    /**
     * Add Blocklist callers to trusted list
     *
     * @since  2.2.2
     *
     * @param  array<callable-string>    $callers
     * @return array<callable-string>
     */
    public static function update_option_callers(array $callers): array
    {
        return array_merge(
            $callers,
            [
                lib\RestRoute::class.'::update_stats'
            ]
        );
    }

    /**
     * Add Blocklist options to protected list
     *
     * @since  2.2.2
     *
     * @param  list<string>    $options
     * @return list<string>
     */
    public static function update_option_options(array $options): array
    {
        return array_merge(
            $options,
            [
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4,
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP6,
                WP_FAIL2BAN_ADDON_BLOCKLIST_STATS
            ]
        );
    }
}
