<?php declare(strict_types=1);
/**
 * Freemius integration.
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */
namespace    WP_fail2ban\Addon\Blocklist\Freemius;

use          WP_fail2ban\Addon\Blocklist\Canonical;
use          WP_fail2ban\Addon\Blocklist\Init;
use          WP_fail2ban\Addon\Blocklist\InitInterface;
use          WP_fail2ban\Addon\Blocklist\wpf2b\Port as PortRegistry;
use          WP_fail2ban\Addon\Blocklist\wpf2b\Ports;
use          WP_fail2ban\Lib\Activation\VersionTest;

// @codeCoverageIgnoreStart

defined('ABSPATH') or exit;

require_once __DIR__.'/functions.php';

if (! function_exists(__NAMESPACE__.'\wpf2b_addon_blocklist_fs')) {
    /**
     * Create a helper function for easy SDK access.
     *
     * @since   1.0.0
     *
     * @return  \Freemius|null
     */
    function wpf2b_addon_blocklist_fs(): ?\Freemius
    {
        global $wpf2b_addon_blocklist_fs;

        if (! isset($wpf2b_addon_blocklist_fs)) {
            // Activate multisite network integration.
            if (! defined('WP_FS__PRODUCT_6750_MULTISITE')) {
                define('WP_FS__PRODUCT_6750_MULTISITE', true);
            }

            // Include Freemius SDK.
            if (file_exists(dirname(__DIR__) . '/wp-fail2ban/vendor/freemius/wordpress-sdk/start.php')) {
                // Try to load SDK from parent plugin folder.
                require_once dirname(__DIR__) . '/wp-fail2ban/vendor/freemius/wordpress-sdk/start.php';
            } elseif (file_exists(dirname(__DIR__) . '/wp-fail2ban-premium/vendor/freemius/wordpress-sdk/start.php')) {
                // Try to load SDK from premium parent plugin folder.
                require_once dirname(__DIR__) . '/wp-fail2ban-premium/vendor/freemius/wordpress-sdk/start.php';
            } else {
                return null;
            }

            try {
                $wpf2b_addon_blocklist_fs = fs_dynamic_init(array(
                    'id'                  => '6750',
                    'slug'                => 'wpf2b-addon-blocklist',
                    'premium_slug'        => 'wp-fail2ban-addon-blocklist',
                    'type'                => 'plugin',
                    'public_key'          => 'pk_02a7118d5d6b8dddbf72b18fb0f19',
                    'is_premium'          => false,
                    // If your addon is a serviceware, set this option to false.
                    'has_premium_version' => true,
                    'has_paid_plans'      => true,
                    'trial'               => array(
                        'days'               => 14,
                        'is_require_payment' => false,
                    ),
                    'parent'              => array(
                        'id'         => '3072',
                        'slug'       => 'wp-fail2ban',
                        'public_key' => 'pk_146d2c2a5bee3b157e43501ef8682',
                        'name'       => 'WP fail2ban',
                    ),
                    'menu'                => array(
                        'slug'           => 'wp-fail2ban_addon_blocklist',
                        'support'        => false,
                        'parent'         => array(
                            'slug' => 'wp-fail2ban-menu',
                        ),
                    ),
                    'enable_anonymous'=>false,
                ));
            } catch (\Freemius_Exception $e) {
                return null;
            }
        }

        return $wpf2b_addon_blocklist_fs;
    }
}

/**
 * Freemius boilerplate
 *
 * @since   1.0.0
 *
 * @return  bool
 */
function wpf2b_addon_blocklist_fs_is_parent_active_and_loaded(): bool
{
    // Check if the parent's init SDK method exists.
    return (function_exists('WP_fail2ban\Plugin\Freemius\wf_fs') ||
            function_exists('org\lecklider\charles\wordpress\wp_fail2ban\wf_fs'));
}

/**
 * Freemius boilerplate
 *
 * @since   1.0.0
 *
 * @return  bool
 */
function wpf2b_addon_blocklist_fs_is_parent_active(): bool
{
    /** @var array<string> */
    $active_plugins = get_option('active_plugins', []);

    if (is_multisite()) {
        /** @var array<string, mixed> */
        $network_active_plugins = get_site_option('active_sitewide_plugins', []);
        $active_plugins         = array_merge($active_plugins, array_keys($network_active_plugins));
    }

    foreach ($active_plugins as $basename) {
        if (0 === strpos($basename, 'wp-fail2ban/') ||
            0 === strpos($basename, 'wp-fail2ban-premium/'))
        {
            return true;
        }
    }

    return false;
}

/**
 * Install the Port for the loaded parent major, then return Init.
 *
 * @since   3.0.0
 *
 * @throws  \RuntimeException  If the version is not supported
 * @return  InitInterface
 */
function get_init_class(): InitInterface
{
    if (!PortRegistry::isInstalled()) {
        Ports::install(WP_FAIL2BAN_VER_MAJOR);
    }

    return Init::getInstance();
}

/**
 * Whether the loaded parent is a supported major.
 *
 * VersionTest only enforces the 5.4 floor; majors other than those in
 * {@see Ports::MAP} still fail here.
 *
 * @since   3.0.0
 *
 * @return  bool
 */
function wpf2b_addon_blocklist_parent_supported(): bool
{
    return defined('WP_FAIL2BAN_VER_MAJOR')
        && Ports::supports(WP_FAIL2BAN_VER_MAJOR);
}

/**
 * Whether Freemius is ready.
 * 
 * @since   3.0.1
 *
 * @return  bool
 */
function wpf2b_addon_blocklist_fs_is_ready(): bool
{
    global $wf_fs, $wpf2b_addon_blocklist_fs;

    $freemius_ready =
        ($wf_fs instanceof \Freemius &&
             ($wf_fs->can_use_premium_code() ||
             ($wf_fs->is_registered() && $wf_fs->is_tracking_allowed()))) ||
        ($wpf2b_addon_blocklist_fs instanceof \Freemius &&
             ($wpf2b_addon_blocklist_fs->can_use_premium_code() ||
             ($wpf2b_addon_blocklist_fs->is_registered() && $wpf2b_addon_blocklist_fs->is_tracking_allowed())));

    /**
     * @param bool     $freemius_ready
     * @param \Freemius $fs
     */
    $freemius_ready = (bool) apply_filters(
        'WP_fail2ban.addon.blocklist:freemius_ready',
        $freemius_ready,
        $wpf2b_addon_blocklist_fs
    );

    return $freemius_ready;
}

/**
 * Freemius init
 *
 * @since   1.0.0
 *
 * @throws  \RuntimeException
 * @return  void
 */
function wpf2b_addon_blocklist_fs_init(): void
{
    if (wpf2b_addon_blocklist_fs_is_parent_active_and_loaded()) {
        // 5.4+ floor; hooks plugins-screen row when the parent is too old or missing.
        if (!VersionTest::test_row(['5.4'], 'Blocklist', WP_FAIL2BAN_ADDON_BLOCKLIST_FILE)) {
            return;
        }

        if (!wpf2b_addon_blocklist_parent_supported()) {
            return;
        }

        global $wf_fs;

        // Set the permissions on the parent
        $wf_fs->add_filter('permission_list', function ($permissions) {
            global $wf_fs;

            $permissions['wpf2b-blocklist'] = [
                'id'         => 'wpf2b-blocklist',
                'icon-class' => 'dashicons dashicons-share',
                'label'      => $wf_fs->get_text_inline('Share WP fail2ban Events', 'wpf2b-blocklist'),
                'desc'       => $wf_fs->get_text_inline('Sharing events is what makes the Blocklist work', 'permissions-wpf2b-blocklist'),
                'priority'   => 16,
            ];
            return $permissions;
        });

        // Init Freemius.
        if (null === ($fs = wpf2b_addon_blocklist_fs())) {
            // parent lives somewhere weird
            // TODO: nice error message

        } else {
            $fs->add_filter('default_currency', function () {
                return 'gbp';
            });
            // Set custom icon
            $fs->add_filter('plugin_icon', function () {
                return __DIR__.'/assets/icon.png';
            });

            $fs->add_filter('show_delegation_option', '__return_false');
            $fs->add_filter('enable_per_site_activation', '__return_false');
            $fs->add_filter('redirect_on_activation', function ($true) {
                assert($true);
                fs_redirect(network_admin_url('admin.php?page=wp-fail2ban_addon_blocklist'));
            });

            // Signal that the add-on's SDK was initiated.
            do_action('wpf2b_addon_blocklist_fs_loaded');

            add_action('plugins_loaded', [get_init_class(), 'plugins_loaded__early'], 7);
        }

    } else {
        // Parent is inactive; activation hooks are already registered via functions.php.
    }
}

if (wpf2b_addon_blocklist_fs_is_parent_active_and_loaded()) {
    // If parent already included, init add-on.
    wpf2b_addon_blocklist_fs_init();
} elseif (wpf2b_addon_blocklist_fs_is_parent_active()) {
    // Init add-on only after the parent is loaded.
    add_action('wf_fs_loaded', __NAMESPACE__.'\wpf2b_addon_blocklist_fs_init');
} else {
    // Even though the parent is not activated, execute add-on for activation / uninstall hooks.
    wpf2b_addon_blocklist_fs_init();
}

Canonical::getInstance();

