<?php declare(strict_types=1);
/**
 * Admin
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\admin;

use          WP_fail2ban\Addon\Blocklist\admin\menu\Addon;
use          WP_fail2ban\Addon\Blocklist\lib\RestRoute;
use          WP_fail2ban\Addon\Blocklist\lib\SingletonTrait;
use          WP_fail2ban\Addon\Blocklist\wpf2b\Port;
use          WP_fail2ban\Lib\LogoBox\LogoBox;

use function WP_fail2ban\Addon\Blocklist\Freemius\wpf2b_addon_blocklist_fs;
use function WP_fail2ban\Addon\Blocklist\Freemius\wpf2b_addon_blocklist_fs_is_ready;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @phpstan-import-type LogoBoxType from \WP_fail2ban\Lib\LogoBox\Types\LogoBox
 */
class Admin
{
    use SingletonTrait;

    protected function initialize(): void
    {
        // phpcs:disable Generic.Functions.FunctionCallArgumentSpacing
        add_action('admin_menu',         [$this, 'admin_menu'], PHP_INT_MAX);
        add_action('network_admin_menu', [$this, 'admin_menu'], PHP_INT_MAX);
        // phpcs:enable
    
        Settings::getInstance();
        Widgets::getInstance();
    }

    /**
     * Helper: Blocklist menu
     *
     * @since   0.9.6
     *
     * @return  void
     */
    public function admin_menu(): void
    {
        if (!is_multisite() || is_network_admin()) {
            if (is_string($hook = Addon::add_page('Blocklist', null, 'wp-fail2ban_addon_blocklist', $this->get_blocklist_callback()))) {
                add_action("load-$hook", function () {
                    wp_enqueue_style(
                        'wpf2b-admin',
                        plugins_url('admin/css/admin.css', WP_FAIL2BAN_FILE),
                        [],
                        WP_FAIL2BAN_ADDON_BLOCKLIST_VER
                    );
                    wp_enqueue_style(
                        'wp-fail2ban-logobox',
                        plugins_url('admin/css/logobox.css', WP_FAIL2BAN_ADDON_BLOCKLIST_FILE),
                        [],
                        WP_FAIL2BAN_ADDON_BLOCKLIST_VER
                    );
                });
            } else {
                // @todo Should we throw an exception here?
            }
        }
    }

    /**
     * Submenu callback
     *
     * @since   1.0.0
     *
     * @return  callable
     */
    protected function get_blocklist_callback()
    {
        global $wf_fs;
        
        if ($wf_fs instanceof \Freemius) { // Not sure how, but just in case
            $freemius_ready = wpf2b_addon_blocklist_fs_is_ready();

            if ($freemius_ready) {
                return [$this, 'splash'];

            } else {
                $wf_fs->add_filter('plugin_icon', function () {
                    return dirname(__DIR__).'/assets/icon.png';
                });
                $wf_fs->add_filter('connect_message', static function (): string {
                    $args = func_get_args();
                    $msg = $args[0] ?? null;
                    $first_name = $args[1] ?? null;
                    $plugin_name = $args[2] ?? null;
                    $user_login = $args[3] ?? null;
                    $link = $args[4] ?? null;
                    $freemius_link = $args[5] ?? null;
                    $is_gdpr_required = $args[6] ?? null;
                    if (!is_string($msg)
                        || !is_string($first_name)
                        || !is_string($plugin_name)
                        || !is_string($user_login)
                        || !is_string($link)
                        || !is_string($freemius_link)
                        || !is_bool($is_gdpr_required)
                    ) {
                        return is_string($msg) ? $msg : '';
                    }

                    return self::connect_message(
                        $msg,
                        $first_name,
                        $plugin_name,
                        $user_login,
                        $link,
                        $freemius_link,
                        $is_gdpr_required
                    );
                }, 10, 7);

                return [$wf_fs, '_connect_page_render'];
            }
        } else {
            return [$this, 'splash'];
        }
    }

    /**
     * Override Freemius connect message
     *
     * @since   1.0.0
     *
     * @param   string  $msg
     * @param   string  $first_name
     * @param   string  $plugin_name
     * @param   string  $user_login
     * @param   string  $link
     * @param   string  $freemius_link
     * @param   bool    $is_gdpr_required
     * @return  string
     */
    public static function connect_message(
        string $msg,
        string $first_name,
        string $plugin_name,
        string $user_login,
        string $link,
        string $freemius_link,
        bool $is_gdpr_required
    ): string {
        if ('wp-fail2ban_addon_blocklist' !== ($_GET['page'] ?? '')) {
            return $msg;
        }

        // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
        return <<<'HTML'
<p><b>WP fail2ban Blocklist</b> <em>requires</em> a connection to Freemius.</p>
<style>
p + p { margin-top: 0.5em !important; }
ul { list-style: disc; padding-left: 1em; }
li { font-size: 1.2em; margin-left: 1em; }
</style>
<hr>
<p>To work, the Blocklist Network Service <b>must</b> know:</p>
<ul>
<li>which sites are running the blocklist add-on,</li>
<li>which version is in use,</li>
<li>and a shared secret for secure communication.</li>
</ul>
<p>Freemius already provides all these, and <i>WP fail2ban</i> already uses Freemius; why reinvent the wheel?</p>
<p>Therefore, unlike the core <i>WP fail2ban</i> plugin, you <b>must</b> opt into Freemius for the blocklist to work.</p>
HTML;
    }

    /**
     * Admin page
     *
     * @since   1.0.0
     *
     * @throws void
     * @return  void
     */
    public function splash(): void
    {
        $utm = '?utm_source=addon-blocklist&utm_medium=about&utm_campaign='.WP_FAIL2BAN_ADDON_BLOCKLIST_VER;

        $logo_box = [
            'title'   => 'WP fail2ban Blocklist',
            'logo'    => plugins_url('assets/blocklist.svg', WP_FAIL2BAN_ADDON_BLOCKLIST_FILE),
            'version' => WP_FAIL2BAN_ADDON_BLOCKLIST_VER,
            'links'   => [
                'Blog'      => "https://addons.wp-fail2ban.com/blog/{$utm}",
                'Guide'     => "https://life-with.wp-fail2ban.com/add-ons/blocklist/{$utm}",
                'Reference' => 'https://docs.wp-fail2ban.com/projects/wp-fail2ban-blocklist/en/'.WP_FAIL2BAN_ADDON_BLOCKLIST_VER_MEDIUM."/{$utm}",
                'Support'   => "https://wp-fail2ban.com/support/{$utm}"
            ]
        ];
        ?>
<div class="wrap" id="wp-fail2ban">
  <div id="poststuff">
    <div id="post-body" class="metabox-holder columns-2">
      <div id="post-body-content">
        <div class="meta-box-sortables ui-sortable">
          <div class="postbox" id="1-0-0">
            <h2>Version <?=esc_html(WP_FAIL2BAN_ADDON_BLOCKLIST_VER)?></h2>
            <div class="inside">
              <section>
        <?php
        $port = Port::tryGet();
        if (null !== $port) {
            $port->readme(WP_FAIL2BAN_ADDON_BLOCKLIST_VER_SHORT, WP_FAIL2BAN_ADDON_BLOCKLIST_DIR.'/readme.txt');
        }
        ?>
              </section>
            </div>
          </div>
        </div>
      </div>
      <div id="postbox-container-1" class="postbox-container">
        <div class="meta-box-sortables">
          <?php self::renderLogoBox($logo_box); ?>
          <div class="postbox status">
            <div class="inside">
              <h3>Status</h3>
              <?php
              // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML built with escaped pieces in get_extra_spash_info().
              echo $this->get_extra_spash_info();
              ?>
            </div>
          </div>
        </div>
      </div>
    </div>
    &nbsp;
  </div>
</div>
        <?php
    }

    /**
     * Require and render this add-on's shipped logo box.
     *
     * @since  3.0.0
     *
     * @param  LogoBoxType $box
     *
     * @return void
     */
    protected static function renderLogoBox(array $box): void
    {
        if (!class_exists(LogoBox::class, false)) {
            require_once WP_FAIL2BAN_ADDON_BLOCKLIST_DIR.'/vendor/wp-fail2ban/lib-logobox/src/LogoBox.php';
        }
        if (class_exists(LogoBox::class, false)) {
            LogoBox::render($box);
        }
    }

    /**
     * Standard helper
     *
     * @since  1.1.2
     *
     * @return string
     */
    protected function get_extra_spash_info(): string
    {
        $html = '<p>';
        if (current_user_can('manage_options')) {
            try {
                RestRoute::getInstance()->get_secret_keys();
                $html .= sprintf(
                    '<span class="ok">%s</span>',
                    esc_html__('Secret Key OK.', 'wpf2b-addon-blocklist')
                );

            } catch (\RuntimeException $e) {
                if (null === ($fs = wpf2b_addon_blocklist_fs())) {
                    // how did we get here?!

                } elseif ($fs->can_use_premium_code()) {
                    // email support
                    $html .= sprintf(
                        '<span class="error"><b>%s</b></span>',
                        esc_html__('No Secret Key.', 'wpf2b-addon-blocklist')
                    );
                    $html .= '&nbsp;';
                    $html .= sprintf(
                        '<a href="%s&summary=%s">%s</a>.',
                        esc_url($fs->contact_url('technical_support', 'Error message in Summary box.')),
                        rawurlencode('No Secret Key found'),
                        esc_html__('Contact Support', 'wpf2b-addon-blocklist')
                    );

                } elseif ($fs->is_registered() && $fs->is_tracking_allowed()) {
                    // forum support
                    $html .= sprintf(
                        '<span class="error"><b>%s</b></span>',
                        esc_html__('No Secret Key.', 'wpf2b-addon-blocklist')
                    );
                    $html .= '&nbsp;';
                    $html .= sprintf(
                        '<a href="https://wp-fail2ban.com/support/" target="_blank">%s</a> <span class="dashicons dashicons-external"></span>',
                        esc_html__('Contact Support', 'wpf2b-addon-blocklist')
                    );

                } else {
                    $html .= esc_html__('Must opt in.', 'wpf2b-addon-blocklist');
                }
            }
        } else {
            $html .= esc_html__('Active.', 'wpf2b-addon-blocklist');
        }
        $html .= '</p>';

        return $html;
    }
}
