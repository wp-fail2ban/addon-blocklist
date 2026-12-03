<?php declare(strict_types=1);
/**
 * Canonical updater.
 *
 * Uses the Plugin Update Checker already loaded by the main plugin.
 *
 * @package wpf2b-addon-blocklist
 * @since   3.1.0
 */
namespace    WP_fail2ban\Addon\Blocklist;

use          WP_fail2ban\Addon\Blocklist\lib\SingletonTrait;

defined('ABSPATH') or exit; // @codeCoverageIgnore

class Canonical
{
    use SingletonTrait;

    /**
     * Plugin Update Checker factory loaded by the main plugin.
     */
    private const PUC_FACTORY = 'YahnisElsts\\PluginUpdateChecker\\v6\\PucFactory';

    /**
     * @since  3.1.0
     *
     * @return void
     */
    protected function initialize(): void
    {
        // Main plugin registers its checker on plugins_loaded at priority 7.
        add_action('plugins_loaded', [$this, 'plugins_loaded__earlier'], 8);
    }

    /**
     * Check if the site is installed with Composer.
     *
     * @since  3.1.0
     *
     * @return bool
     */
    protected function has_composer(): bool
    {
        if (defined('WP_FAIL2BAN_USING_COMPOSER')) {
            try {
                $using_composer = constant('WP_FAIL2BAN_USING_COMPOSER');
            } catch (\Error $e) {
                $using_composer = false;
            }
        } else {
            $using_composer = false;
        }
        if ($using_composer && (true === $using_composer || is_string($using_composer))) {
            return true;
        }

        $dirs = [
            WP_PLUGIN_DIR,
            WP_CONTENT_DIR,
            ABSPATH,
            dirname(ABSPATH)
        ];

        foreach ($dirs as $dir) {
            if (file_exists("{$dir}/composer.json")) {
                return true;
            }
        }
        return false;
    }

    /**
     * @since  3.1.0
     *
     * @return bool
     */
    protected function has_aspireupdate(): bool
    {
        return class_exists('AspireUpdate\Controller', false);
    }

    /**
     * @since  3.1.0
     *
     * @return bool
     */
    protected function has_gitupdater(): bool
    {
        return class_exists('Fragen\Git_Updater\Bootstrap', false);
    }

    /**
     * @since  3.1.0
     *
     * @param  string $version
     * @return bool
     */
    protected function is_prerelease(string $version): bool
    {
        return false === strpos($version, '-');
    }

    /**
     * Hook: plugins_loaded
     *
     * @since  3.1.0
     *
     * @return void
     */
    public function plugins_loaded__earlier(): void
    {
        if ($this->has_composer() ||
            $this->has_aspireupdate() ||
            $this->has_gitupdater())
        {
            return;
        }

        $factory = self::PUC_FACTORY;
        if (!class_exists($factory, true)) {
            $this->register_manual_update_row();
            return;
        }

        $checker = $factory::buildUpdateChecker(
            'https://github.com/wp-fail2ban/addon-blocklist/',
            WP_FAIL2BAN_ADDON_BLOCKLIST_FILE,
            'wpf2b-addon-blocklist'
        );

        if ($this->is_prerelease(WP_FAIL2BAN_ADDON_BLOCKLIST_VER) &&
            $checker instanceof \YahnisElsts\PluginUpdateChecker\v6p0\Vcs\BaseChecker)
        {
            $checker->setBranch('master');
        }

        $this->remove_freemius_unlicensed_update_rewrite();
    }

    /**
     * Plugins-row message when the main plugin has not loaded the update checker.
     *
     * @since  3.1.0
     *
     * @return void
     */
    protected function register_manual_update_row(): void
    {
        $basename = plugin_basename(WP_FAIL2BAN_ADDON_BLOCKLIST_FILE);
        add_action("after_plugin_row_{$basename}", [$this, 'after_plugin_row'], 10, 2);
    }

    /**
     * @since  3.1.0
     *
     * @param  string               $file
     * @param  array<string, mixed> $plugin_data
     * @return void
     */
    public function after_plugin_row(string $file, array $plugin_data): void
    {
        if (!function_exists('_get_list_table')) {
            return;
        }

        $table = _get_list_table('WP_Plugins_List_Table');
        if (!is_object($table) || !method_exists($table, 'get_column_count')) {
            return;
        }

        $columns = $table->get_column_count();

        echo '<tr class="plugin-update-tr active"><td colspan="'.esc_attr((string) $columns).'" class="plugin-update colspanchange"><div class="update-message notice inline notice-warning notice-alt"><p>';
        echo esc_html__('Updates must be checked manually.', 'wpf2b-addon-blocklist');
        echo '</p></div></td></tr>';
    }

    /**
     * Stop Freemius turning "Update now" into "Buy a license" when this copy
     * follows GitHub and has no active license.
     *
     * @since  3.1.0
     *
     * @return void
     */
    protected function remove_freemius_unlicensed_update_rewrite(): void
    {
        $fn = 'WP_fail2ban\\Addon\\Blocklist\\Freemius\\wpf2b_addon_blocklist_fs';
        if (!function_exists($fn) || !class_exists('FS_Plugin_Updater', false)) {
            return;
        }

        $fs = $fn();
        if (!$fs instanceof \Freemius) {
            return;
        }
        if ($fs->has_any_active_valid_license()) {
            return;
        }

        $updater = \FS_Plugin_Updater::instance($fs);
        $basename = $fs->get_plugin_basename();

        remove_action("after_plugin_row_{$basename}", [$updater, 'catch_plugin_update_row'], 9);
        remove_action("after_plugin_row_{$basename}", [$updater, 'edit_and_echo_plugin_update_row'], 11);
        remove_action('admin_head', [$updater, 'catch_plugin_information_dialog_contents']);
    }
}
