<?php declare(strict_types=1);
/**
 * Version Test
 *
 * @package   wp-fail2ban/lib/activation
 * @author    Charles Lecklider <wordpress@invis.net>
 * @copyright 2021- Charles Lecklider
 * @license   AGPL-3.0-or-later
 * @since     2.1.0
 */

namespace WP_fail2ban\Lib\Activation;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Soft parent-version test: returns false instead of deactivating.
 *
 * @since  2.1.0
 */
abstract class VersionTest extends AbstractVersion
{
    /**
     * Test whether the parent is new enough.
     *
     * @since  2.1.0
     * @api
     *
     * @throws \UnderflowException
     *
     * @param  array<string>    $vers       Array of minimum versions; sorted, asc.
     * @param  string           $title      Plugin title.
     * @param  string|null      $test_ver   The version to test against.
     *
     * @return bool
     */
    public static function test(array $vers, string $title, ?string $test_ver = null): bool
    {
        try {
            return self::check_raw($vers, $title, $test_ver);

        } catch (ActivationNoParentException | ActivationTooOldException $e) {
            return false;
        }
    }

    /**
     * Test the parent version and hook a plugins-screen row on failure.
     *
     * @since  2.1.0
     * @api
     *
     * @throws \UnderflowException
     *
     * @param  array<string>    $vers   Array of minimum versions; sorted, asc.
     * @param  string           $title  Plugin title.
     * @param  string           $file   Main plugin file.
     *
     * @return bool
     */
    public static function test_row(array $vers, string $title, string $file): bool
    {
        try {
            return self::check_raw($vers, $title);

        } catch (ActivationNoParentException | ActivationTooOldException $e) {
            $basename = plugin_basename($file);
            $message  = $e->getMessage();

            add_action(
                "after_plugin_row_{$basename}",
                static function (string $plugin_file, array $plugin_data) use ($message): void {
                    self::after_plugin_row($message);
                },
                10,
                2
            );

            return false;
        }
    }

    /**
     * Plugins-row message for a failed version test.
     *
     * @since  2.1.0
     *
     * @param  string   $message    HTML message from the version exception.
     * @return void
     */
    protected static function after_plugin_row(string $message): void
    {
        $columns = _get_list_table('WP_Plugins_List_Table')->get_column_count();

        printf(
            '<tr class="plugin-update-tr active"><td colspan="%s" class="plugin-update colspanchange"><div class="update-message notice inline notice-warning notice-alt">%s</div></td></tr>',
            esc_attr((string) $columns),
            $message
        );
    }
}
