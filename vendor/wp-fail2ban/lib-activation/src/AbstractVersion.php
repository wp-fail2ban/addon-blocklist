<?php declare(strict_types=1);
/**
 * Shared version comparison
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
 * Shared parent-version comparison for VersionCheck and VersionTest.
 *
 * @since  2.1.0
 */
abstract class AbstractVersion
{
    /**
     * Check core plugin is new enough
     *
     * @since  2.1.0    Moved from VersionCheck
     * @since  1.0.0
     * @api
     *
     * @throws ActivationTooOldException
     * @throws ActivationNoParentException
     * @throws \UnderflowException
     *
     * @param  array<string>    $vers       Array of minimum versions; sorted, asc.
     * @param  string           $title      Plugin title.
     * @param  string|null      $test_ver   The version to test against.
     *
     * @return bool
     */
    public static function check_raw(array $vers, string $title, ?string $test_ver = null): bool
    {
        if (!is_null($test_ver)) {
            $wpf2b_ver = $test_ver;

        } elseif (defined('WP_FAIL2BAN_VER')) {
            // constant() so tests can stub via Patchwork without a real define.
            $wpf2b_ver = (string) constant('WP_FAIL2BAN_VER');

        } else {
            throw new ActivationNoParentException("<p><u>WP fail2ban {$title}</u> requires <u>WP fail2ban</u> to be enabled.</p>");
        }

        $verA = array_shift($vers);
        if (null === $verA) {
            throw new \UnderflowException();
        }

        try {
            if (version_compare($wpf2b_ver, $verA, '<')) {
                throw new \Exception($verA);
            }

            while (null !== ($verB = array_shift($vers))) {
                if (version_compare($wpf2b_ver, $verA, '>') &&
                    version_compare($wpf2b_ver, $verB, '<'))
                {
                    throw new \Exception($verB);
                }
                $verA = $verB;
            }

        } catch (\Exception $e) {
            throw new ActivationTooOldException(
                sprintf(
                    '<p><u>WP fail2ban %s</u> requires <u>WP fail2ban</u> version <b>%s</b> or later. The version installed is %s.</p>',
                    $title,
                    $e->getMessage(),
                    $wpf2b_ver
                )
            );
        }

        return true;
    }
}
