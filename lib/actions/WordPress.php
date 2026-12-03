<?php declare(strict_types=1);
/**
 * WP fail2ban Blocklist WordPress actions
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib\actions;

use          WP_fail2ban\Addon\Blocklist\lib\RestRoute;

defined('ABSPATH') or exit; // @codeCoverageIgnore


abstract class WordPress
{
    /**
     * Hook: rest_api_init
     *
     * @since 1.0.0
     *
     * @return void
     */
    public static function rest_api_init(): void
    {
        RestRoute::getInstance()->rest_api_init();
    }

    /**
     * Hook: rest_api_init
     *
     * For subsites
     *
     * @since 1.0.0
     *
     * @return void
     */
    public static function rest_api_init_teapot(): void
    {
        RestRoute::getInstance()->rest_api_init_teapot();
    }
}
