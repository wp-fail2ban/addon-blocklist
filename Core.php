<?php declare(strict_types=1);
/**
 * Core
 *
 * Soft-fail handlers kept here until those parent hooks are re-enabled in the
 * port catalogue. Empty-username auth is registered via RecordEvent.
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */
namespace    WP_fail2ban\Addon\Blocklist;

use          WP_fail2ban\Addon\Blocklist\lib\Event;
use          WP_fail2ban\Addon\Blocklist\lib\EventIds;
use          WP_fail2ban\Addon\Blocklist\lib\SingletonTrait;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 */
class Core
{
    use SingletonTrait;

    /**
     * Hook: wp_login_failed
     *
     * @since  3.0.0    Add $error
     * @since  1.0.0
     *
     * @param  string       $username
     * @param  \WP_Error    $error
     * @param  bool|null    $log_status
     * @return bool
     */
    public function wp_login_failed(string $username, ?\WP_Error $error = null, ?bool $log_status = null): bool
    {
        global $wp_xmlrpc_server;

        if (defined('REST_REQUEST')) { // C
            $event  = EventIds::REST_AUTH_FAIL;
        } elseif ($wp_xmlrpc_server) { // B
            $event  = EventIds::XMLRPC_AUTH_FAIL;
        } else { // A
            $event  = EventIds::AUTH_FAIL;
        }

        return Event::save($event);
    }

    /**
     * Hook: lostpassword_post
     *
     * @todo   Implementation
     * @since  3.0.0
     *
     * @param  \WP_Error        $errors
     * @param  \WP_User|false   $user_data  WP_User object if found, false if the user does not exist.
     * @return bool
     */
    public function lostpassword_post(\WP_Error $errors, $user_data): bool
    {
        return true;
    }
}
