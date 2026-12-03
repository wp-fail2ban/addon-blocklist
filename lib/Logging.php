<?php declare(strict_types=1);
/**
 * Logging wrapper
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

use WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 */
class Logging
{
    use SingletonTrait;

    /**
     * @since  3.0.0
     *
     * @param  int      $plugin_id
     * @param  int      $event_id
     * @param  string   $IP
     * @throws void
     * @return bool
     */
    public function wp_fail2ban_event(int $plugin_id, int $event_id, string $IP): bool
    {
        // tryGet is a null check — safe inside the REST POST IP loop.
        $port = Port::tryGet();

        return null !== $port
            && $port->logEvent($plugin_id, $event_id, $IP);
    }
}
