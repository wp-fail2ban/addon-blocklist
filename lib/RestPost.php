<?php declare(strict_types=1);
/**
 * REST POST
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

use WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Handle REST POST requests.
 *
 * Abuse of a Trait to work around the lack of partial classes in PHP.
 *
 * @since  2.0.0
 */
trait RestPost
{
    /**
     * Process POST request
     *
     * @since  1.0.0
     *
     * @param  \WP_REST_Request $request
     *
     * @throws void
     *
     * @return bool
     */
    protected function handlePost(\WP_REST_Request $request): bool
    {
        $n4 = $n6 = 0;
        $fields = $this->parseAuthenticatedBody();

        $hard = $fields['hard4'] ?? null;
        if (!is_string($hard)) {
            $hard = $fields['hard'] ?? null;
        }

        if (is_string($hard)) {
            try {
                $IPs = Decoder::getInstance()->IPv4($hard);
            } catch (\RuntimeException $e) {
                $IPs = [];
            }
            $n4 = count($IPs);
            $this->processDecodedIPs($IPs);
        }

        $hard6 = $fields['hard6'] ?? null;
        if (is_string($hard6)) {
            try {
                $IPs = Decoder::getInstance()->IPv6($hard6);
            } catch (\RuntimeException $e) {
                $IPs = [];
            }
            $n6 = count($IPs);
            $this->processDecodedIPs($IPs);
        }

        return RestRoute::update_stats('POST', 0, $n4, $n6);
    }

    /**
     * Decode operation fields from the HMAC-verified form body only.
     *
     * Permission already required application/x-www-form-urlencoded.
     * Query parameters are never consulted.
     *
     * @since  3.1.0
     *
     * @return array<string, mixed>
     */
    protected function parseAuthenticatedBody(): array
    {
        $body = $this->getAuthenticatedBody();
        if (!is_string($body)) {
            return [];
        }

        $parsed = [];
        parse_str($body, $parsed);

        $params = [];
        foreach ($parsed as $key => $value) {
            if (is_string($key)) {
                $params[$key] = $value;
            }
        }

        return $params;
    }

    /**
     * Process decoded IPv4/IPv6 IPs
     *
     * Setup failures are absorbed here; the per-IP loop uses Syslog/Logging
     * which resolve the port without try/catch.
     *
     * @since  2.0.0
     *
     * @param  list<string>    $IPs
     *
     * @throws void
     *
     * @return int
     */
    protected function processDecodedIPs(array $IPs): int
    {
        $i = 0;

        if (0 === count($IPs)) {
            return 0;
        }

        $port = Port::tryGet();
        if (null === $port) {
            return 0;
        }

        $customJail     = $port->customJail();
        $plugin_message = $port->getBlockHardMessage();
        if (null === $plugin_message) {
            return 0;
        }

        $logging    = Logging::getInstance();
        $syslog     = Syslog::getInstance();
        $is_premium = $this->can_use_premium_code();
        $facility   = $this->getPostFacility($customJail);
        $priority   = $plugin_message->priority;
        $message    = $this->getPostMessage($customJail, $plugin_message->message);
        if ($is_premium) {
            $plugin_id = $plugin_message->plugin_id;
            $event_id  = $plugin_message->event_id;
        }

        assert(!$is_premium || isset($plugin_id, $event_id));

        $log = $syslog->open($facility);
        try {
            foreach ($IPs as $IP) {
                if ($log) {
                    $syslog->write($priority, $message, $IP);
                }

                if ($is_premium) {
                    $logging->wp_fail2ban_event($plugin_id, $event_id, $IP);
                }

                $i++;
            }
        } finally {
            if ($log) {
                $syslog->close();
            }
        }

        return $i;
    }

    /**
     * Helper: get Facility for POST handling
     *
     * @since  3.0.0  Custom jail uses WP_FAIL2BAN_ADDON_BLOCKLIST_LOG
     * @since  1.0.1
     *
     * @param  bool     $customJail
     *
     * @return string
     */
    protected function getPostFacility(bool $customJail): string
    {
        return $customJail
            ? 'WP_FAIL2BAN_ADDON_BLOCKLIST_LOG'
            : 'WP_FAIL2BAN_AUTH_LOG';
    }

    /**
     * Helper: get message format for POST handling
     *
     * @since  1.0.1
     *
     * @param  bool     $customJail
     * @param  string   $message
     *
     * @return string
     */
    protected function getPostMessage(bool $customJail, string $message): string
    {
        $msg  = ($customJail)
            ? '('.WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG.') '
            : '';
        $msg .= $message;

        return $msg;
    }
}
