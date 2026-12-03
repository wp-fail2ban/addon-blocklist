<?php declare(strict_types=1);
/**
 * Parent-agnostic IP address
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Built inside a Port from the parent IP type.
 *
 * @since  3.0.0
 */
final class Address implements \Stringable
{
    /**
     * @since  3.0.0
     */
    public function __construct(
        private readonly string $ip,
        private readonly ?int $version
    ) {
    }

    /**
     * @since  3.0.0
     */
    public function getVersion(): ?int
    {
        return $this->version;
    }

    /**
     * @since  3.0.0
     */
    public function __toString(): string
    {
        return $this->ip;
    }
}
