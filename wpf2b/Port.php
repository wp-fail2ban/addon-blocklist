<?php declare(strict_types=1);
/**
 * Parent port registry
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Holds the installed parent port for the running request.
 *
 * @since  3.0.0
 */
abstract class Port
{
    /**
     * @var PortInterface|null
     */
    private static $instance = null;

    /**
     * @since  3.0.0
     *
     * @param  PortInterface    $port
     * @return void
     */
    public static function set(PortInterface $port): void
    {
        self::$instance = $port;
    }

    /**
     * @since  3.0.0
     *
     * @throws \RuntimeException
     * @return PortInterface
     */
    public static function get(): PortInterface
    {
        if (null === self::$instance) {
            throw new \RuntimeException('Parent port not installed');
        }

        return self::$instance;
    }

    /**
     * Soft lookup for callers that can proceed without a parent port.
     *
     * Prefer this over try/catch around get() on hot paths.
     *
     * @since  3.0.0
     *
     * @return PortInterface|null
     */
    public static function tryGet(): ?PortInterface
    {
        return self::$instance;
    }

    /**
     * @since  3.0.0
     *
     * @return bool
     */
    public static function isInstalled(): bool
    {
        return null !== self::$instance;
    }
}
