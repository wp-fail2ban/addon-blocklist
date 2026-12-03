<?php declare(strict_types=1);
/**
 * Parent major → Port class map
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 */
final class Ports
{
    /**
     * PHP stores numeric string keys as ints; callers still pass major as string.
     *
     * @var array<int|string, class-string<PortInterface>>
     */
    public const MAP = [
        '5' => v5\Port::class,
        '6' => v6\Port::class,
    ];

    public static function supports(string $major): bool
    {
        return isset(self::MAP[$major]);
    }

    /**
     * @throws \RuntimeException
     */
    public static function install(string $major): void
    {
        if (!self::supports($major)) {
            throw new \RuntimeException('Unsupported WP fail2ban version');
        }

        $class = self::MAP[$major];
        Port::set(new $class());
    }
}
