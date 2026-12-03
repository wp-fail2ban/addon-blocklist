<?php declare(strict_types=1);
/**
 * Shared port helpers
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b;

use WP_fail2ban\Addon\Blocklist\lib\EventIds;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Parent-agnostic helpers. Versioned ports supply the parent API and catalogues.
 *
 * @since  3.0.0
 */
abstract class AbstractPort implements PortInterface
{
    /**
     * {@inheritDoc}
     */
    public function getFail2banJailDir(): ?string
    {
        if (defined('WP_FAIL2BAN_INSTALL_PATH')) {
            $filter = trailingslashit(WP_FAIL2BAN_INSTALL_PATH).'jail.d';
            if (is_dir($filter)) {
                return $filter;
            }
        }

        foreach (['/etc/fail2ban/jail.d', '/usr/local/etc/fail2ban/jail.d'] as $jail) {
            if (is_dir($jail)) {
                return $jail;
            }
        }

        return null;
    }

    /**
     * {@inheritDoc}
     */
    public function getInterestingEvents(): array
    {
        return EventIds::interestingFor(EventIds::parentVersion());
    }

    /**
     * Normalise a Config ignore-IP value to a list of non-empty strings.
     *
     * @since  3.0.0
     *
     * @return list<string>
     */
    final protected static function normalizeIgnoreIps(mixed $ignore): array
    {
        if (is_array($ignore)) {
            $ips = [];
            foreach ($ignore as $ip) {
                if (is_string($ip) && '' !== $ip) {
                    $ips[] = $ip;
                }
            }

            return $ips;
        }
        if (is_string($ignore) && '' !== $ignore) {
            return array_values(array_filter(
                array_map('trim', explode(',', $ignore)),
                static fn (string $ip): bool => '' !== $ip
            ));
        }

        return [];
    }
}
