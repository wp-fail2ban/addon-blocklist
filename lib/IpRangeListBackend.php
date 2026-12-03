<?php declare(strict_types=1);
/**
 * Parent-agnostic IP range list surface
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * What {@see IpRangeList} needs from a parent range list. Ports wrap the
 * parent class so shared code never names it.
 *
 * @since  3.0.0
 *
 * @extends \ArrayAccess<int, object>
 * @extends \Iterator<int, object>
 * @template-extends \ArrayAccess<int, object>
 * @template-extends \Iterator<int, object>
 */
interface IpRangeListBackend extends \ArrayAccess, \Countable, \Iterator
{
    /**
     * @throws \InvalidArgumentException
     */
    public function containsIP(string $ip): bool;

    public function containsBinaryIP(string $binIP, ?int $version = null): bool;
}
