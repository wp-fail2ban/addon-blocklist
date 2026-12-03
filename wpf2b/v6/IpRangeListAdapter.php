<?php declare(strict_types=1);
/**
 * Wraps the 6.x parent IpRangeList
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\wpf2b\v6;

use WP_fail2ban\Addon\Blocklist\lib\IpRangeListBackend;
use WP_fail2ban\Plugin\lib\IpRangeList as ParentIpRangeList;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 */
final class IpRangeListAdapter implements IpRangeListBackend
{
    private ParentIpRangeList $inner;

    /**
     * @param string[]    $ranges
     * @param string|null $cacheTag
     */
    public function __construct(array $ranges, ?string $cacheTag = null)
    {
        $this->inner = new ParentIpRangeList($ranges, $cacheTag);
    }

    public function containsIP(string $ip): bool
    {
        return $this->inner->containsIP($ip);
    }

    public function containsBinaryIP(string $binIP, ?int $version = null): bool
    {
        return $this->inner->containsBinaryIP($binIP, $version);
    }

    /**
     * @throws \RuntimeException
     */
    public function offsetSet($offset, $value): void
    {
        $this->inner->offsetSet($offset, $value);
    }

    public function offsetExists($offset): bool
    {
        return $this->inner->offsetExists($offset);
    }

    /**
     * @throws \RuntimeException
     */
    public function offsetUnset($offset): void
    {
        $this->inner->offsetUnset($offset);
    }

    #[\ReturnTypeWillChange]
    public function offsetGet($offset)
    {
        return $this->inner->offsetGet($offset);
    }

    public function count(): int
    {
        return $this->inner->count();
    }

    public function rewind(): void
    {
        $this->inner->rewind();
    }

    #[\ReturnTypeWillChange]
    public function current()
    {
        return $this->inner->current();
    }

    #[\ReturnTypeWillChange]
    public function key()
    {
        return $this->inner->key();
    }

    public function next(): void
    {
        $this->inner->next();
    }

    public function valid(): bool
    {
        return $this->inner->valid();
    }
}
