<?php declare(strict_types=1);
/**
 * IP Range List
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

use WP_fail2ban\Addon\Blocklist\wpf2b\Port;

/**
 * @template-implements \ArrayAccess<int, object>
 * @template-implements \Iterator<int, object>
 */
class IpRangeList implements \ArrayAccess, \Countable, \Iterator
{
    /**
     * @var IpRangeListBackend
     */
    protected IpRangeListBackend $ipRangeList;

    /**
     * @since  3.0.0
     *
     * @param  string[]     $ranges
     * @param  string|null  $cacheTag
     * @throws \RuntimeException
     */
    public function __construct(array $ranges, ?string $cacheTag = null)
    {
        $this->ipRangeList = Port::get()->createIpRangeList($ranges, $cacheTag);
    }

    /**
     * Does the range contain the IP?
     *
     * @since  3.0.0
     *
     * @param  string   $ip
     * @throws \InvalidArgumentException
     * @throws \RuntimeException
     * @return bool
     */
    public function containsIP(string $ip): bool
    {
        return $this->ipRangeList->containsIP($ip);
    }

    /**
     * Does the range contain the IP? (Binary)
     *
     * @since  3.0.0
     *
     * @param  string       $binIP
     * @param  int|null     $version
     * @throws void
     * @return bool
     */
    public function containsBinaryIP(string $binIP, ?int $version = null): bool
    {
        return $this->ipRangeList->containsBinaryIP($binIP, $version);
    }

    /**
     * @since  3.0.0
     *
     * @param  mixed    $offset
     * @param  mixed    $value
     * @throws \RuntimeException
     */
    public function offsetSet($offset, $value): void
    {
        throw new \RuntimeException('Lists are read-only');
    }

    /**
     * @since  3.0.0
     *
     * @param  int  $offset
     * @return bool
     */
    public function offsetExists($offset): bool
    {
        return $this->ipRangeList->offsetExists($offset);
    }

    /**
     * @since  3.0.0
     *
     * @param  mixed    $offset
     * @throws \RuntimeException
     */
    public function offsetUnset($offset): void
    {
        throw new \RuntimeException('Lists are read-only');
    }

    /**
     * @since  3.0.0
     *
     * @param  int  $offset
     * @return object|null
     */
    #[\ReturnTypeWillChange]
    public function offsetGet($offset)
    {
        return $this->ipRangeList->offsetGet($offset);
    }

    /**
     * @since  3.0.0
     *
     * @return int<0, max>
     */
    public function count(): int
    {
        $n = $this->ipRangeList->count();
        assert($n >= 0);

        return $n;
    }

    /**
     * @since  3.0.0
     */
    public function rewind(): void
    {
        $this->ipRangeList->rewind();
    }

    /**
     * @since  3.0.0
     *
     * @return object
     */
    #[\ReturnTypeWillChange]
    public function current()
    {
        return $this->ipRangeList->current();
    }

    /**
     * @since  3.0.0
     *
     * @return int
     */
    #[\ReturnTypeWillChange]
    public function key()
    {
        return $this->ipRangeList->key();
    }

    /**
     * @since  3.0.0
     */
    public function next(): void
    {
        $this->ipRangeList->next();
    }

    /**
     * @since  3.0.0
     *
     * @return bool
     */
    public function valid(): bool
    {
        return $this->ipRangeList->valid();
    }
}
