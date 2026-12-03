<?php declare(strict_types=1);
/**
 * IP Decoder
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

use          WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined('ABSPATH') or exit; // @codeCoverageIgnore


class Decoder extends Coder
{
    use SingletonTrait;

    /**
     * Unpack IPs from binary network order
     *
     * @since  2.0.0    Rename
     * @since  1.0.0
     *
     * @param  string   $encodedIPs
     * @throws \RuntimeException  When payload is not valid base64
     * @return list<string>
     */
    public function IPv4(string $encodedIPs): array
    {
        $IPs = [];

        if (0 < strlen($encodedIPs)) {
            if (is_string($rawIPs = base64_decode($encodedIPs, true))) {
                $netIPs = str_split($rawIPs, 4);
                $irl = $this->ignoreList(Coder::IPV4_RANGES);
                if (null !== $irl) {
                    $IPs = $this->filterIPs($netIPs, $irl);
                }
            } else {
                throw new \RuntimeException('Not base64');
            }
        }

        return $IPs;
    }

    /**
     * Unpack IPs from binary network order
     *
     * @since  2.0.0
     *
     * @param  string   $encodedIPs
     * @throws \RuntimeException  When payload is not valid base64
     * @return list<string>
     */
    public function IPv6(string $encodedIPs): array
    {
        $IPs = [];

        if (0 < strlen($encodedIPs)) {
            if (is_string($rawIPs = base64_decode($encodedIPs, true))) {
                $netIPs = str_split($rawIPs, 16);
                $irl = $this->ignoreList(Coder::IPV6_RANGES);
                if (null !== $irl) {
                    $IPs = $this->filterIPs($netIPs, $irl);
                }
            } else {
                throw new \RuntimeException('Not base64');
            }
        }

        return $IPs;
    }

    /**
     * Build the ignore-range list (Coder defaults + configured ignores).
     *
     * @since  3.0.0
     *
     * @param  list<string> $defaults
     * @throws void
     * @return IpRangeList|null
     */
    protected function ignoreList(array $defaults): ?IpRangeList
    {
        $port = Port::tryGet();
        if (null === $port) {
            return null;
        }

        try {
            return new IpRangeList(array_merge($defaults, $port->ignoreIps()));
        } catch (\RuntimeException $e) {
            return null;
        }
    }

    /**
     * Filter IPs
     *
     * @since  3.0.0
     *
     * @param  list<string> $netIPs
     * @param  IpRangeList  $irl
     * @throws void
     * @return list<string>
     */
    protected function filterIPs(array $netIPs, IpRangeList $irl): array
    {
        $IPs = [];

        foreach ($netIPs as $netIP) {
            if (!$irl->containsBinaryIP($netIP)) {
                if (is_string($ip = inet_ntop($netIP))) {
                    $IPs[] = $ip;
                }
            }
        }

        return $IPs;
    }
}
