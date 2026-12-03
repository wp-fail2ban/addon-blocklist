<?php declare(strict_types=1);
/**
 * IP Encoder
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore


class Encoder extends Coder
{
    use SingletonTrait;

    /**
     * Backward-compatible Encode event for storage
     *
     * @since  2.0.0    Rename
     * @since  0.9.4    Skip 0.0.0.0
     * @since  1.0.0
     *
     * @param  int      $time   UNIX time
     * @param  string   $ip     IPv4 address
     * @param  int      $id     Event ID
     *
     * @return string|null
     */
    public function encode4(int $time, string $ip, int $id): ?string
    {
        $lIP = ip2long($ip);
        if (false === $lIP) {
            return null;
        }

        return base64_encode(pack('NNN', $time, $lIP, $id));
    }

    /**
     * Encode event for storage
     *
     * @since  2.0.0
     *
     * @param  int      $time   UNIX time
     * @param  string   $ip     IP address
     * @param  int      $id     Event ID
     *
     * @throws void
     *
     * @return string|null
     */
    public function encode46(int $time, string $ip, int $id): ?string
    {
        /** @var IpRangeList|false|null $irl */
        static $irl = null;

        if (null === $irl) {
            try {
                $irl = new IpRangeList(array_merge(Coder::IPV4_RANGES, Coder::IPV6_RANGES));
            } catch (\RuntimeException $e) {
                $irl = false;
            }
        }

        if (false === $irl) {
            return null;
        }

        $inet = inet_pton($ip);
        if (false === $inet) {
            return null;
        }

        if ($irl->containsBinaryIP($inet)) {
            return null;
        }

        return base64_encode(pack('Na*N', $time, $inet, $id));
    }
}
