<?php declare(strict_types=1);
/**
 * Local loopback probe of the Blocklist status endpoint
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore

/**
 * @phpstan-import-type HealthProbeResult from \WP_fail2ban\Addon\Blocklist\Types\BlocklistStatus
 */
class HealthProbe
{
    public const TRANSIENT = 'wp_fail2ban_addon_blocklist_health';
    public const TTL       = 3600;

    /**
     * @var HealthProbeResult|null
     */
    protected static $requestCache = null;

    /**
     * Cached probe result, if still fresh.
     *
     * @since  3.0.0
     *
     * @param  int $maxAge Seconds
     * @return HealthProbeResult|null
     */
    public static function cached(int $maxAge = self::TTL): ?array
    {
        /** @var HealthProbeResult|false $cached */
        $cached = get_site_transient(self::TRANSIENT);
        if (!is_array($cached) || !isset($cached['checked_at'], $cached['state'])) {
            return null;
        }
        if ((time() - intval($cached['checked_at'])) > $maxAge) {
            return null;
        }

        return $cached;
    }

    /**
     * Run the probe (or return a same-request / fresh cached result).
     *
     * @since  3.0.0
     *
     * @param  bool $force Bypass cache
     * @return HealthProbeResult
     */
    public static function run(bool $force = false): array
    {
        if (!$force && null !== static::$requestCache) {
            return static::$requestCache;
        }

        if (!$force && null !== ($cached = static::cached())) {
            return static::$requestCache = $cached;
        }

        $result = static::probe();
        set_site_transient(self::TRANSIENT, $result, self::TTL);
        return static::$requestCache = $result;
    }

    /**
     * Clear same-request cache (tests).
     *
     * @since  3.0.0
     *
     * @return void
     */
    public static function clearRequestCache(): void
    {
        static::$requestCache = null;
    }

    /**
     * @since  3.0.0
     *
     * @return HealthProbeResult
     */
    protected static function probe(): array
    {
        $base = [
            'state'       => 'unavailable',
            'rest'        => 'unknown',
            'auth'        => 'skipped',
            'date_header' => 'skipped',
            'checked_at'  => time(),
        ];

        $secrets = static::secretKeys();
        if (null === $secrets) {
            return $base;
        }

        $url  = rest_url('wp-fail2ban/v1/blocklist/status');
        $path = static::signPath($url);
        if (null === $path) {
            $base['state'] = 'inconclusive';
            return $base;
        }

        $unsigned = static::remoteGet($url, []);
        if (is_wp_error($unsigned)) {
            $base['state'] = 'inconclusive';
            return $base;
        }

        $unsignedCode = wp_remote_retrieve_response_code($unsigned);
        if (404 === $unsignedCode) {
            $base['state'] = 'needs_look';
            $base['rest']  = 'missing';
            return $base;
        }
        if (200 === $unsignedCode) {
            $base['state'] = 'needs_look';
            $base['rest']  = 'open';
            return $base;
        }
        if (401 !== $unsignedCode && 403 !== $unsignedCode) {
            $base['state'] = 'needs_look';
            $base['rest']  = 'error';
            return $base;
        }

        $base['rest'] = 'ok';

        $nonce            = time();
        $route            = RestRoute::getInstance();
        $sawTransportError = false;

        foreach ($secrets as $secret) {
            // sign()/hmac() urldecode()s base64, so '+' becomes space; urlencode for the wire
            // form extract_digest() expects (same as the BNS).
            $digest = urlencode($route->sign($secret, 'GET', $path, $nonce));
            $signed = static::remoteGet($url, [
                'Authentication' => 'WPf2b '.$digest,
                'Date'           => gmdate('D, d M Y H:i:s \G\M\T', $nonce),
            ]);

            if (is_wp_error($signed)) {
                $sawTransportError = true;
                continue;
            }

            if (static::responseIsStatusDocument($signed)) {
                $base['state']       = 'ready';
                $base['auth']        = 'ok';
                $base['date_header'] = 'ok';
                return $base;
            }

            // Date header may have been stripped (LiteSpeed); retry with ?nonce=
            $nonceUrl = add_query_arg('nonce', $nonce, $url);
            $retry    = static::remoteGet($nonceUrl, [
                'Authentication' => 'WPf2b '.$digest,
            ]);

            if (is_wp_error($retry)) {
                $sawTransportError = true;
                continue;
            }

            if (static::responseIsStatusDocument($retry)) {
                $base['state']       = 'ready';
                $base['auth']        = 'ok';
                $base['date_header'] = 'dropped';
                return $base;
            }
        }

        if ($sawTransportError) {
            $base['state'] = 'inconclusive';
            $base['auth']  = 'unknown';
            return $base;
        }

        $base['state'] = 'needs_look';
        $base['auth']  = 'rejected';
        return $base;
    }

    /**
     * Freemius install secrets used for BNS authentication.
     *
     * Same list as RestPermission::get_secret_keys(); null when none.
     *
     * @since  3.0.0
     *
     * @return array<string, string>|null
     */
    protected static function secretKeys(): ?array
    {
        try {
            $keys = RestRoute::getInstance()->get_secret_keys();
        } catch (\RuntimeException $e) {
            return null;
        }

        return $keys;
    }

    /**
     * Path used for HMAC (matches RestPermission::extract_url()).
     *
     * @since  3.0.0
     *
     * @param  string $url
     * @return string|null
     */
    protected static function signPath(string $url): ?string
    {
        $path = wp_parse_url($url, PHP_URL_PATH);
        if (!is_string($path) || '' === $path) {
            return null;
        }

        return rtrim($path, '/');
    }

    /**
     * @since  3.0.0
     *
     * @param  string                $url
     * @param  array<string, string> $headers
     * @return array<string, mixed>|\WP_Error
     */
    protected static function remoteGet(string $url, array $headers)
    {
        $headers = array_merge([
            'Cache-Control' => 'no-cache',
        ], $headers);

        // Match core loopback: forward Basic auth when PHP already has it.
        if (isset($_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW']) &&
            is_string($_SERVER['PHP_AUTH_USER']) &&
            is_string($_SERVER['PHP_AUTH_PW']))
        {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- forwarded as Basic auth; sanitize_text_field would corrupt passwords.
            $user = wp_unslash($_SERVER['PHP_AUTH_USER']);
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- forwarded as Basic auth; sanitize_text_field would corrupt passwords.
            $pass = wp_unslash($_SERVER['PHP_AUTH_PW']);
            if (is_string($user) && is_string($pass)) {
                $headers['Authorization'] = 'Basic '.base64_encode($user.':'.$pass);
            }
        }

        /** @var bool $sslverify */
        $sslverify = apply_filters('https_local_ssl_verify', false, $url);

        return wp_remote_get($url, [
            'cookies'   => [],
            'headers'   => $headers,
            'timeout'   => 10,
            'sslverify' => $sslverify,
        ]);
    }

    /**
     * @since  3.0.0
     *
     * @param  array<string, mixed> $response
     * @return bool
     */
    protected static function responseIsStatusDocument(array $response): bool
    {
        if (200 !== wp_remote_retrieve_response_code($response)) {
            return false;
        }

        $body = json_decode(wp_remote_retrieve_body($response), true);

        return BlocklistStatus::isDocument($body);
    }
}
