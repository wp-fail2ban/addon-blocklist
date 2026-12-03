<?php declare(strict_types=1);
/**
 * REST Permission
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

use          WP_fail2ban\Addon\Blocklist\wpf2b\Port;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Handle REST Authentication.
 *
 * Abuse of a Trait to work around the lack of partial classes in PHP.
 *
 * @since  2.0.0
 */
trait RestPermission
{
    use LastErrorTrait;

    /**
     * Raw POST body kept after a successful write HMAC.
     *
     * Cleared at the start of each permission check so a singleton cannot
     * reuse an earlier request's bytes.
     *
     * @since  3.1.0
     */
    protected ?string $authenticated_body = null;

    /**
     * Get the nonce
     *
     * Should be in the Date header, but also check query string because LiteSpeed doesn't pass the Date header.
     *
     * Could have used X-WP-Nonce but a) this is already stupid, and b) can't trust it wouldn't be fiddled with by something else
     *
     * @since  2.1.0
     *
     * @param  \WP_REST_Request $request
     * @return int|null
     */
    protected function get_nonce(\WP_REST_Request $request): ?int
    {
        if (null === ($date = $request->get_header('date'))) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- HMAC timestamp fallback for the Date header, not a WordPress form nonce.
            $rawNonce = $_GET['nonce'] ?? null;
            $nonce = is_string($rawNonce)
                ? sanitize_text_field(wp_unslash($rawNonce))
                : null;

            // LiteSpeed or nginx?
            if (null === $nonce || '' === $nonce) {
                self::set_last_error('[C1] No Date header, no nonce');
                $nonce = null;

            } elseif (is_numeric($nonce)) {
                $nonce = intval($nonce);

            } else {
                self::set_last_error('[C2] No Date header, invalid nonce');
                $nonce = null;
            }

        } elseif (false === ($nonce = strtotime($date))) {
            self::set_last_error("[D] Invalid Date header: $date");
            $nonce = null;
        }

        return $nonce;
    }

    protected function get_request_time(): int
    {
        return (is_numeric($time = $_SERVER['REQUEST_TIME'] ?? null))
            ? intval($time)
            : time();
    }

    /**
     * Endpoint permission callback
     *
     * @since  1.0.0
     *
     * @param  \WP_REST_Request $request
     * @return bool|\WP_Error
     */
    public function permission_callback(\WP_REST_Request $request)
    {
        self::clear_last_error();
        $this->authenticated_body = null;
        $request_time = $this->get_request_time();

        if (null === ($authentication = $request->get_header('authentication'))) {
            self::set_last_error('[A] No Authentication header');

        } elseif (null === ($digest = $this->extract_digest($authentication))) {
            self::set_last_error('[B] Invalid Authentication header');

        } elseif (null === ($nonce = $this->get_nonce($request))) {
            // last_error_message already set

        } elseif ($nonce > $request_time+300) {
            self::set_last_error("[E] Date must be within 5 minutes of current server time; too new ($nonce)");

        } elseif ($nonce < $request_time-300) {
            self::set_last_error("[F] Date must be within 5 minutes of current server time; too old ($nonce)");

        } elseif ($this->auth_digest_seen($digest)) {
            self::set_last_error('[J] Replayed Authentication');

        } else {
            try {
                switch ($request->get_method()) {
                    case 'GET':
                        // @codeCoverageIgnoreStart
                        if (!$this->check_read_hmac($digest, $nonce)) {
                            return false;
                        }

                        return $this->finish_authenticated($digest);
                        // @codeCoverageIgnoreEnd
                    case 'POST':
                        if (!$this->is_expected_post_content_type($request)) {
                            self::set_last_error('[I] Unexpected Content-Type');
                            Syslog::getInstance()->single(LOG_WARNING, sprintf('(%s) %s', WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG, self::get_last_error()));

                            return new \WP_Error(
                                'rest_forbidden',
                                self::get_last_error(),
                                ['status' => 403]
                            );
                        }

                        // @codeCoverageIgnoreStart
                        if (!$this->check_write_hmac($digest, $nonce, $request)) {
                            return false;
                        }

                        return $this->finish_authenticated($digest);
                        // @codeCoverageIgnoreEnd
                    default:
                        self::set_last_error('[G] Invalid Method');
                        break;
                }
            } catch (\Exception $e) {
                self::set_last_error($e->getMessage()); // H
            }
        }
        Syslog::getInstance()->single(LOG_WARNING, sprintf('(%s) %s', WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG, self::get_last_error()));

        return false;
    }

    /**
     * BNS POSTs application/x-www-form-urlencoded only.
     *
     * @since  3.1.0
     *
     * @param  \WP_REST_Request $request
     * @return bool
     */
    protected function is_expected_post_content_type(\WP_REST_Request $request): bool
    {
        $contentType = $request->get_content_type();

        return is_array($contentType)
            && isset($contentType['value'])
            && 'application/x-www-form-urlencoded' === $contentType['value'];
    }

    /**
     * Option name for a consumed Authentication digest (transient value row).
     *
     * @since  3.1.0
     *
     * @param  string $digest
     * @return string
     */
    protected function auth_digest_option_name(string $digest): string
    {
        return '_transient_wpf2b_bl_auth_'.hash('sha256', $digest);
    }

    /**
     * Companion timeout option for {@see auth_digest_option_name()}.
     *
     * @since  3.1.0
     *
     * @param  string $digest
     * @return string
     */
    protected function auth_digest_timeout_option_name(string $digest): string
    {
        return '_transient_timeout_wpf2b_bl_auth_'.hash('sha256', $digest);
    }

    /**
     * Resolved client IP for pairing with a claimed digest.
     *
     * Prefers the parent plugin's resolved address (proxy-aware). Same-IP reuse
     * of a MAC is ignored so the BNS is not blocked when it reissues a
     * second-resolution signature; a different IP is still a replay.
     *
     * @since  3.1.0
     *
     * @return string
     */
    protected function auth_client_ip(): string
    {
        $port = Port::tryGet();
        if (null !== $port) {
            $addr = $port->remoteAddr();
            if (null !== $addr) {
                return (string) $addr;
            }
        }

        $raw = $_SERVER['REMOTE_ADDR'] ?? null;

        return is_string($raw) ? $raw : '';
    }

    /**
     * Whether this digest was already accepted from a different client IP.
     *
     * @since  3.1.0
     *
     * @param  string $digest
     * @return bool
     */
    protected function auth_digest_seen(string $digest): bool
    {
        $stored = get_option($this->auth_digest_option_name($digest));
        if (false === $stored) {
            return false;
        }

        $ip = $this->auth_client_ip();

        return !is_string($stored) || '' === $ip || $stored !== $ip;
    }

    /**
     * Atomically claim a digest for this client IP, or allow same-IP reuse.
     *
     * Uses add_option (not set_transient) so an existing row cannot be overwritten
     * and an object-cache flush cannot reopen the window. Value is the resolved
     * client IP so the BNS may retry with the same MAC from the same egress.
     *
     * @since  3.1.0
     *
     * @param  string $digest
     * @return bool  True if this request won the claim or matches the stored IP
     */
    protected function claim_auth_digest(string $digest): bool
    {
        $ip   = $this->auth_client_ip();
        $name = $this->auth_digest_option_name($digest);

        if (add_option($name, $ip, '', false)) {
            add_option($this->auth_digest_timeout_option_name($digest), time() + 600, '', false);

            return true;
        }

        $stored = get_option($name);

        return is_string($stored) && '' !== $ip && $stored === $ip;
    }

    /**
     * After a successful HMAC, claim the digest or reject as a cross-IP replay.
     *
     * @since  3.1.0
     *
     * @param  string $digest
     * @return bool
     */
    protected function finish_authenticated(string $digest): bool
    {
        if ($this->claim_auth_digest($digest)) {
            return true;
        }

        $this->authenticated_body = null;
        self::set_last_error('[J] Replayed Authentication');
        Syslog::getInstance()->single(LOG_WARNING, sprintf('(%s) %s', WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG, self::get_last_error()));

        return false;
    }

    /**
     * Get the Freemius secret key
     *
     * @since  2.2.1    Refactor
     * @since  2.2.0    Add WP_FAIL2BAN_ADDON_BLOCKLIST_DEBUG_TRY_ALL_KEYS
     * @since  2.0.1    Return array of keys; rename
     * @since  1.1.2    Check known slugs first; make public
     * @since  1.1.1    Handle differing slugs
     * @since  1.0.0
     *
     * @throws \RuntimeException
     *
     * @return array<string, string>
     */
    public function get_secret_keys(): array
    {
        $keys  = [];
        $opt   = \FS_Options::instance(WP_FS__ACCOUNTS_OPTION_NAME);
        /** @var \FS_Site[] $sites */
        $sites = $opt->get_option('sites');
        $slug  = plugin_basename(WP_FAIL2BAN_ADDON_BLOCKLIST_FILE);

        foreach ($sites as $key => $site) {
            Debugger::message('%s => "%s"', $key, $site->secret_key);
            switch ($key) {
                case $slug:
                case 'wpf2b-addon-blocklist': // Free slug?
                case 'wp-fail2ban-addon-blocklist': // Premium slug?
                    $keys[$key] = $site->secret_key;
                    break;
                default:
                    if (defined('WP_FAIL2BAN_ADDON_BLOCKLIST_DEBUG_TRY_ALL_KEYS') &&
                        true === WP_FAIL2BAN_ADDON_BLOCKLIST_DEBUG_TRY_ALL_KEYS)
                    {
                        $keys[$key] = $site->secret_key;
                    }
                    break;
            }
        }

        if (0 === count($keys)) {
            throw new \RuntimeException('Cannot find secret key');
        }

        return $keys;
    }

    /**
     * Extract the digest.
     *
     * @since  1.0.0
     *
     * @param  string   $authentication
     * @return string|null
     */
    protected function extract_digest(string $authentication): ?string
    {
        $parts = explode(' ', trim($authentication));

        return (2 === count($parts) && 'WPf2b' === $parts[0])
            ? urldecode($parts[1])
            : null;
    }

    /**
     * Strip the query string.
     * 
     * @since  2.2.1    Trim trailing slash
     * @since  2.0.0    Use parse_url()
     * @since  1.0.0
     * @throws \RuntimeException  If the REQUEST_URI is not found, not a string or not a valid URL.
     *                            Shouldn't happen unless the server is b0rked.
     * @return string
     */
    protected function extract_url(): string
    {
        if (!array_key_exists('REQUEST_URI', $_SERVER)) {
            throw new \RuntimeException('Cannot find REQUEST_URI in $_SERVER');

        } elseif (!is_string($url = $_SERVER['REQUEST_URI'])) {
            throw new \RuntimeException('REQUEST_URI is not a string');

        } elseif (!is_string($url = wp_parse_url($url, PHP_URL_PATH))) {
            throw new \RuntimeException('REQUEST_URI is not a valid URL');

        } else {
            Debugger::message('Raw URL is "%s"', $url);

            $url = rtrim($url, '/');

            return $url;
        }
    }

    /**
     * @since  2.2.0    Add WP_FAIL2BAN_ADDON_BLOCKLIST_DEBUG
     * @since  2.0.1    Refactor for multiple keys
     * @since  1.0.0
     *
     * @param  string   $digest
     * @param  int      $nonce
     *
     * @throws \RuntimeException
     *
     * @return bool
     *
     * @codeCoverageIgnore
     */
    protected function check_read_hmac(string $digest, int $nonce): bool
    {
        $url = $this->extract_url();
        $sks = $this->get_secret_keys();

        Debugger::message('URL is "%s"', $url);

        foreach ($sks as $slug => $sk) {
            $hmac = $this->hmac($sk, 'GET', $url, $nonce);
            if ($digest === $hmac) {
                Debugger::message('Using secret key "%s"', $slug);
                return true;

            } else {
                Debugger::message('Not using secret key "%s" (%s != %s)', $slug, $digest, $hmac);
            }
        }

        Debugger::message('No matching secret key');

        return false;
    }

    /**
     * @since  3.1.0    Sign the request body already captured by WordPress
     * @since  2.0.1    Refactor for multiple keys
     * @since  1.0.0
     *
     * @param  string           $digest
     * @param  int              $nonce
     * @param  \WP_REST_Request $request
     *
     * @throws \RuntimeException
     *
     * @return bool
     *
     * @codeCoverageIgnore
     */
    protected function check_write_hmac(string $digest, int $nonce, \WP_REST_Request $request): bool
    {
        $body = $request->get_body();
        $sks  = $this->get_secret_keys();
        $url  = $this->extract_url();

        foreach ($sks as $sk) {
            $hmac = $this->hmac($sk, 'POST', $url, $nonce, $body);
            if ($digest === $hmac) {
                $this->authenticated_body = $body;
                return true;
            }
        }

        return false;
    }

    /**
     * Raw POST body that passed the write HMAC, or null.
     *
     * @since  3.1.0
     *
     * @return string|null
     */
    protected function getAuthenticatedBody(): ?string
    {
        return $this->authenticated_body;
    }

    /**
     * Public wrapper for HMAC signing (health probe / clients).
     *
     * @since  3.0.0
     *
     * @param  string $secret
     * @param  string $method
     * @param  string $url
     * @param  int    $nonce
     * @param  string $message
     * @return string
     */
    public function sign(string $secret, string $method, string $url, int $nonce = 0, string $message = ''): string
    {
        return $this->hmac($secret, $method, $url, $nonce, $message);
    }

    /**
     * @since  1.0.0
     *
     * @param  string       $secret
     * @param  string       $method
     * @param  string       $url
     * @param  int          $nonce
     * @param  string       $message
     * @return string
     */
    protected function hmac(string $secret, string $method, string $url, int $nonce = 0, string $message = ''): string
    {
        $data = join(':', [$method, $url, $nonce, $message]);
        Debugger::message('hmac data "%s"', $data);
        $data = hash_hmac('sha256', $data, $secret, true);
        $data = base64_encode($data);

        return urldecode($data);
    }
}

