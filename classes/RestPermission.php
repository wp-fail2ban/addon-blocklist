<?php declare(strict_types=1);
/**
 * REST Permission
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.0.0
 */
namespace    com\wp_fail2ban\addons\Blocklist;

use          org\lecklider\charles\wordpress\wp_fail2ban\Syslog;

defined('ABSPATH') or exit;

/**
 * Handle REST Authentication.
 *
 * Abuse of a Trait to work around the lack of partial classes in PHP.
 *
 * @since  2.0.0
 */
trait RestPermission
{
    /**
     * @var stirng Last error
     * @since 2.0.0
     */
    public static $last_error_message = null;

    /**
     * Endpoint permission callback
     *
     * @since  1.0.0
     *
     * @param  \WP_REST_Request     $request
     * @return bool
     */
    public static function permission_callback(\WP_REST_Request $request): bool
    {
        self::$last_error_message = null;

        if (null === ($authentication = $request->get_header('authentication'))) {
            self::$last_error_message = '[A] No Authentication header';

        } elseif (null === ($digest = self::extract_digest($authentication))) {
            self::$last_error_message = '[B] Invalid Authentication header';

        } elseif (null === ($date = $request->get_header('date'))) {
            self::$last_error_message = '[C] No Date header';

        } elseif (false === ($nonce = strtotime($date))) {
            self::$last_error_message = "[D] Invalid Date header: $date";

        } elseif ($nonce > $_SERVER['REQUEST_TIME']+300) {
            self::$last_error_message = "[E] Date must be within 5 minutes of current server time; too new ($nonce)";

        } elseif ($nonce < $_SERVER['REQUEST_TIME']-300) {
            self::$last_error_message = "[F] Date must be within 5 minutes of current server time; too old ($nonce)";

        } else {
            try {
                switch ($request->get_method()) {
                    case 'GET':
                        return self::check_read_hmac($digest, $nonce); // @codeCoverageIgnore
                    case 'POST':
                        return self::check_write_hmac($digest, $nonce); // @codeCoverageIgnore
                    default:
                        self::$last_error_message = '[G] Invalid Method';
                        break;
                }
            } catch (\Exception $e) {
                self::$last_error_message = $e->getMessage(); // H
            }
        }
        Syslog::single(LOG_WARNING, sprintf('(%s) %s', WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG, self::$last_error_message));

        return false;
    }

    /**
     * Get the Freemius secret key
     *
     * @since  1.1.2    Check known slugs first; make public
     * @since  1.1.1    Handle differing slugs
     * @since  1.0.0
     *
     * @throws \RuntimeException
     *
     * @return string
     */
    public static function get_secret_key(): string
    {
        $opt   = \FS_Options::instance(WP_FS__ACCOUNTS_OPTION_NAME);
        $sites = $opt->get_option('sites');

        if (isset($sites['wpf2b-addon-blocklist'])) { // Free slug?
            $site = $sites['wpf2b-addon-blocklist'];

        } elseif (isset($sites['wp-fail2ban-addon-blocklist'])) { // Premium slug?
            $site = $sites['wp-fail2ban-addon-blocklist'];

        } else { // Last chance - whatever we're called now
            $slug  = plugin_basename(WP_FAIL2BAN_ADDON_BLOCKLIST_DIR);
            $site  = $sites[$slug] ?? null;
        }

        if (is_object($site)) {
            return $site->secret_key;

        } else {
            throw new \RuntimeException('Cannot find secret key');
        }
    }

    /**
     * Extract the digest.
     *
     * @since  1.0.0
     *
     * @param  string   $authentication
     * @return string|null
     */
    protected static function extract_digest(string $authentication): ?string
    {
        $parts = explode(' ', trim($authentication));

        return (2 === count($parts) && 'WPf2b' === $parts[0])
            ? urldecode($parts[1])
            : null;
    }

    /**
     * Strip the query string.
     *
     * @since  2.0.0    Use parse_url()
     * @since  1.0.0
     *
     * @param  string   $url
     * @return string
     */
    protected static function extract_url(string $url): string
    {
        return parse_url($url, PHP_URL_PATH);
    }

    /**
     * @since  1.0.0
     *
     * @param  string   $digest
     * @param  int      $nonce
     *
     * @return bool
     *
     * @codeCoverageIgnore
     */
    protected static function check_read_hmac(string $digest, int $nonce): bool
    {
        $sk   = self::get_secret_key();
        $url  = self::extract_url($_SERVER['REQUEST_URI']);
        $hmac = self::hmac($sk, 'GET', $url, $nonce);

        return ($digest === $hmac);
    }

    /**
     * @since  1.0.0
     *
     * @param  string   $digest
     * @param  int      $nonce
     *
     * @return bool
     *
     * @codeCoverageIgnore
     */
    protected static function check_write_hmac(string $digest, int $nonce): bool
    {
        if (is_null($body = file_get_contents('php://input'))) {
            return false;

        } else {
            $sk   = self::get_secret_key();
            $url  = self::extract_url($_SERVER['REQUEST_URI']);
            $hmac = self::hmac($sk, 'POST', $url, $nonce, $body);

            return ($digest === $hmac);
        }
    }

    /**
     * @since  1.0.0
     *
     * @param  string       $secret
     * @param  string       $method
     * @param  string       $url
     * @param  int|null     $nonce
     * @param  string       $message
     * @return string
     */
    protected static function hmac(string $secret, string $method, string $url, int $nonce = 0, string $message = ''): string
    {
        $data = join(':', [$method, $url, $nonce, $message]);
        $data = hash_hmac('sha256', $data, $secret, true);
        $data = base64_encode($data);

        return urldecode($data);
    }
}

