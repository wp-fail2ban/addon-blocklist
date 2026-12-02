<?php declare(strict_types=1);
/**
 * Functions
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */
namespace    com\wp_fail2ban\addons\Blocklist;

use          org\lecklider\charles\wordpress\wp_fail2ban\Config;
use          org\lecklider\charles\wordpress\wp_fail2ban\Syslog;
use          org\lecklider\charles\wordpress\wp_fail2ban\premium\WPf2b;

use function org\lecklider\charles\wordpress\wp_fail2ban\ip_in_range;
use function org\lecklider\charles\wordpress\wp_fail2ban\wf_fs;
use function org\lecklider\charles\wordpress\wp_fail2ban\feature\log_message;
use function org\lecklider\charles\wordpress\wp_fail2ban\premium\wp_fail2ban_event;

defined('ABSPATH') or exit;

/**
 *
 *
 */
abstract class RestRoute
{
    /**
     * @var int[] Interesting events
     */
    protected const EVENTS = [
        WPF2B_EVENT_AUTH_FAIL,
        WPF2B_EVENT_AUTH_BLOCK_USER_ENUM,
        WPF2B_EVENT_AUTH_BLOCK_USERNAME_LOGIN,
        WPF2B_EVENT_AUTH_EMPTY_USER,
        WPF2B_EVENT_COMMENT_SPAM,
        WPF2B_EVENT_REST_AUTH_FAIL,
        WPF2B_EVENT_XMLRPC_BLOCKED,
        WPF2B_EVENT_XMLRPC_MULTI_AUTH_FAIL,
        WPF2B_EVENT_XMLRPC_PINGBACK,
        WPF2B_EVENT_XMLRPC_PINGBACK_ERROR,
        WPF2B_EVENT_XMLRPC_AUTH_FAIL
    ];

    /**
     * @var string[] Uninteresting IP ranges
     */
    protected const IPV4_RANGES = [
        '0.0.0.0/8',
        '10.0.0.0/8',
        '100.64.0.0/10',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.0.0.0/24',
        '192.0.2.0/24',
        '192.88.99.0/24',
        '192.168.0.0/16',
        '198.18.0.0/15',
        '198.51.100.0/24',
        '203.0.113.0/24',
        '224.0.0.0/4',
        '240.0.0.0/4',
        '255.255.255.255/32'
    ];

    public static $last_error_message = null;

    /**
     * @since  1.0.0
     *
     * @return bool
     */
    public static function rest_api_init(): bool
    {
        return register_rest_route('wp-fail2ban/v1', '/blocklist', [
            'methods'               => ['GET', 'POST'],
            'callback'              => __NAMESPACE__.'\RestRoute::route_callback',
            'permission_callback'   => __NAMESPACE__.'\RestRoute::permission_callback'
        ]);
    }

    /**
     * For subsites
     *
     * @since  1.0.0
     *
     * @return bool
     */
    public static function rest_api_init_teapot(): bool
    {
        return register_rest_route('wp-fail2ban/v1', '/blocklist', [
            'methods'   => ['GET'],
            'callback'  => __NAMESPACE__.'\RestRoute::route_callback_teapot',
            'permission_callback'   => '\__return_true'
        ]);
    }

    /**
     * /blocklist
     *
     * @since  1.0.0
     *
     * @return array
     *
     * @codeCoverageIgnore
     */
    public static function route_callback(\WP_REST_Request $request)
    {
        switch ($request->get_method()) {
            case 'GET':
                return self::handleGet($request);
            case 'POST':
                return self::handlePost($request);
            default:
                return false;
        }
    }

    /**
     * /blocklist
     *
     * Used for subsites
     *
     * @since  1.0.0
     *
     * @return void
     *
     * @codeCoverageIgnore
     */
    public static function route_callback_teapot(\WP_REST_Request $request): void
    {
        wp_die('Unavailable.', 'WP fail2ban Blocklist', 418);
    }

    /**
     * Helper: check if WPf2b is Premium version
     *
     * @since  1.0.0
     *
     * @return bool
     */
    protected static function can_use_premium_code(): bool
    {
        return (class_exists('org\lecklider\charles\wordpress\wp_fail2ban\premium\WPf2b', false) && WPf2b::can_use_premium_code());
    }

    /**
     * Update request stats
     *
     * @since  1.0.0
     *
     * @param  string   $method     GET|POST
     * @param  int      $n
     * @return bool
     */
    protected static function update_stats(string $method, int $n = 0): bool
    {
        $stats = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, WP_FAIL2BAN_ADDON_BLOCKLIST_STATS_DEFAULT);
        $stats['last'][$method] = [
            'time'      => time(),
            'entries'   => $n
        ];
        $requests   = $stats['total'][$method]['requests'] ?? 0;
        $entries    = $stats['total'][$method]['entries'] ?? 0;
        $stats['total'][$method] = [
            'requests'  => $requests + 1,
            'entries'   => $entries + $n
        ];
        return update_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, $stats);
    }

    /**
     * Encode events to wire format
     *
     * @since  1.0.0
     *
     * @param  array    $rows
     * @return string
     */
    protected static function encodeRows(array $rows): string
    {
        return array_reduce($rows, function ($carry, $row) {
            return $carry.Event::encode(intval($row->ut), intval($row->addr), intval($row->event));
        }, '');
    }

    protected static function handleGetPremium_SQL(int $last_id): string
    {
        global $wpdb;

        $events = join(',', self::EVENTS);
        $sql  = "SELECT ID, UNIX_TIMESTAMP(dt) AS ut, event, addr FROM `{$wpdb->base_prefix}fail2ban_log` WHERE";
        $sql .= (0 == $last_id)
            ? " event IN ($events) ORDER BY ID DESC"
            : " ID > $last_id AND event IN ($events) ORDER BY ID ASC";
        $sql .= " LIMIT 1000;";

        return $sql;
    }

    /**
     * Handle GET requests for WPf2b Premium
     *
     * @since  1.0.0
     *
     * @param  \WP_REST_Request     $request
     * @param  int                  &$last_id
     * @param  string               &$results
     * @param  int                  &$cur_time
     * @return void
     *
     * @SuppressWarnings(PHPMD.UnusedFormalParameter)
     */
    protected static function handleGetPremium(\WP_REST_Request $request, int &$last_id, string &$results, int &$cur_time): void
    {
        global $wpdb;

        if (is_array($rows = $wpdb->get_results(self::handleGetPremium_SQL($last_id)))) {
            if (count($rows)) {
                $results = self::encodeRows($rows);
            }
            if ($wpdb->query("SELECT MAX(ID), UNIX_TIMESTAMP() FROM `{$wpdb->base_prefix}fail2ban_log`;")) {
                $last_id  = $wpdb->get_var(null, 0);
                $cur_time = $wpdb->get_var(null, 1);
            } else {
                error_log($wpdb->last_error);
            }
        }
    }

    /**
     * Get SQL for reading events (Free version)
     *
     * @since  1.0.0
     *
     * @param  bool     $multisite  Force multisite
     * @return string
     */
    protected static function getSQL_ReadEvents(bool $multisite = false): string
    {
        global $wpdb;

        return (is_multisite() || $multisite)
            ? sprintf(
                "SELECT meta_value AS value FROM `{$wpdb->sitemeta}` WHERE meta_key = '%s' AND site_id = %d;",
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4,
                get_current_network_id()
            )
            : sprintf(
                "SELECT option_value AS value FROM `{$wpdb->options}` WHERE option_name = '%s';",
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4
            );
    }

    /**
     * Get SQL for clearing events (Free version)
     *
     * @since  1.0.0
     *
     * @param  bool     $multisite  Force multisite
     * @return string
     */
    protected static function getSQL_ClearEvents(bool $multisite = false): string
    {
        global $wpdb;

        return (is_multisite() || $multisite)
            ? sprintf(
                "UPDATE `{$wpdb->sitemeta}` SET meta_value = '' WHERE meta_key = '%s' AND site_id = %d;",
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4,
                get_current_network_id()
            )
            : sprintf(
                "UPDATE `{$wpdb->options}` SET option_value = '' WHERE option_name = '%s';",
                WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4
            );
    }

    /**
     * Handle GET requests for WPf2b Free
     *
     * @since  1.0.0
     *
     * @param  \WP_REST_Request     $request
     * @param  int                  &$last_id
     * @param  string               &$results
     * @param  int                  &$cur_time
     * @return void
     *
     * @SuppressWarnings(PHPMD.UnusedFormalParameter)
     */
    protected static function handleGetFree(\WP_REST_Request $request, int &$last_id, string &$results, int &$cur_time): void
    {
        global $wpdb;

        if (false === $wpdb->query('START TRANSACTION;')) {
            error_log(WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG.': Failed to start transaction');

        } else {
            try {
                $sql = self::getSQL_ReadEvents();

                /**
                 * Bail if the query fails
                 */
                if (null === ($row = $wpdb->get_row($sql))) {
                    throw new \Exception('Failed to get events; '.$sql.' '.$wpdb->last_error);

                /**
                 * Exit if there are no events
                 */
                } elseif (0 == strlen($row->value)) {
                    self::update_stats('GET', 0);

                /**
                 * Exit if we're being called from blocklist development
                 */
                } elseif ($request->get_param('devel')) {
                    // noop

                } else {
                    $results = $row->value;

                    $sql = self::getSQL_ClearEvents();

                    if (!$wpdb->query($sql)) { // includes no rows updated
                        throw new \Exception('Failed to empty event list');
                    }
                }
                $wpdb->query('COMMIT;');

            } catch (\Exception $e) {
                error_log(WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG.': '.$e->getMessage());
                $wpdb->query('ROLLBACK;');
            }
        }
    }

    /**
     * Process GET request
     *
     * @since  1.0.0
     *
     * @param  \WP_REST_Request     $request
     * @return array
     */
    protected static function handleGet(\WP_REST_Request $request): array
    {
        $results = '';
        $last_id = intval($request->get_param('last_id'));
        $cur_time = 0;

        if (self::can_use_premium_code()) {
            self::handleGetPremium($request, $last_id, $results, $cur_time);

        } else {
            self::handleGetFree($request, $last_id, $results, $cur_time);
        }

        self::update_stats('GET', intval(strlen($results ?? '')/16));

        return [
            'last_id' => intval($last_id),
            'events' => [
                'ip4' => $results ?? '',
                'ip6' => ''
            ],
            'time' => intval($cur_time) ?? time()
        ];
    }

    /**
     * Helper: get Facility for POST handling
     *
     * @since  1.0.1
     *
     * @param  bool     $customJail
     * @param  array    $args
     *
     * @return string
     */
    protected static function getPostFacility(bool $customJail, array $args): string
    {
        if ($customJail) {
            $cls = strtoupper($args['class']);
            $facility = "WP_FAIL2BAN_PLUGIN_{$cls}_LOG";
        } else {
            $facility = 'WP_FAIL2BAN_AUTH_LOG';
        }

        return $facility;
    }

    /**
     * Helper: get message format for POST handling
     *
     * @since  1.0.1
     *
     * @param  bool     $customJail
     * @param  array    $args
     *
     * @return string
     */
    protected static function getPostMessage(bool $customJail, array $args): string
    {
        $msg  = ($customJail)
            ? '('.WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG.') '
            : '';
        $msg .= $args['message'];

        return $msg;
    }

    /**
     * Process POST request
     *
     * @since  1.0.0
     *
     * @param  \WP_REST_Request     $request
     * @return bool
     */
    protected static function handlePost(\WP_REST_Request $request): bool
    {
        $IPs = [];

        if (is_string($hard = $request->get_param('hard'))) {
            if (count($IPs = self::decodeIPs($hard))) {
                global $wp_fail2ban;

                $args       = $wp_fail2ban['plugins'][WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG]['messages']['wpbl_block_hard'];
                $customJail = Config::get('WP_FAIL2BAN_ADDON_BLOCKLIST_CUSTOM_JAIL');
                $facility   = self::getPostFacility($customJail, $args);
                $msg        = self::getPostMessage($customJail, $args);

                $log = Syslog::open($facility);
                if ($is_premium = (self::can_use_premium_code())) {
                    $event = [
                        'event'     => $args['event_id'],
                        'plugin'    => $wp_fail2ban['plugins'][WP_FAIL2BAN_ADDON_BLOCKLIST_MESSAGE_SLUG]['id']
                    ];
                }

                foreach ($IPs as $IP) {
                    if ($log) {
                        Syslog::write($args['priority'], $msg, $IP);
                    }

                    if ($is_premium) {
                        $event['remote_addr'] = $IP;
                        wp_fail2ban_event($event);
                    }
                }
                if ($log) {
                    Syslog::close();
                }
            }
        }

        return self::update_stats('POST', count($IPs));
    }

    /**
     * Unpack IPs from binary network order
     *
     * @since  1.0.0
     *
     * @param  string   $encodedIPs
     * @return array
     */
    protected static function decodeIPs(string $encodedIPs): array
    {
        $IPs = [];

        if (strlen($encodedIPs)) {
            $rawIPs = base64_decode($encodedIPs);
            $netIPs = str_split($rawIPs, 4);
            $ignore = Config::get('WP_FAIL2BAN_ADDON_BLOCKLIST_IGNORE_IPS');
            if (empty($ignore)) {
                $ignore = [];
            } elseif (is_string($ignore)) {
                $ignore = explode(',', $ignore);
            }
            $ignIPs = array_merge(self::IPV4_RANGES, $ignore);

            if ($rawIPs != $netIPs[0]) {
                foreach ($netIPs as $netIP) {
                    $up = unpack('Nip', $netIP);
                    if (!ip_in_range($up['ip'], $ignIPs)) {
                        $IPs[] = long2ip($up['ip']);
                    }
                }
            }
        }

        return $IPs;
    }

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
            self::$last_error_message = '[A] nothing to work with';

        } elseif (null === ($digest = self::extract_digest($authentication))) {
            self::$last_error_message = '[B] something bogus to work with';

        } elseif (null === ($date = $request->get_header('date'))) {
            self::$last_error_message = '[C] no date header';

        } elseif (false === ($nonce = strtotime($date))) {
            self::$last_error_message = "[D] bogus date header: $date";

        } elseif ($nonce > $_SERVER['REQUEST_TIME']+300) {
            self::$last_error_message = "[E] date must be within 5 minutes of current server time; too new ($nonce)";

        } elseif ($nonce < $_SERVER['REQUEST_TIME']-300) {
            self::$last_error_message = "[F] date must be within 5 minutes of current server time; too old ($nonce)";

        } else {
            try {
                switch ($request->get_method()) {
                    case 'GET':
                        return self::check_read_hmac($digest, $nonce); // @codeCoverageIgnore
                    case 'POST':
                        return self::check_write_hmac($digest, $nonce); // @codeCoverageIgnore
                    default:
                        self::$last_error_message = '[G] some other request method we don\'t handle';
                        break;
                }
            } catch (\Exception $e) {
                self::$last_error_message = $e->getMessage(); // H
            }
        }
        if (defined('WP_DEBUG') && WP_DEBUG) {
            error_log(self::$last_error_message);
        }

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
     * @since  1.0.0
     *
     * @param  string   $url
     * @return string
     */
    protected static function extract_url(string $url): string
    {
        $parts = explode('?', $url);

        return $parts[0];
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

