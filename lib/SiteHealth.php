<?php declare(strict_types=1);
/**
 * WP fail2ban Blocklist Site Health
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   2.1
 * @php     7.4
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

use          WP_fail2ban\Addon\Blocklist\wpf2b\v6\admin\settings\autogen\Linker;
use function WP_fail2ban\Addon\Blocklist\Freemius\wpf2b_addon_blocklist_fs;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @phpstan-import-type MaxretryTestResultType from \WP_fail2ban\Addon\Blocklist\Types\lib\SiteHealth
 */
class SiteHealth
{
    const PREFIX = '[WP fail2ban Blocklist] ';

    /**
     * @var self|null
     */
    protected static $instance = null;

    /**
     * Cached maxretry Site Health result.
     *
     * @var array{}|MaxretryTestResultType|null
     */
    protected ?array $maxretryResult = null;

    /**
     * Whether maxretryResult has been computed for this instance.
     */
    protected bool $maxretryComputed = false;

    /**
     * Return an instance of the SiteHealth class, or create one if none exist yet.
     *
     * @since  2.1.0
     *
     * @return SiteHealth
     */
    public static function get_instance(): SiteHealth
    {
        if (null === self::$instance) {
            self::$instance = new SiteHealth();
        }
        return self::$instance;
    }

    /**
     * Should the maxretry jail check be skipped?
     *
     * Follows the core filter-skip constant and SiteHealth::should_skip_filters().
     *
     * @since  3.0.0
     *
     * @return bool
     */
    public static function should_skip_maxretry(): bool
    {
        if (defined('WP_FAIL2BAN_SITE_HEALTH_SKIP_FILTERS') && WP_FAIL2BAN_SITE_HEALTH_SKIP_FILTERS) {
            return true;
        }

        if (class_exists(\WP_fail2ban\Plugin\lib\SiteHealth::class, false)
            && \WP_fail2ban\Plugin\lib\SiteHealth::should_skip_filters()) {
            return true;
        }

        if (class_exists(\org\lecklider\charles\wordpress\wp_fail2ban\SiteHealth::class, false)
            && \org\lecklider\charles\wordpress\wp_fail2ban\SiteHealth::should_skip_filters()) {
            return true;
        }

        return false;
    }

    /**
     * Is parse_ini_file available (not missing and not disable_functions)?
     *
     * @since  3.0.0
     *
     * @return bool
     */
    public static function can_parse_ini_file(): bool
    {
        if (!function_exists('parse_ini_file')) {
            return false;
        }

        $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));

        return !in_array('parse_ini_file', $disabled, true);
    }

    /**
     * @see \WP_Site_Health::get_tests()
     *
     * @since  2.1.0
     *
     * @param  array<string, array<string, mixed>> $tests
     * @return array<string, array<string, mixed>>
     */
    public static function get_tests(array $tests): array
    {
        $instance = static::get_instance();

        $tests['direct']['wp_fail2ban_blocklist_secret_key'] = [
            'label' => 'WP fail2ban Blocklist secret key',
            'test' => [$instance, 'get_test_blocklist_secret_key']
        ];

        if (!static::should_skip_maxretry()) {
            $maxretry = $instance->get_test_blocklist_maxretry();
            if (isset($maxretry['status'])) {
                $tests['direct']['wp_fail2ban_blocklist_maxretry'] = [
                    'label' => 'WP fail2ban Blocklist maxretry',
                    'test' => [$instance, 'get_test_blocklist_maxretry']
                ];
            }
        }

        $tests['async']['wp_fail2ban_blocklist_rest'] = [
            'label'             => 'WP fail2ban Blocklist REST',
            'test'              => rest_url('wp-fail2ban/v1/blocklist/site-health/rest'),
            'has_rest'          => true,
            'async_direct_test' => [$instance, 'get_test_blocklist_rest'],
        ];
        $tests['async']['wp_fail2ban_blocklist_auth'] = [
            'label'             => 'WP fail2ban Blocklist authentication',
            'test'              => rest_url('wp-fail2ban/v1/blocklist/site-health/auth'),
            'has_rest'          => true,
            'async_direct_test' => [$instance, 'get_test_blocklist_auth'],
        ];

        return $tests;
    }

    /**
     * Permission for Site Health REST runners.
     *
     * @since  3.0.0
     *
     * @return bool
     */
    public static function rest_permission(): bool
    {
        return current_user_can('view_site_health_checks');
    }

    /**
     * REST callback: Blocklist REST connectivity test.
     *
     * @since  3.0.0
     *
     * @return array<string, string|array<string, string>>
     */
    public static function rest_test_rest(): array
    {
        return self::get_instance()->get_test_blocklist_rest();
    }

    /**
     * REST callback: Blocklist authentication test.
     *
     * @since  3.0.0
     *
     * @return array<string, string|array<string, string>>
     */
    public static function rest_test_auth(): array
    {
        return self::get_instance()->get_test_blocklist_auth();
    }

    /**
     * Can the status endpoint be reached and does it refuse unsigned requests?
     *
     * @since  3.0.0
     *
     * @return array<string, string|array<string, string>>
     */
    public function get_test_blocklist_rest(): array
    {
        $probe = HealthProbe::run();

        $results = [
            'status'      => 'recommended',
            'badge'       => [
                'label' => __('Security', 'wpf2b-addon-blocklist'),
                'color' => 'blue',
            ],
            'description' => sprintf(
                '<p>%s</p>',
                __('The Blocklist Network Service connects to this site over the REST API. This check confirms the status endpoint answers and refuses requests without a signature.', 'wpf2b-addon-blocklist')
            ),
            'actions'     => '',
            'test'        => 'wp_fail2ban_blocklist_rest',
        ];

        switch ($probe['rest']) {
            case 'ok':
                $results['label']  = __('The Blocklist status endpoint is reachable', 'wpf2b-addon-blocklist');
                $results['status'] = 'good';
                break;

            case 'missing':
                $results['label'] = __('The Blocklist status endpoint was not found', 'wpf2b-addon-blocklist');
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    __('Another plugin or server rule may be blocking or rewriting the REST API.', 'wpf2b-addon-blocklist')
                );
                break;

            case 'open':
                $results['label'] = __('The Blocklist status endpoint answered without requiring a signature', 'wpf2b-addon-blocklist');
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    __('Something may be interfering with REST authentication on this site.', 'wpf2b-addon-blocklist')
                );
                break;

            case 'error':
                $results['label'] = __('The Blocklist status endpoint returned an unexpected response', 'wpf2b-addon-blocklist');
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    __('Another plugin or server rule may be interfering with the REST API.', 'wpf2b-addon-blocklist')
                );
                break;

            default:
                $results['label'] = __('Could not confirm Blocklist REST connectivity from this server', 'wpf2b-addon-blocklist');
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    __('The server could not call its own address. That often happens even when an outside service can still connect.', 'wpf2b-addon-blocklist')
                );
                break;
        }

        $results['label'] = self::PREFIX.$results['label'];

        return $results;
    }

    /**
     * Does a request signed with the Freemius install keys succeed?
     *
     * @since  3.0.0
     *
     * @return array<string, string|array<string, string>>
     */
    public function get_test_blocklist_auth(): array
    {
        $probe = HealthProbe::run();

        $results = [
            'status'      => 'recommended',
            'badge'       => [
                'label' => __('Security', 'wpf2b-addon-blocklist'),
                'color' => 'blue',
            ],
            'description' => sprintf(
                '<p>%s</p>',
                __('The Blocklist Network Service signs requests with a shared secret. This check confirms a correctly signed request is accepted.', 'wpf2b-addon-blocklist')
            ),
            'actions'     => '',
            'test'        => 'wp_fail2ban_blocklist_auth',
        ];

        switch ($probe['auth']) {
            case 'ok':
                $results['label']  = __('Blocklist authentication is working', 'wpf2b-addon-blocklist');
                $results['status'] = 'good';
                if ('dropped' === $probe['date_header']) {
                    $results['description'] .= sprintf(
                        '<p>%s</p>',
                        __('The Date header did not reach WordPress; the nonce query-string fallback worked. That is fine, and matches hosts that strip the Date header.', 'wpf2b-addon-blocklist')
                    );
                }
                break;

            case 'rejected':
                $results['label'] = __('A signed Blocklist request was not accepted', 'wpf2b-addon-blocklist');
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    sprintf(
                        /* translators: %s: HTML link to WP fail2ban support */
                        __('Another plugin can interfere with request headers or authentication. See %s if this persists.', 'wpf2b-addon-blocklist'),
                        sprintf(
                            '<a href="https://wp-fail2ban.com/support/" target="_blank">%s</a> <span class="dashicons dashicons-external"></span>',
                            __('WP fail2ban support', 'wpf2b-addon-blocklist')
                        )
                    )
                );
                break;

            case 'skipped':
                $results['label'] = __('Blocklist authentication could not be tested yet', 'wpf2b-addon-blocklist');
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    __('Connect to Freemius so Blocklist has install keys, then run this check again.', 'wpf2b-addon-blocklist')
                );
                $results['actions'] = sprintf(
                    '<p><a href="%s">%s</a></p>',
                    network_admin_url('admin.php?page=wp-fail2ban_addon_blocklist'),
                    __('Open Blocklist', 'wpf2b-addon-blocklist')
                );
                break;

            default:
                $results['label'] = __('Could not confirm Blocklist authentication from this server', 'wpf2b-addon-blocklist');
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    __('The server could not complete a signed loopback request. That often happens even when an outside service can still connect.', 'wpf2b-addon-blocklist')
                );
                break;
        }

        $results['label'] = self::PREFIX.$results['label'];

        return $results;
    }

    /**
     * Is the wordpress-hard maxretry = 1? Or,
     * Is the wpf2b-blocklist-hard maxretry = 1?
     *
     * Bail out if we can't find fail2ban - WPf2b5 will handle that.
     * Results are computed once per instance and reused for registration.
     *
     * @since  2.1.0
     *
     * @throws void
     * @return array{}|MaxretryTestResultType    The test result.
     */
    public function get_test_blocklist_maxretry(): array
    {
        if ($this->maxretryComputed) {
            return $this->maxretryResult ?? [];
        }

        $this->maxretryResult = $this->compute_maxretry_result();
        $this->maxretryComputed = true;

        return $this->maxretryResult;
    }

    /**
     * Compute the maxretry Site Health result.
     *
     * @since  3.0.0
     *
     * @throws void
     * @return array{}|MaxretryTestResultType
     */
    protected function compute_maxretry_result(): array
    {
        $port = \WP_fail2ban\Addon\Blocklist\wpf2b\Port::tryGet();
        if (null === $port) {
            return [];
        }

        try {
            $results = [];

            $jail_d = $port->getFail2banJailDir();

            if (!is_null($jail_d)) {
                $jails = glob("{$jail_d}/*.conf");
                if (is_array($jails) && 0 < count($jails)) {
                    $results = [
                        'label'         => __('fail2ban appears to be configured to work with Blocklist', 'wpf2b-addon-blocklist'),
                        'status'        => 'critical',
                        'badge'         => [
                            'label' => __('Security', 'wpf2b-addon-blocklist'),
                            'color' => 'blue'
                        ],
                        'actions'       => '',
                        'test'          => 'wp_fail2ban_blocklist_maxretry',
                    ];

                    if (!static::can_parse_ini_file()) {
                        $results['label']       = __('Could not read fail2ban jail configuration', 'wpf2b-addon-blocklist');
                        $results['status']      = 'recommended';
                        $results['description'] = sprintf(
                            '<p>%s</p><p>%s</p>',
                            sprintf(
                                /* translators: %s: parse_ini_file */
                                __('The Blocklist maxretry check needs %s, which is not available on this server.', 'wpf2b-addon-blocklist'),
                                '<code>parse_ini_file()</code>'
                            ),
                            __('Ask your server administrator to confirm that fail2ban jails used with Blocklist have maxretry set to 1.', 'wpf2b-addon-blocklist')
                        );
                        $results['label'] = self::PREFIX.$results['label'];

                        return $results;
                    }

                    $merged_ini = [];
                    foreach ($jails as $jail) {
                        if (is_array($ini = parse_ini_file($jail, true, INI_SCANNER_RAW))) {
                            $merged_ini = array_merge($merged_ini, $ini);
                        }
                    }

                    $customJail = $port->customJail();

                    if ($customJail) {
                        if (is_null($maxretry = $this->ini_section_maxretry($merged_ini, 'wpf2b-blocklist-hard', $matching_section))) {
                            $results['label']       = __('No custom jail found', 'wpf2b-addon-blocklist');
                            $results['description'] = sprintf(
                                '<p>%s</p>',
                                __('WP fail2ban Blocklist is configured to use a custom jail, but no matching jail was found.', 'wpf2b-addon-blocklist')
                            );
                            $results['actions']     = sprintf(
                                '<p><a href="%s" target="_blank">%s</a> <span class="dashicons dashicons-external"></span></p>',
                                Linker::getDocUrl('configuration/fail2ban').'#custom-jail',
                                __('Read more about Custom Jails', 'wpf2b-addon-blocklist')
                            );

                        } elseif ($maxretry > 1) {
                            $results['label']       = __('maxretry must be set to 1', 'wpf2b-addon-blocklist');
                            $results['description'] = sprintf(
                                '<p>%s</p><p>%s</p><p>%s</p>',
                                sprintf(
                                    /* translators: 1: maxretry, 2: fail2ban, 3: fail2ban */
                                    'The %1$s setting in a %2$s jail controls how many times an IP address can trigger events before being blocked. Any changes to the %3$s settings must be made by your server administrator.',
                                    '<code>maxretry</code>',
                                    '<code>fail2ban</code>',
                                    '<code>fail2ban</code>'
                                ),
                                sprintf(
                                    /* translators: 1: maxretry, 2: the digit 1 */
                                    __('The Blocklist Network Service (BNS) provides IP addresses that should be banned <em>immediately</em>. To do that, %1$s must be set to %2$s.', 'wpf2b-addon-blocklist'),
                                    '<code>maxretry</code>',
                                    '<code>1</code>'
                                ),
                                sprintf(
                                    /* translators: 1: section name, 2: maxretry, 3: number of retries */
                                    __('You have a custom jail configured &mdash; %1$s &mdash; but %2$s is currently set to %3$s', 'wpf2b-addon-blocklist'),
                                    "<code>{$matching_section}</code>",
                                    '<code>maxretry</code>',
                                    "<code>{$maxretry}</code>"
                                )
                            );

                        } else { // woo!
                            $results['status']      = 'good';
                            $results['description'] = sprintf(
                                '<p>%s</p>',
                                sprintf(
                                    /* translators: %s: maxretry = 1 */
                                    __('You are using a custom jail with %s.', 'wpf2b-addon-blocklist'),
                                    '<code>maxretry = 1</code>'
                                )
                            );
                        }

                    } elseif (is_null($maxretry = $this->ini_section_maxretry($merged_ini, 'wordpress-hard', $matching_section)) &&
                              is_null($maxretry = $this->ini_section_maxretry($merged_ini, 'wordpress-hard-custom', $matching_section)))
                    {
                        // No hard filter and no custom jail? Eh?
                        // Leave this to core

                        return [];

                    } elseif ($maxretry > 1) {
                        $results['label']       = __('maxretry must be set to 1', 'wpf2b-addon-blocklist');
                        $results['description'] = sprintf(
                            '<p>%s</p><p>%s</p><p>%s</p><p>%s</p>',
                            sprintf(
                                /* translators: 1: maxretry, 2: fail2ban, 3: fail2ban */
                                'The %1$s setting in a %2$s jail controls how many times an IP address can trigger events before being blocked. Any changes to the %3$s settings must be made by your server administrator.',
                                '<code>maxretry</code>',
                                '<code>fail2ban</code>',
                                '<code>fail2ban</code>'
                            ),
                            sprintf(
                                /* translators: 1: maxretry, 2: the digit 1 */
                                __('The Blocklist Network Service (BNS) provides IP addresses that should be banned <em>immediately</em>. To do that, %1$s must be set to %2$s.', 'wpf2b-addon-blocklist'),
                                '<code>maxretry</code>',
                                '<code>1</code>'
                            ),
                            sprintf(
                                /* translators: 1: section name, 2: maxretry, 3: number of retries */
                                __('In the %1$s jail %2$s is currently set to %3$s', 'wpf2b-addon-blocklist'),
                                "<code>{$matching_section}</code>",
                                '<code>maxretry</code>',
                                "<code>{$maxretry}</code>"
                            ),
                            sprintf(
                                /* translators: %s: maxretry = 1 */
                                __('If setting %s is not suitable for your requirements you will need to use a custom jail for the Blocklist.', 'wpf2b-addon-blocklist'),
                                '<code>maxretry = 1</code>'
                            )
                        );
                        $results['actions']     = sprintf(
                            '<p><a href="%s" target="_blank">%s</a> <span class="dashicons dashicons-external"></span></p>',
                            Linker::getDocUrl('configuration/fail2ban').'#custom-jail',
                            __('Read more about Custom Jails', 'wpf2b-addon-blocklist')
                        );

                    } else { // woo!
                        $results['status']      = 'good';
                        $results['description'] = sprintf(
                            '<p>%s</p>',
                            sprintf(
                                /* translators: %s: maxretry = 1 */
                                __('You are using the standard hard jail with %s.', 'wpf2b-addon-blocklist'),
                                '<code>maxretry = 1</code>'
                            )
                        );
                    }

                    $results['label'] = self::PREFIX.$results['label'];
                }
            }

            return $results;
        } catch (\ValueError|\ArgumentCountError $e) {
            return [];
        }
    }

    /**
     * Get the maxretry value from the jail with the matching filter name
     *
     * Jail (section) names can be anything, but the filter name must match the filter filename.
     *
     * @since  2.1.0
     *
     * @param  array<string, array<string, string>>    $ini                Parsed ini file(s)
     * @param  string   $filter             Filter name to search for
     * @param  string   &$matching_section  The name of the matching Jail (section)
     *
     * @return int|null maxretry value, null if no matching filter
     */
    protected function ini_section_maxretry(array $ini, string $filter, ?string &$matching_section = null): ?int
    {
        foreach ($ini as $entries) {
            $maxretry = null;
            $foundFilter = false;

            foreach ($entries as $entry => $value) {
                switch ($entry) {
                    case 'filter':
                        if ($filter === $value) {
                            $foundFilter = true;
                            $matching_section = $value;
                            if (0 < $maxretry) {
                                return $maxretry;
                            }
                        } else {
                            $foundFilter = false;
                            continue 2;
                        }
                        break;
                    case 'maxretry':
                        $maxretry = intval($value);
                        if ($foundFilter) {
                            return intval($value);
                        }
                        break;
                }
            }
        }
        return null;
    }

    /**
     * Is there a secret key?
     *
     * If the user hasn't opted into Freemius there won't be one,
     * in all other cases it's a problem that'll need support to resolve.
     *
     * @since  2.1.0
     *
     * @return array<string, string|array<string, string>>    The test result.
     */
    public function get_test_blocklist_secret_key(): array
    {
        $results = [
            'badge'     => [
                'label' => __('Security', 'wpf2b-addon-blocklist'),
                'color' => 'blue'
            ],
            'description'   => sprintf('<p>%s</p>', __('The Secret Key is used to authenticate with the Blocklist Network Service (BNS).', 'wpf2b-addon-blocklist')),
            'actions'       => '',
            'test'          => 'wp_fail2ban_blocklist_secret_key'
        ];

        try {
            RestRoute::getInstance()->get_secret_keys();
            $results['label'] = __('There seems to be a valid Secret Key', 'wpf2b-addon-blocklist');
            $results['status'] = 'good';

        } catch (\RuntimeException $e) {
            $results['label'] = __('No valid Secret Key could be found', 'wpf2b-addon-blocklist');
            $results['status'] = 'critical';

            if (null === ($fs = wpf2b_addon_blocklist_fs())) {
                // how did we get here?!

            } elseif ($fs->can_use_premium_code()) {
                // email support
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    sprintf(
                        /* translators: %s: HTML link to contact support */
                        __('Please %s to get help with resolving this.', 'wpf2b-addon-blocklist'),
                        sprintf(
                            '<a href="%s&summary=%s">%s</a>',
                            $fs->contact_url('technical_support', 'Failed Site Health check.'),
                            urlencode('No Secret Key found'),
                            __('contact support', 'wpf2b-addon-blocklist')
                        )
                    )
                );

            } elseif ($fs->is_registered() && $fs->is_tracking_allowed()) {
                // free / registered — site support page
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    sprintf(
                        /* translators: %s: HTML link to WP fail2ban support */
                        __('Please see %s to get help with resolving this.', 'wpf2b-addon-blocklist'),
                        sprintf(
                            '<a href="https://wp-fail2ban.com/support/" target="_blank">%s</a> <span class="dashicons dashicons-external"></span>',
                            __('WP fail2ban support', 'wpf2b-addon-blocklist')
                        )
                    )
                );

            } else {
                // expected - not opted in
                $results['description'] .= sprintf(
                    '<p>%s</p>',
                    __('You have not connected to Freemius. Blocklist will not work without connecting.', 'wpf2b-addon-blocklist')
                );
                $results['actions']      = sprintf('<p><a href="%s">%s</a></p>', network_admin_url('admin.php?page=wp-fail2ban_addon_blocklist'), __('Connect to Freemius', 'wpf2b-addon-blocklist'));
            }
        }

        $results['label'] = self::PREFIX.$results['label'];

        return $results;
    }
}

