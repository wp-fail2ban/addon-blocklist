<?php declare(strict_types=1);
/**
 * Functions
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\lib;

use          WP_fail2ban\Addon\Blocklist\lib\SingletonTrait;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 *
 * @phpstan-import-type BlockListStatsType from \WP_fail2ban\Addon\Blocklist\Types\BlockListStats
 */
class RestRoute
{
    use SingletonTrait;
    use RestPermission;
    use RestGetFree;
    use RestGetPremium;
    use RestPost;

    /**
     * @since  3.0.0    Register /blocklist/status
     * @since  1.0.0
     *
     * @return bool
     */
    public function rest_api_init(): bool
    {
        $ok = register_rest_route('wp-fail2ban/v1', '/blocklist', [
            'methods'               => ['GET', 'POST'],
            'callback'              => [$this, 'route_callback'],
            'permission_callback'   => [$this, 'permission_callback']
        ]);

        $ok = register_rest_route('wp-fail2ban/v1', '/blocklist/status', [
            'methods'               => ['GET'],
            'callback'              => [$this, 'status_callback'],
            'permission_callback'   => [$this, 'permission_callback']
        ]) && $ok;

        $ok = register_rest_route('wp-fail2ban/v1', '/blocklist/site-health/rest', [
            'methods'               => ['GET'],
            'callback'              => [SiteHealth::class, 'rest_test_rest'],
            'permission_callback'   => [SiteHealth::class, 'rest_permission']
        ]) && $ok;

        $ok = register_rest_route('wp-fail2ban/v1', '/blocklist/site-health/auth', [
            'methods'               => ['GET'],
            'callback'              => [SiteHealth::class, 'rest_test_auth'],
            'permission_callback'   => [SiteHealth::class, 'rest_permission']
        ]) && $ok;

        return $ok;
    }

    /**
     * GET /blocklist/status — Blocklist activity only (see BlocklistStatus::document()).
     *
     * Read-only: does not call update_stats() or touch the event queue.
     *
     * @since  3.0.0
     *
     * @param  \WP_REST_Request $request
     * @throws void
     * @return array<string, mixed>
     */
    public function status_callback(\WP_REST_Request $request): array
    {
        return BlocklistStatus::document();
    }

    /**
     * For subsites
     *
     * @since  1.0.0
     *
     * @return bool
     */
    public function rest_api_init_teapot(): bool
    {
        return register_rest_route('wp-fail2ban/v1', '/blocklist', [
            'methods'   => ['GET'],
            'callback'  => [$this, 'route_callback_teapot'],
            'permission_callback'   => '\__return_true'
        ]);
    }

    /**
     * /blocklist
     *
     * @since  1.0.0
     *
     * @param  \WP_REST_Request $request
     *
     * @throws void
     *
     * @return array<string, int|string|array<string, string>>|bool
     *
     * @codeCoverageIgnore
     */
    public function route_callback(\WP_REST_Request $request)
    {
        switch ($request->get_method()) {
            case 'GET':
                return $this->handleGet($request);
            case 'POST':
                return $this->handlePost($request);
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
     * @param  \WP_REST_Request $request
     *
     * @return void
     *
     * @codeCoverageIgnore
     */
    public function route_callback_teapot(\WP_REST_Request $request): void
    {
        wp_die('Unavailable.', 'WP fail2ban Blocklist', 418);
    }

    /**
     * Helper: check if WPf2b is Premium version
     *
     * @since  3.0.0    Refactored to handle v6/v5
     * @since  1.0.0
     *
     * @throws void
     * @return bool
     */
    protected function can_use_premium_code(): bool
    {
        static $can_use_premium_code = null;

        if (null === $can_use_premium_code) {
            $port = \WP_fail2ban\Addon\Blocklist\wpf2b\Port::tryGet();
            $can_use_premium_code = null !== $port && $port->canUsePremiumCode();
        }

        return $can_use_premium_code;
    }

    /**
     * Update request stats
     * 
     * Note: This must be static to be added to the trusted list of update_option() callers.
     *
     * @since  2.0.0    Add $id
     * @since  1.0.0
     *
     * @param  string   $method     GET|POST
     * @param  int      $id
     * @param  int      $n4
     * @param  int      $n6
     * @return bool
     */
    protected static function update_stats(string $method, int $id = 0, int $n4 = 0, int $n6 = 0): bool
    {
        /** @var BlockListStatsType $stats */
        $stats = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, WP_FAIL2BAN_ADDON_BLOCKLIST_STATS_DEFAULT);
        $stats['last'][$method] = [
            'id'        => $id,
            'time'      => time(),
            'entries'   => $n4 + $n6
        ];
        $requests   = $stats['total'][$method]['requests'] ?? 0;
        $entries    = $stats['total'][$method]['entries'] ?? 0;
        $stats['total'][$method] = [
            'requests'  => $requests + 1,
            'entries'   => $entries + $n4 + $n6
        ];
        return update_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, $stats);
    }

    /**
     * Process GET request
     *
     * @since  3.1.0    Only update stats after a successful read/clear
     * @since  1.0.0
     *
     * @param  \WP_REST_Request $request
     *
     * @throws void
     *
     * @return array<string, int|string|array<string, string>>
     */
    protected function handleGet(\WP_REST_Request $request): array
    {
        $inet4 = $inet6 = '';
        $query = $request->get_query_params();
        $last_id = $query['last_id'] ?? null;
        $last_id = max(0, is_numeric($last_id) ? intval($last_id) : 0);
        $cur_time = 0;

        if ($this->can_use_premium_code()) {
            $ok = $this->handleGetPremium($request, $last_id, $inet4, $inet6, $cur_time);
        } else {
            $ok = $this->handleGetFree($request, $last_id, $inet4, $inet6, $cur_time);
        }

        if ($ok) {
            self::update_stats('GET', $last_id, intval(strlen($inet4)/16), intval(strlen($inet6)/24));
        }

        return [
            'last_id' => $last_id,
            'events' => [
                'ip4' => $inet4,
                'ip6' => $inet6
            ],
            'time' => (0 === $cur_time) ? time() : $cur_time
        ];
    }
}

