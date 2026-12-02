<?php declare(strict_types=1);
/**
 * Admin - widgets
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */
namespace    com\wp_fail2ban\addons\Blocklist;

defined('ABSPATH') or exit;

/**
 * Helper: Get row data.
 *
 * @since  1.0.0
 *
 * @param  array    $last
 * @param  array    $total
 *
 * @return array
 */
function get_list_item_data(array $last, array $total): array
{
    return [
        'last' => [
            'dt'    => (is_null($last['time']))
                            ? '<em>(Never)</em>'
                            : date('Y-m-d H:i:s', $last['time']),
            'entries'   => intval($last['entries'] ?? 0)
        ],
        'total' => [
            'entries'   => intval($total['entries'] ?? 0),
            'requests'  => intval($total['requests'] ?? 0)
        ]
    ];
}

/**
 * Helper: List item
 *
 * @since  1.0.0
 *
 * @param  string   $direction
 * @param  string   $what
 * @param  array    $last
 * @param  array    $total
 *
 * @return string
 */
function get_list_item(string $direction, string $what, array $last, array $total, int $pending = null): string
{
    $args = get_list_item_data($last, $total);
    $what .= (1 != $args['last']['entries']) ? 's' : '';
    if (!is_null($pending)) {
        $pending = ', <span class="queued">'.$pending.'</span> queued';
    }

    return <<< HTML
    <li class="${direction}load wp-clearfix">
      <div class="info">
        <div class="dashicons"><span class="dashicons-${direction}load"></span></div>
        <div><span class="last"><span class="num last-entries">{$args['last']['entries']}</span> $what</span><br><span class="total"><span class="num total-entries">{$args['total']['entries']}</span> total${pending}</span></div>
      </div>
      <div class="date-time">
        <span class="dt last-dt">{$args['last']['dt']}</span><br>
        <span class="total"><span class="num total-requests">{$args['total']['requests']}</span> total</span>
      </div>
    </li>

HTML;
}

/**
 * Widget: Blocklist Summary
 *
 * @since  1.0.0
 *
 * @return void
 */
function dashboard_widget_summary(): void
{
    $fs = Freemius\wpf2b_addon_blocklist_fs();
    if ($fs && $fs->is_registered() && $fs->is_tracking_allowed()) {
        $opt = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, WP_FAIL2BAN_ADDON_BLOCKLIST_STATS_DEFAULT);
        $evt = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4, '');

        $html  = "<ul>\n";
        $html .= get_list_item('up', 'event', $opt['last']['GET'] ?? [], $opt['total']['GET'] ?? [], strlen($evt)/16);
        $html .= get_list_item('down', 'IP', $opt['last']['POST'] ?? [], $opt['total']['POST'] ?? []);
        $html .= "</ul>\n";

    } else {
        $html  = "<p class=\"error\">Must opt in to Freemius.</p>\n";
    }

    echo $html;
}

/**
 * Hook: heartbeat_received
 *
 * @since  1.0.0
 *
 * @param  array    $response
 * @param  array    $data
 *
 * @return array
 *
 * @SuppressWarnings(PHPMD.UnusedFormalParameter)
 */
function heartbeat_received(array $response, array $data, string $screen_id): array
{
    if ('wp_fail2ban_addon_blocklist_summary' == ($data['wp_fail2ban_addon_blocklist'] ?? null)) {
        $opt = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, WP_FAIL2BAN_ADDON_BLOCKLIST_STATS_DEFAULT);
        $que = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_EVENTS_IP4, '');
        $queued = intval(strlen($que) / 16);
        $response['wp-fail2ban-addon-blocklist-summary'] = [
            'upload' => array_merge(get_list_item_data($opt['last']['GET'] ?? [], $opt['total']['GET'] ?? []), ['queued' => $queued]),
            'download' => get_list_item_data($opt['last']['POST'] ?? [], $opt['total']['POST'] ?? [])
        ];
    }
    return $response;
}
add_filter('heartbeat_received', __NAMESPACE__.'\heartbeat_received', 10, 3);

/**
 * wp_dashboard_setup action hook
 *
 * @since  1.0.0
 *
 * @see https://codex.wordpress.org/Function_Reference/wp_add_dashboard_widget
 *
 * @return void
 */
function wp_dashboard_setup(): void
{
    if ((!is_multisite() && current_user_can('manage_options')) ||
        (is_network_admin() && current_user_can('manage_network_options')))
    {
        wp_add_dashboard_widget(
            'wp_fail2ban_addon_blocklist_summary',
            __('<span>[<i>WPf2b</i>] Blocklist Summary</span>', 'wp-fail2ban-addon-blocklist'),
            __NAMESPACE__.'\dashboard_widget_summary'
        );
        wp_enqueue_style('wp-fail2ban-addon-blocklist', plugins_url('css/widgets.css', __FILE__));
        wp_enqueue_script('wp-fail2ban-addon-blocklist', plugins_url('js/widgets.js', __FILE__), ['jquery']);
    }
}
add_action('wp_dashboard_setup', __NAMESPACE__.'\wp_dashboard_setup');
add_action('wp_network_dashboard_setup', __NAMESPACE__.'\wp_dashboard_setup');

