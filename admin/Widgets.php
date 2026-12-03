<?php declare(strict_types=1);
/**
 * Admin - widgets
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   1.0.0
 */

namespace    WP_fail2ban\Addon\Blocklist\admin;

use          WP_fail2ban\Addon\Blocklist\lib\BlocklistStatus;
use          WP_fail2ban\Addon\Blocklist\lib\HealthProbe;
use          WP_fail2ban\Addon\Blocklist\lib\SingletonTrait;
use function WP_fail2ban\Addon\Blocklist\Freemius\wpf2b_addon_blocklist_fs;
use function WP_fail2ban\Addon\Blocklist\Freemius\wpf2b_addon_blocklist_fs_is_ready;

defined('ABSPATH') or exit; // @codeCoverageIgnore

/**
 * @phpstan-import-type BlockListStatsLastType from \WP_fail2ban\Addon\Blocklist\Types\BlockListStats
 * @phpstan-import-type BlockListStatsTotalType from \WP_fail2ban\Addon\Blocklist\Types\BlockListStats
 * @phpstan-import-type BlockListStatsType from \WP_fail2ban\Addon\Blocklist\Types\BlockListStats
 * @phpstan-import-type HealthProbeResult from \WP_fail2ban\Addon\Blocklist\Types\BlocklistStatus
 */
class Widgets
{
    use SingletonTrait;

    /**
     * Seconds without GET/POST before last contact is treated as stale.
     *
     * Normal contact is about once an hour; a few days of silence is a problem.
     * Seven days is a deliberately long starting point and can be tightened.
     *
     * @since  3.0.0
     */
    public const CONTACT_STALE_AFTER = 7 * 86400;

    protected function initialize(): void
    {
        if (wpf2b_addon_blocklist_fs_is_ready()) {
            // phpcs:disable Generic.Functions.FunctionCallArgumentSpacing
            add_action('wp_dashboard_setup',         [$this, 'wp_dashboard_setup']);
            add_action('wp_network_dashboard_setup', [$this, 'wp_dashboard_setup']);
            add_filter('heartbeat_received',         [$this, 'heartbeat_received'], 10, 3);
            // phpcs:enable
        }
    }

    /**
     * Hook: heartbeat_received
     *
     * @since  3.0.0    Status widget refresh
     * @since  1.0.0
     *
     * @param  array<string, mixed>    $response
     * @param  array<string, mixed>    $data
     *
     * @return array<string, mixed>
     */
    public function heartbeat_received(array $response, array $data, string $screen_id): array
    {
        if ('wp_fail2ban_addon_blocklist_summary' === ($data['wp_fail2ban_addon_blocklist'] ?? null)) {
            /** @var BlockListStatsType */
            $opt = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, WP_FAIL2BAN_ADDON_BLOCKLIST_STATS_DEFAULT);
            $queued = $this->dashboard_widget_queued($opt);
            $response['wp-fail2ban-addon-blocklist-summary'] = [
                'upload' => array_merge(
                    $this->get_list_item_data($opt['last']['GET'], $opt['total']['GET'] ?? null),
                    ['queued' => $queued]
                ),
                'download' => $this->get_list_item_data($opt['last']['POST'], $opt['total']['POST'] ?? null),
            ];
        }

        $probeStatus = $data['wp_fail2ban_addon_blocklist_status'] ?? null;
        if (is_string($probeStatus) && '' !== $probeStatus) {
            $force = ('force' === $probeStatus);
            if ($force || null === HealthProbe::cached()) {
                HealthProbe::run($force);
            }
            $response['wp-fail2ban-addon-blocklist-status'] = [
                'html' => $this->dashboard_widget_status_body(HealthProbe::cached() ?? HealthProbe::run()),
            ];
        }

        return $response;
    }

    /**
     * wp_dashboard_setup action hook
     *
     * @since  3.0.0    Status widget
     * @since  1.0.0
     *
     * @see https://codex.wordpress.org/Function_Reference/wp_add_dashboard_widget
     *
     * @return void
     */
    public function wp_dashboard_setup(): void
    {
        if ((!is_multisite() && current_user_can('manage_options')) ||
            (is_network_admin() && current_user_can('manage_network_options')))
        {
            wp_add_dashboard_widget(
                'wp_fail2ban_addon_blocklist_status',
                __('Blocklist Status', 'wpf2b-addon-blocklist'),
                [$this, 'dashboard_widget_status']
            );
            wp_add_dashboard_widget(
                'wp_fail2ban_addon_blocklist_summary',
                __('Blocklist Summary', 'wpf2b-addon-blocklist'),
                [$this, 'dashboard_widget_summary']
            );
            wp_enqueue_style(
                'wp-fail2ban-addon-blocklist',
                plugins_url('css/widgets.css', __FILE__),
                [],
                WP_FAIL2BAN_ADDON_BLOCKLIST_VER
            );
            wp_enqueue_script(
                'wp-fail2ban-addon-blocklist',
                plugins_url('js/widgets.js', __FILE__),
                ['jquery', 'heartbeat'],
                WP_FAIL2BAN_ADDON_BLOCKLIST_VER,
                true
            );
            wp_localize_script('wp-fail2ban-addon-blocklist', 'wpFail2banAddonBlocklist', [
                'statusStale' => null === HealthProbe::cached(),
            ]);
        }
    }

    /**
     * Helper: Get row data.
     *
     * @since  1.1.2    Improve i18n
     * @since  1.0.0
     *
     * @param  BlockListStatsLastType|null    $last
     * @param  BlockListStatsTotalType|null    $total
     *
     * @return array{
     *     last: array{
     *         dt: string,
     *         entries: int,
     *     },
     *     total: array{
     *         entries: int,
     *         requests: int,
     *     },
     * }
     */
    protected function get_list_item_data(?array $last, ?array $total): array
    {
        $never = '<em>('.__('Never', 'wpf2b-addon-blocklist').')</em>';
        $dt = $never;
        if (!is_null($last) && !is_null($last['time'])) {
            $formatted = wp_date('Y-m-d H:i:s', $last['time']);
            $dt = is_string($formatted) ? $formatted : $never;
        }

        return [
            'last' => [
                'dt'        => $dt,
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
     * @since  1.1.2    Add hints; improve i18n
     * @since  1.0.0
     *
     * @param  string                        $direction
     * @param  string                        $what
     * @param  BlockListStatsLastType|null   $last
     * @param  BlockListStatsTotalType|null  $total
     * @param  string|null                   $pending
     * @throws void
     * @return string
     */
    protected function get_list_item(string $direction, string $what, ?array $last, ?array $total, ?string $pending = null): string
    {
        $args = $this->get_list_item_data($last, $total);
        if (!is_null($pending)) {
            $pending = '; <span class="queued">'.$pending.'</span> '.__('queued', 'wpf2b-addon-blocklist');
        } else {
            $pending = '';
        }
        $entries            = __('entries', 'wpf2b-addon-blocklist');
        $requests           = __('requests', 'wpf2b-addon-blocklist');
        $last_polled        = __('At last polling', 'wpf2b-addon-blocklist');
        $last_polled_time   = __('Last polled', 'wpf2b-addon-blocklist');
        $lifetime_entries   = __('Lifetime entries', 'wpf2b-addon-blocklist');
        $lifetime_requests  = __('Lifetime requests', 'wpf2b-addon-blocklist');

        // phpcs:ignore PluginCheck.CodeAnalysis.Heredoc.NotAllowed -- format string; no variable substitution.
        $html = <<<'HTML'
<li class="%1$sload wp-clearfix">
    <div class="info">
        <div class="dashicons"><span class="dashicons-%1$sload"></span></div>
        <div>
        <span class="last" title="%2$s"><span class="num last-entries">%3$d</span> %4$s</span><br>
        <span class="total"><span title="%5$s"><span class="num total-entries">%6$d</span> %7$s</span>%8$s</span>
        </div>
    </div>
    <div class="date-time">
        <span class="dt last-dt" title="%9$s">%10$s</span><br>
        <span class="total" title="%11$s"><span class="num total-requests">%12$d</span> %13$s</span>
    </div>
</li>

HTML;

        return sprintf(
            $html,
            esc_attr($direction),
            esc_attr($last_polled),
            $args['last']['entries'],
            esc_html($what),
            esc_attr($lifetime_entries),
            $args['total']['entries'],
            esc_html($entries),
            $pending,
            esc_attr($last_polled_time),
            $args['last']['dt'],
            esc_attr($lifetime_requests),
            $args['total']['requests'],
            esc_html($requests)
        );
    }

    /**
     * Helper: queued stats as display string
     *
     * @since  3.0.0    Uses BlocklistStatus::queueCounts()
     * @since  3.0.0    Refactored with helper methods
     * @since  2.1.0    Work properly with IPv4/IPv6 length
     * @since  2.0.0
     *
     * @param  BlockListStatsType    $opt
     *
     * @return string
     */
    protected function dashboard_widget_queued(array $opt): string
    {
        $queue = BlocklistStatus::queueCounts($opt);

        return sprintf('%d <small>(IPv4)</small>, %d <small>(IPv6)</small>', $queue['inet4'], $queue['inet6']);
    }

    /**
     * Widget: plain-language Blocklist status
     *
     * @since  3.0.0
     *
     * @return void
     */
    public function dashboard_widget_status(): void
    {
        echo '<div class="wpf2b-blocklist-status-body">';
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML built with escaped pieces in dashboard_widget_status_body().
        echo $this->dashboard_widget_status_body(HealthProbe::cached());
        echo '</div>';
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML built with escaped pieces in dashboard_widget_status_notice().
        echo $this->dashboard_widget_status_notice();
    }

    /**
     * Status widget inner HTML.
     *
     * @since  3.0.0
     *
     * @param  HealthProbeResult|null $probe
     * @return string
     */
    protected function dashboard_widget_status_body(?array $probe): string
    {
        if (is_null($fs = wpf2b_addon_blocklist_fs()) ||
            !($fs->can_use_premium_code() || ($fs->is_registered() && $fs->is_tracking_allowed())))
        {
            return '<p class="status status-needs">'.esc_html__(
                'Connect Blocklist so the service can reach this site.',
                'wpf2b-addon-blocklist'
            ).'</p><p class="actions"><a href="'.esc_url(network_admin_url('admin.php?page=wp-fail2ban_addon_blocklist')).'">'.
                esc_html__('Open Blocklist', 'wpf2b-addon-blocklist').'</a></p>';
        }

        if (null === $probe) {
            return '<p class="status status-pending">'.esc_html__(
                'Checking whether the service can reach this site…',
                'wpf2b-addon-blocklist'
            ).'</p>';
        }

        $contact = $this->dashboard_widget_contact_time();
        $recent  = $this->dashboard_widget_contact_is_recent($contact);
        $stale   = null !== $contact && !$recent;
        $siteHealth = admin_url('site-health.php');

        switch ($probe['state']) {
            case 'ready':
                if ($stale) {
                    return $this->dashboard_widget_status_silence($contact);
                }

                return '<p class="status status-ready"><strong>'.esc_html__('Ready.', 'wpf2b-addon-blocklist').'</strong> '.
                    esc_html__('The service can reach this site and sign in.', 'wpf2b-addon-blocklist').'</p>'.
                    $this->dashboard_widget_last_contact($contact);

            case 'inconclusive':
                if ($recent) {
                    return '<p class="status status-ready"><strong>'.esc_html__('Working.', 'wpf2b-addon-blocklist').'</strong> '.
                        esc_html__('The service has reached this site.', 'wpf2b-addon-blocklist').'</p>'.
                        $this->dashboard_widget_last_contact($contact);
                }
                if ($stale) {
                    return $this->dashboard_widget_status_silence($contact);
                }

                return '<p class="status status-inconclusive"><strong>'.esc_html__('Could not confirm.', 'wpf2b-addon-blocklist').'</strong> '.
                    esc_html__('This server could not call its own address. That often happens even when an outside service can still connect.', 'wpf2b-addon-blocklist').
                    '</p><p class="actions"><a href="'.esc_url($siteHealth).'">'.esc_html__('Site Health', 'wpf2b-addon-blocklist').'</a></p>';

            case 'needs_look':
                return '<p class="status status-needs"><strong>'.esc_html__('Needs a look.', 'wpf2b-addon-blocklist').'</strong> '.
                    esc_html__('The Blocklist endpoint may be blocked, or a correctly signed request was not accepted. Another plugin can cause this.', 'wpf2b-addon-blocklist').
                    '</p><p class="actions"><a href="'.esc_url($siteHealth).'">'.esc_html__('Site Health', 'wpf2b-addon-blocklist').'</a></p>';

            default:
                return '<p class="status status-needs"><strong>'.esc_html__('Needs a look.', 'wpf2b-addon-blocklist').'</strong> '.
                    esc_html__('Blocklist does not have install keys yet, or they could not be read.', 'wpf2b-addon-blocklist').
                    '</p><p class="actions"><a href="'.esc_url(network_admin_url('admin.php?page=wp-fail2ban_addon_blocklist')).'">'.
                    esc_html__('Open Blocklist', 'wpf2b-addon-blocklist').'</a></p>';
        }
    }

    /**
     * Status when recorded contact is older than CONTACT_STALE_AFTER.
     *
     * @since  3.0.0
     *
     * @param  int $contact
     * @return string
     */
    protected function dashboard_widget_status_silence(int $contact): string
    {
        return '<p class="status status-needs"><strong>'.esc_html__('Needs a look.', 'wpf2b-addon-blocklist').'</strong> '.
            esc_html__('The service has not reached this site for several days.', 'wpf2b-addon-blocklist').'</p>'.
            $this->dashboard_widget_last_contact($contact);
    }

    /**
     * Dismissable footer notice: Blocklist connects inbound.
     *
     * Same pattern as the Last 5 Messages upgrade notice: GET param writes a
     * versioned site option (default 1 = show).
     *
     * @since  3.0.0
     *
     * @return string
     */
    protected function dashboard_widget_status_notice(): string
    {
        $dismiss = 'wp-fail2ban-addon-blocklist-'.WP_FAIL2BAN_ADDON_BLOCKLIST_VER_SHORT.'-inbound-notice';

        if (is_int($val = filter_input(INPUT_GET, $dismiss, FILTER_VALIDATE_INT))) {
            update_site_option($dismiss, $val);
        }

        if (1 !== get_site_option($dismiss, 1) &&
            null === filter_input(INPUT_GET, "{$dismiss}-debug"))
        {
            return '';
        }

        return sprintf(
            '<div class="wpf2b-blocklist-status-notice">%s<div class="dismiss"><a href="%s" style="text-decoration: none;" title="%s">%s</a></div></div>',
            esc_html__(
                'The Blocklist service connects to this site to collect events and deliver addresses to block. This server does not connect out.',
                'wpf2b-addon-blocklist'
            ),
            esc_url(network_admin_url("?{$dismiss}=0")),
            esc_attr__('Dismiss', 'wpf2b-addon-blocklist'),
            '<span class="dashicons dashicons-no-alt"></span>'
        );
    }

    /**
     * Latest recorded GET or POST contact time.
     *
     * @since  3.0.0
     *
     * @return int|null Unix timestamp, or null when the service has not contacted yet
     */
    protected function dashboard_widget_contact_time(): ?int
    {
        /** @var BlockListStatsType $opt */
        $opt = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, WP_FAIL2BAN_ADDON_BLOCKLIST_STATS_DEFAULT);
        $get = $opt['last']['GET']['time'] ?? null;
        $post = $opt['last']['POST']['time'] ?? null;
        $times = array_filter([$get, $post], static fn ($t) => is_int($t) && $t > 0);
        if ([] === $times) {
            return null;
        }

        $last = max($times);

        return is_int($last) ? $last : null;
    }

    /**
     * Whether recorded contact is still within CONTACT_STALE_AFTER.
     *
     * @since  3.0.0
     *
     * @param  int|null $contact
     * @return bool
     */
    protected function dashboard_widget_contact_is_recent(?int $contact): bool
    {
        return null !== $contact && ($this->now() - $contact) <= self::CONTACT_STALE_AFTER;
    }

    /**
     * Current Unix time (overridable in tests).
     *
     * @since  3.0.0
     *
     * @return int
     */
    protected function now(): int
    {
        return time();
    }

    /**
     * Last contact line from existing sync stats.
     *
     * @since  3.0.0
     *
     * @param  int|null $contact Optional precomputed contact time
     * @return string
     */
    protected function dashboard_widget_last_contact(?int $contact = null): string
    {
        $last = $contact ?? $this->dashboard_widget_contact_time();
        if (null === $last) {
            return '<p class="last-contact">'.esc_html__('Last contact: not yet.', 'wpf2b-addon-blocklist').'</p>';
        }

        $when = wp_date('Y-m-d H:i:s', $last);
        if (!is_string($when)) {
            return '<p class="last-contact">'.esc_html__('Last contact: not yet.', 'wpf2b-addon-blocklist').'</p>';
        }

        return '<p class="last-contact">'.sprintf(
            /* translators: %s: datetime */
            esc_html__('Last contact: %s', 'wpf2b-addon-blocklist'),
            esc_html($when)
        ).'</p>';
    }

    /**
     * Widget: Blocklist Summary
     *
     * @since  3.0.0    Refactored
     * @since  1.0.0
     *
     * @return void
     */
    public function dashboard_widget_summary(): void
    {
        if (is_null($fs = wpf2b_addon_blocklist_fs())) {
            $html = '<p class="error">'.__('Freemius SDK not found.', 'wpf2b-addon-blocklist')."</p>\n";

        } else if ($fs->is_registered() && $fs->is_tracking_allowed()) {
            /** @var BlockListStatsType */
            $opt = get_site_option(WP_FAIL2BAN_ADDON_BLOCKLIST_STATS, WP_FAIL2BAN_ADDON_BLOCKLIST_STATS_DEFAULT);
            $pending = $this->dashboard_widget_queued($opt);

            $uploadEntries = intval(($opt['last']['GET']['entries'] ?? 0));
            $downloadEntries = intval(($opt['last']['POST']['entries'] ?? 0));

            $html  = "<ul>\n";
            $html .= $this->get_list_item(
                'up',
                _n('event', 'events', $uploadEntries, 'wpf2b-addon-blocklist'),
                $opt['last']['GET'],
                $opt['total']['GET'] ?? null,
                $pending
            );
            $html .= $this->get_list_item(
                'down',
                _n('IP', 'IPs', $downloadEntries, 'wpf2b-addon-blocklist'),
                $opt['last']['POST'],
                $opt['total']['POST'] ?? null
            );
            $html .= "</ul>\n";

        } else {
            $html  = '<p class="error">'.__('Must opt in to Freemius.', 'wpf2b-addon-blocklist')."</p>\n";
        }

        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML built with escaped pieces above.
        echo $html;
    }
}
