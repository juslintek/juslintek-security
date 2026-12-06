<?php declare(strict_types=1);

namespace Juslintek\Security\Admin;

use Juslintek\Security\EventMonitor;
use Juslintek\Security\ServerInspector;

defined('ABSPATH') || exit;

/**
 * Server Integration, Paginated Detections Store, and Live Log Trail tab renderer.
 */
final class ServerTab {

    private const PER_PAGE = 20;

    /**
     * Render the Server & Logs tab.
     */
    public static function render(string $nonce): void {
        $inspection      = ServerInspector::inspect('php');
        $detections_data = EventMonitor::query_detections(['page' => 1, 'per_page' => self::PER_PAGE]);
        $events_data     = EventMonitor::query_events(['page' => 1, 'per_page' => self::PER_PAGE]);
        $trail_state     = EventMonitor::get_trail_state();

        $summary   = (array) ($inspection['summary'] ?? []);
        $runtime   = (array) ($inspection['runtime'] ?? []);
        $os        = (array) ($inspection['os'] ?? []);
        $tools     = (array) ($inspection['tools'] ?? []);
        $processes = (array) ($inspection['processes'] ?? []);
        $checks    = (array) ($inspection['checks'] ?? []);
        $recs      = (array) ($inspection['recommendations'] ?? []);
        $steps     = (array) ($recs['steps'] ?? []);

        $overall       = (string) ($summary['overall'] ?? 'warn');
        $overall_label = match ($overall) {
            'ok'          => __('Ready', 'juslintek-security'),
            'needs_setup' => __('Needs Setup', 'juslintek-security'),
            default       => __('Partial Setup', 'juslintek-security'),
        };
        $overall_badge = ('ok' === $overall) ? 'gs-badge-ok' : (('needs_setup' === $overall) ? 'gs-badge-danger' : 'gs-badge-warn');

        $runtime_user  = (string) ($runtime['user'] ?? 'unknown');
        $runtime_group = (string) ($runtime['group'] ?? 'unknown');
        $wizard_url    = admin_url('options-general.php?page=juslintek-security&tab=wizard');

        // Compact Wizard Banner
        echo '<div class="gs-card">';
        echo '<div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px;">';
        echo '<div>';
        echo '<h2 style="margin:0 0 4px 0;">' . esc_html__('Server Diagnostics & Logs', 'juslintek-security') . '</h2>';
        echo '<span style="font-size:12px; color:#646970;">' . esc_html__('Checked:', 'juslintek-security') . ' <span id="juslintek-wizard-checked-at">' . esc_html((string) ($inspection['checked_at'] ?? '')) . '</span></span>';
        echo '</div>';
        echo '<div class="gs-toolbar" style="margin-bottom:0;">';
        echo '<a href="' . esc_url($wizard_url) . '" class="button button-secondary">' . esc_html__('Open Wizard', 'juslintek-security') . '</a>';
        echo '<button type="button" id="gs-srv-autoconfig-btn" class="button button-secondary">' . esc_html__('Run PHP Auto-Configuration', 'juslintek-security') . '</button>';
        echo '<button type="button" id="juslintek-wizard-run-btn" class="button button-primary">' . esc_html__('Re-run Server Check', 'juslintek-security') . '</button>';
        echo '<span id="juslintek-wizard-spinner" class="spinner" style="float:none; margin:0;"></span>';
        echo '</div>';
        echo '</div>';
        echo '<div id="gs-srv-autoconfig-msg" class="gs-msg" style="margin-top:8px;"></div>';

        // Summary bar
        echo '<div class="gs-pills" style="background:#f6f7f7; border:1px solid #dcdcde; border-radius:4px; padding:10px 12px; margin-top:12px;">';
        echo '<span id="juslintek-wizard-overall-badge" class="gs-badge ' . esc_attr($overall_badge) . '">' . esc_html($overall_label) . '</span>';
        echo '<span class="gs-pill"><strong>' . esc_html__('Checks:', 'juslintek-security') . '</strong> <span id="juslintek-wizard-passed-count">' . esc_html((string) ($summary['passed'] ?? 0) . ' / ' . (string) ($summary['total'] ?? 0)) . '</span></span>';
        echo '<span class="gs-pill"><strong>OS:</strong> <span id="juslintek-wizard-os-meta">' . esc_html((string) ($os['pretty_name'] ?? '') . ' (' . (string) ($os['machine'] ?? '') . ' / ' . (string) ($os['audit_arch'] ?? '') . ')') . '</span></span>';
        echo '<span class="gs-pill"><strong>PHP:</strong> <code id="juslintek-wizard-runtime-meta">' . esc_html($runtime_user . ':' . $runtime_group) . '</code></span>';
        echo '<span class="gs-pill"><strong>SELinux:</strong> <code id="juslintek-wizard-selinux-meta">' . esc_html((string) ($runtime['selinux'] ?? 'unknown')) . '</code></span>';
        echo '<span class="gs-pill"><strong>Init:</strong> <code id="juslintek-wizard-init-meta">' . esc_html((string) ($os['init_system'] ?? 'none')) . '</code></span>';
        echo '<span class="gs-pill"><strong>' . esc_html__('Tier:', 'juslintek-security') . '</strong> <code id="juslintek-wizard-tier-meta">' . esc_html((string) ($recs['tier'] ?? 'autonomous_php')) . '</code></span>';
        echo '</div>';

        // Live Diagnostic Matrix
        echo '<h3>' . esc_html__('Diagnostic Summary', 'juslintek-security') . '</h3>';
        echo '<table class="widefat striped">';
        echo '<thead><tr><th style="width:140px;">' . esc_html__('Status', 'juslintek-security') . '</th><th style="width:230px;">' . esc_html__('Check', 'juslintek-security') . '</th><th>' . esc_html__('Details', 'juslintek-security') . '</th></tr></thead>';
        echo '<tbody id="juslintek-wizard-checks-body">';
        foreach ($checks as $chk) {
            $st = (string) ($chk['status'] ?? 'missing');
            echo '<tr>';
            echo '<td><span class="gs-badge ' . esc_attr(UiHelpers::badge_class($st)) . '">' . esc_html(self::check_status_label($st)) . '</span></td>';
            echo '<td><strong>' . esc_html((string) ($chk['label'] ?? '')) . '</strong></td>';
            echo '<td><code>' . esc_html((string) ($chk['detail'] ?? '')) . '</code></td>';
            echo '</tr>';
        }
        echo '</tbody></table>';

        // Processes & Tools
        echo '<div class="gs-two-col">';
        echo '<div style="background:#f9f9fa; border:1px solid #dcdcde; border-radius:4px; padding:12px;">';
        echo '<div style="font-weight:600; margin-bottom:6px;">' . esc_html__('Running inotifywait Processes', 'juslintek-security') . '</div>';
        echo '<div id="juslintek-wizard-processes" style="font-size:12px;">';
        if (empty($processes)) {
            echo '<span style="color:#646970;">' . esc_html__('No running inotifywait processes detected', 'juslintek-security') . '</span>';
        } else {
            foreach ($processes as $proc) {
                $match_ok = !empty($proc['matches_web_dir']);
                echo '<div style="margin-bottom:4px;">';
                echo '<code>PID ' . esc_html((string) ($proc['pid'] ?? '')) . '</code> (' . esc_html((string) ($proc['user'] ?? '')) . ') ';
                echo '<span class="gs-badge ' . esc_attr($match_ok ? 'gs-badge-ok' : 'gs-badge-warn') . '">';
                echo esc_html($match_ok ? __('Matching path', 'juslintek-security') : __('Other path', 'juslintek-security'));
                echo '</span></div>';
            }
        }
        echo '</div></div>';

        echo '<div style="background:#f9f9fa; border:1px solid #dcdcde; border-radius:4px; padding:12px;">';
        echo '<div style="font-weight:600; margin-bottom:6px;">' . esc_html__('Tool Availability', 'juslintek-security') . '</div>';
        echo '<div id="juslintek-wizard-tools" class="gs-pills">';
        foreach (['auditctl', 'augenrules', 'inotifywait', 'systemctl', 'wp', 'aide', 'git'] as $tkey) {
            $avail = !empty($tools[$tkey]['available']);
            echo '<span class="gs-badge ' . esc_attr($avail ? 'gs-badge-ok' : 'gs-badge-muted') . '">' . esc_html($tkey . ': ' . ($avail ? 'OK' : '-')) . '</span>';
        }
        $has_simd = function_exists('simdjson_decode');
        echo '<span class="gs-badge ' . esc_attr($has_simd ? 'gs-badge-ok' : 'gs-badge-muted') . '">' . esc_html('simdjson: ' . ($has_simd ? 'OK' : 'fallback')) . '</span>';
        $pkg_name = (string) ($tools['pkg_manager']['name'] ?? '');
        echo '<span class="gs-pill">' . esc_html('pkg: ' . ('' !== $pkg_name ? $pkg_name : __('none', 'juslintek-security'))) . '</span>';
        echo '</div></div>';
        echo '</div>';
        echo '</div>'; // End Diagnostics Card

        // Card 2: Stored Detections (Paginated 20/page)
        $det_counts   = (array) ($detections_data['counts'] ?? []);
        $det_rows     = (array) ($detections_data['detections'] ?? []);
        $det_tot_filt = (int) ($detections_data['total_filtered'] ?? count($det_rows));
        $det_tot_pg   = (int) ($detections_data['total_pages'] ?? 1);

        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Detected Incidents (Plugin Store)', 'juslintek-security') . '</h2>';

        echo '<div id="juslintek-det-counts" class="gs-pills" style="margin-bottom:12px;">';
        echo '<span class="gs-pill"><strong>' . esc_html__('Open:', 'juslintek-security') . '</strong> ' . esc_html((string) ($det_counts['open'] ?? 0)) . '</span>';
        echo '<span class="gs-pill" style="background:#fcf0f1; color:#b32d2e;"><strong>' . esc_html__('Critical:', 'juslintek-security') . '</strong> ' . esc_html((string) ($det_counts['critical'] ?? 0)) . '</span>';
        echo '<span class="gs-pill" style="background:#fcf5eb; color:#996800;"><strong>' . esc_html__('High:', 'juslintek-security') . '</strong> ' . esc_html((string) ($det_counts['high'] ?? 0)) . '</span>';
        echo '<span class="gs-pill" style="background:#f0f6fc; color:#135e96;"><strong>' . esc_html__('Medium:', 'juslintek-security') . '</strong> ' . esc_html((string) ($det_counts['medium'] ?? 0)) . '</span>';
        echo '<span class="gs-pill"><strong>' . esc_html__('Total:', 'juslintek-security') . '</strong> ' . esc_html((string) ($det_counts['total'] ?? 0)) . '</span>';
        echo '</div>';

        echo '<div class="gs-toolbar">';
        echo '<input type="search" id="juslintek-det-search" placeholder="' . esc_attr__('Search by file or rule...', 'juslintek-security') . '" style="width:210px;">';
        echo '<select id="juslintek-det-severity">';
        echo '<option value="all">' . esc_html__('All severities', 'juslintek-security') . '</option>';
        echo '<option value="critical">' . esc_html__('Critical', 'juslintek-security') . '</option>';
        echo '<option value="high">' . esc_html__('High', 'juslintek-security') . '</option>';
        echo '<option value="medium">' . esc_html__('Medium', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '<select id="juslintek-det-status">';
        echo '<option value="all" selected>' . esc_html__('All statuses', 'juslintek-security') . '</option>';
        echo '<option value="open">' . esc_html__('Open', 'juslintek-security') . '</option>';
        echo '<option value="acknowledged">' . esc_html__('Acknowledged', 'juslintek-security') . '</option>';
        echo '<option value="resolved">' . esc_html__('Resolved', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '<button type="button" id="juslintek-trail-now-btn" class="button button-primary">' . esc_html__('Trail Logs Now', 'juslintek-security') . '</button>';
        echo '<button type="button" id="juslintek-det-purge-btn" class="button button-secondary">' . esc_html__('Purge Manifest-Verified', 'juslintek-security') . '</button>';
        echo '<button type="button" id="juslintek-det-bulk-ack-btn" class="button button-secondary">' . esc_html__('Acknowledge Filtered', 'juslintek-security') . '</button>';
        echo '<button type="button" id="juslintek-det-clear-btn" class="button button-secondary">' . esc_html__('Clear Resolved', 'juslintek-security') . '</button>';
        echo '<span id="juslintek-trail-msg" class="gs-msg"></span>';
        echo '</div>';

        echo '<table class="widefat striped">';
        echo '<thead><tr>';
        echo '<th style="width:145px;">' . esc_html__('Time', 'juslintek-security') . '</th>';
        echo '<th style="width:90px;">' . esc_html__('Severity', 'juslintek-security') . '</th>';
        echo '<th>' . esc_html__('Detection', 'juslintek-security') . '</th>';
        echo '<th>' . esc_html__('File', 'juslintek-security') . '</th>';
        echo '<th style="width:100px;">' . esc_html__('Component', 'juslintek-security') . '</th>';
        echo '<th style="width:100px;">' . esc_html__('Status', 'juslintek-security') . '</th>';
        echo '<th style="width:190px;">' . esc_html__('Actions', 'juslintek-security') . '</th>';
        echo '</tr></thead>';
        echo '<tbody id="juslintek-detections-body">';
        if (empty($det_rows)) {
            echo '<tr><td colspan="7" style="text-align:center; color:#646970; padding:16px;">' . esc_html__('No stored detections.', 'juslintek-security') . '</td></tr>';
        } else {
            foreach ($det_rows as $det) {
                $det_id   = (string) ($det['id'] ?? '');
                $det_sev  = (string) ($det['severity'] ?? 'medium');
                $det_stat = (string) ($det['status'] ?? 'open');
                echo '<tr>';
                echo '<td><span style="font-size:12px;">' . esc_html((string) ($det['event_time'] ?? $det['detected_at'] ?? '')) . '</span></td>';
                echo '<td><span class="gs-badge ' . esc_attr(UiHelpers::badge_class($det_sev)) . '">' . esc_html(strtoupper($det_sev)) . '</span></td>';
                echo '<td><strong>' . esc_html((string) ($det['title'] ?? '')) . '</strong><div style="font-size:11px; color:#646970;">' . esc_html((string) ($det['details'] ?? '')) . '</div></td>';
                echo '<td><code style="word-break:break-all;">' . esc_html((string) ($det['path'] ?? '')) . '</code></td>';
                echo '<td><code>' . esc_html((string) ($det['component'] ?? '')) . '</code></td>';
                echo '<td><span class="gs-badge ' . esc_attr(UiHelpers::badge_class($det_stat)) . '">' . esc_html($det_stat) . '</span></td>';
                echo '<td style="white-space:nowrap;">';
                if ('acknowledged' !== $det_stat) {
                    echo '<button type="button" class="button button-small juslintek-det-action-btn" data-id="' . esc_attr($det_id) . '" data-status="acknowledged" style="margin-right:4px;">' . esc_html__('Acknowledge', 'juslintek-security') . '</button>';
                }
                if ('resolved' !== $det_stat) {
                    echo '<button type="button" class="button button-small juslintek-det-action-btn" data-id="' . esc_attr($det_id) . '" data-status="resolved" style="margin-right:4px;">' . esc_html__('Resolve', 'juslintek-security') . '</button>';
                }
                if ('open' !== $det_stat) {
                    echo '<button type="button" class="button button-small juslintek-det-action-btn" data-id="' . esc_attr($det_id) . '" data-status="open">' . esc_html__('Reopen', 'juslintek-security') . '</button>';
                }
                echo '</td>';
                echo '</tr>';
            }
        }
        echo '</tbody></table>';

        echo '<div id="juslintek-det-pager" class="gs-pager">';
        echo '<span id="juslintek-det-pager-info">' . esc_html(sprintf(
            /* translators: 1: total pages, 2: total items */
            __('Page 1 of %1$d (%2$d total)', 'juslintek-security'),
            $det_tot_pg,
            $det_tot_filt
        )) . '</span>';
        echo '<div class="gs-pager-btns">';
        echo '<button type="button" id="juslintek-det-prev" class="button button-small" disabled>' . esc_html__('Previous', 'juslintek-security') . '</button>';
        echo '<button type="button" id="juslintek-det-next" class="button button-small"' . ($det_tot_pg <= 1 ? ' disabled' : '') . '>' . esc_html__('Next', 'juslintek-security') . '</button>';
        echo '</div></div>';
        echo '</div>'; // End Detections Card

        // Card 3: Live Event Log Trail & Filter (Paginated 20/page)
        $event_rows    = (array) ($events_data['events'] ?? []);
        $used_sources  = (array) ($events_data['sources'] ?? []);
        $state_sources = (array) ($trail_state['sources'] ?? []);
        $ev_tot_filt   = (int) ($events_data['total_filtered'] ?? count($event_rows));
        $ev_tot_pg     = (int) ($events_data['total_pages'] ?? 1);

        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Real-Time Event Log Trail & Filtering', 'juslintek-security') . '</h2>';
        echo '<p id="juslintek-log-sources-info" style="font-size:12px; color:#50575e; margin:0 0 12px 0;">';
        echo esc_html(self::format_log_sources_summary($used_sources, $state_sources));
        echo '</p>';

        echo '<div class="gs-toolbar">';
        echo '<input type="search" id="juslintek-log-search" placeholder="' . esc_attr__('Filter log entries...', 'juslintek-security') . '" style="width:200px;">';
        echo '<select id="juslintek-log-event">';
        echo '<option value="all">' . esc_html__('All events', 'juslintek-security') . '</option>';
        foreach (['CLOSE_WRITE', 'CREATE', 'DELETE', 'MOVED_TO', 'AUDIT_WRITE'] as $ev_name) {
            echo '<option value="' . esc_attr($ev_name) . '">' . esc_html($ev_name) . '</option>';
        }
        echo '</select>';
        echo '<select id="juslintek-log-component">';
        echo '<option value="all">' . esc_html__('All components', 'juslintek-security') . '</option>';
        foreach (['core', 'mu-plugins', 'plugins', 'themes', 'uploads', 'config', 'vendor', 'other'] as $comp_name) {
            echo '<option value="' . esc_attr($comp_name) . '">' . esc_html($comp_name) . '</option>';
        }
        echo '</select>';
        echo '<select id="juslintek-log-since">';
        echo '<option value="15m">' . esc_html__('15m', 'juslintek-security') . '</option>';
        echo '<option value="1h">' . esc_html__('1h', 'juslintek-security') . '</option>';
        echo '<option value="24h">' . esc_html__('24h', 'juslintek-security') . '</option>';
        echo '<option value="7d">' . esc_html__('7d', 'juslintek-security') . '</option>';
        echo '<option value="all" selected>' . esc_html__('All time', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '<label style="display:inline-flex; align-items:center; gap:4px; font-size:12px;"><input type="checkbox" id="juslintek-log-suspicious"> ' . esc_html__('Suspicious only', 'juslintek-security') . '</label>';
        echo '<label style="display:inline-flex; align-items:center; gap:4px; font-size:12px;"><input type="checkbox" id="juslintek-log-autotrail"> ' . esc_html__('Auto-refresh (10s)', 'juslintek-security') . '</label>';
        echo '<button type="button" id="juslintek-log-refresh-btn" class="button button-secondary">' . esc_html__('Filter / Refresh', 'juslintek-security') . '</button>';
        echo '</div>';

        echo '<table class="widefat striped">';
        echo '<thead><tr>';
        echo '<th style="width:155px;">' . esc_html__('Time', 'juslintek-security') . '</th>';
        echo '<th style="width:75px;">' . esc_html__('Source', 'juslintek-security') . '</th>';
        echo '<th style="width:130px;">' . esc_html__('Event', 'juslintek-security') . '</th>';
        echo '<th>' . esc_html__('File', 'juslintek-security') . '</th>';
        echo '<th style="width:100px;">' . esc_html__('Component', 'juslintek-security') . '</th>';
        echo '<th style="width:180px;">' . esc_html__('Assessment', 'juslintek-security') . '</th>';
        echo '</tr></thead>';
        echo '<tbody id="juslintek-logs-body">';
        if (empty($event_rows)) {
            echo '<tr><td colspan="6" style="text-align:center; color:#646970; padding:16px;">' . esc_html__('No log entries or no active log source.', 'juslintek-security') . '</td></tr>';
        } else {
            foreach ($event_rows as $ev) {
                $preview = isset($ev['detection_preview']) && is_array($ev['detection_preview']) ? $ev['detection_preview'] : null;
                echo '<tr>';
                echo '<td><span style="font-size:12px;">' . esc_html((string) ($ev['time'] ?? '')) . '</span></td>';
                echo '<td><code>' . esc_html((string) ($ev['source'] ?? '')) . '</code></td>';
                echo '<td><code>' . esc_html((string) ($ev['event'] ?? '')) . '</code></td>';
                echo '<td><code style="word-break:break-all;">' . esc_html((string) ($ev['path'] ?? '')) . '</code></td>';
                echo '<td><code>' . esc_html((string) ($ev['component'] ?? '')) . '</code></td>';
                echo '<td>' . ($preview ? esc_html((string) ($preview['severity'] ?? '') . ': ' . (string) ($preview['title'] ?? '')) : '-') . '</td>';
                echo '</tr>';
            }
        }
        echo '</tbody></table>';

        echo '<div id="juslintek-logs-pager" class="gs-pager">';
        echo '<span id="juslintek-logs-pager-info">' . esc_html(sprintf(
            /* translators: 1: total pages, 2: total items */
            __('Page 1 of %1$d (%2$d total)', 'juslintek-security'),
            $ev_tot_pg,
            $ev_tot_filt
        )) . '</span>';
        echo '<div class="gs-pager-btns">';
        echo '<button type="button" id="juslintek-logs-prev" class="button button-small" disabled>' . esc_html__('Previous', 'juslintek-security') . '</button>';
        echo '<button type="button" id="juslintek-logs-next" class="button button-small"' . ($ev_tot_pg <= 1 ? ' disabled' : '') . '>' . esc_html__('Next', 'juslintek-security') . '</button>';
        echo '</div></div>';
        echo '</div>'; // End Logs Card

        // Optional OS-Level Hardening Commands (clean collapsible details at the bottom)
        echo '<details class="gs-collapsible">';
        echo '<summary>' . esc_html__('Optional OS-Level Hardening Commands (auditd / systemd / cron.d / WP-CLI)', 'juslintek-security') . '</summary>';
        echo '<p style="margin:10px 0 8px 0; font-size:12px; color:#50575e;">';
        echo esc_html__('Note: Linux kernel auditd runs as root (PHP cannot disable it or forge audit logs), while juslintek-fim.service (inotifywait) and wp cron run under PHP user privileges.', 'juslintek-security');
        echo '</p>';

        echo '<div class="gs-toolbar">';
        echo '<label for="juslintek-service-user-mode" style="font-weight:600;">' . esc_html__('Service user:', 'juslintek-security') . '</label>';
        echo '<select id="juslintek-service-user-mode" style="max-width:100%;">';
        echo '<option value="php" selected>' . esc_html(sprintf(
            /* translators: 1: user, 2: group */
            __('PHP user (%1$s:%2$s) - recommended', 'juslintek-security'),
            $runtime_user,
            $runtime_group
        )) . '</option>';
        echo '<option value="root">' . esc_html__('root - read-only for PHP (/var/log/juslintek-fim.jsonl)', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '</div>';

        echo '<div id="juslintek-wizard-steps">';
        foreach ($steps as $idx => $step) {
            $st  = (string) ($step['status'] ?? 'optional');
            $cmd = trim((string) ($step['command'] ?? ''));
            $ttl = ($idx + 1) . '. ' . (string) ($step['title'] ?? '');
            echo '<div style="margin-top:10px; border:1px solid #dcdcde; border-radius:4px; padding:10px 12px; background:#fff;">';
            echo '<div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">';
            echo '<strong>' . esc_html($ttl) . '</strong>';
            echo '<span class="gs-badge ' . esc_attr(UiHelpers::badge_class($st)) . '">' . esc_html(self::step_status_label($st)) . '</span>';
            echo '</div>';
            if (!empty($step['reason'])) {
                echo '<p style="margin:4px 0; font-size:12px;">' . esc_html((string) $step['reason']) . '</p>';
            }
            if (!empty($step['note'])) {
                echo '<p style="margin:0 0 6px 0; font-size:11px; color:#646970;">' . esc_html((string) $step['note']) . '</p>';
            }
            if ('' !== $cmd) {
                UiHelpers::render_code_block($ttl, $cmd);
            }
            echo '</div>';
        }
        echo '</div>';

        $wpcli_cmd = (string) ($recs['wpcli'] ?? '');
        if ('' !== $wpcli_cmd) {
            echo '<div style="margin-top:12px;">';
            UiHelpers::render_code_block(__('WP-CLI Command Reference', 'juslintek-security'), $wpcli_cmd, 'juslintek-wizard-wpcli-cmd');
            echo '</div>';
        }
        echo '</details>';

        UiHelpers::render_copy_helper_js();
        self::render_js($nonce);
    }

    private static function check_status_label(string $status): string {
        return match ($status) {
            'ok'           => __('✓ OK', 'juslintek-security'),
            'warn'         => __('⚠ Warning', 'juslintek-security'),
            'unverifiable' => __('? Needs root', 'juslintek-security'),
            default        => __('✗ Missing', 'juslintek-security'),
        };
    }

    private static function step_status_label(string $status): string {
        return match ($status) {
            'done'          => __('Done', 'juslintek-security'),
            'action_needed' => __('Action Needed', 'juslintek-security'),
            'manual_verify' => __('Verify as root', 'juslintek-security'),
            default         => __('Optional', 'juslintek-security'),
        };
    }

    /**
     * @param array<int,string>   $used_sources
     * @param array<string,mixed> $state_sources
     */
    private static function format_log_sources_summary(array $used_sources, array $state_sources): string {
        $parts = [];
        if (!empty($used_sources)) {
            $parts[] = __('Active sources: ', 'juslintek-security') . implode(', ', $used_sources);
        } else {
            $parts[] = __('No active readable log sources found', 'juslintek-security');
        }
        if (!empty($state_sources)) {
            $cursors = [];
            foreach ($state_sources as $src_path => $cursor) {
                if (!is_array($cursor)) {
                    continue;
                }
                $cursors[] = basename((string) $src_path)
                    . ' (offset: ' . (int) ($cursor['offset'] ?? 0)
                    . ', last trailed: ' . (string) ($cursor['last_trailed_at'] ?? '-') . ')';
            }
            if (!empty($cursors)) {
                $parts[] = __('Cursors: ', 'juslintek-security') . implode('; ', $cursors);
            }
        }
        return implode(' | ', $parts);
    }

    /**
     * Render safe DOM JS for Server diagnostics, paginated detections, paginated logs, and quick actions.
     */
    private static function render_js(string $nonce): void {
        $ajax_url = admin_url('admin-ajax.php');
        $header   = sprintf(
            "var ajaxEndpoint = (typeof ajaxurl !== 'undefined') ? ajaxurl : %s;\nvar nonce = %s;\nvar perPage = %d;\n",
            wp_json_encode($ajax_url),
            wp_json_encode($nonce),
            (int) self::PER_PAGE
        );

        $body = <<<'JS'
document.addEventListener('DOMContentLoaded', function() {
    var detPage = 1;
    var logsPage = 1;

    function clearNode(node) {
        while (node && node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function el(tag, text, cls) {
        var n = document.createElement(tag);
        if (typeof text === 'string') n.textContent = text;
        if (cls) n.className = cls;
        return n;
    }

    function badgeCls(level) {
        var v = String(level || '').toLowerCase();
        if (v === 'ok' || v === 'pass' || v === 'done' || v === 'resolved' || v === 'logged') return 'gs-badge gs-badge-ok';
        if (v === 'warn' || v === 'warning' || v === 'medium' || v === 'acknowledged' || v === 'unverifiable' || v === 'manual_verify') return 'gs-badge gs-badge-warn';
        if (v === 'critical' || v === 'high' || v === 'fail' || v === 'missing' || v === 'action_needed' || v === 'blocked') return 'gs-badge gs-badge-danger';
        if (v === 'info' || v === 'monitor' || v === 'open') return 'gs-badge gs-badge-info';
        return 'gs-badge gs-badge-muted';
    }

    function postAjax(action, params) {
        var fd = new FormData();
        fd.append('action', action);
        fd.append('nonce', nonce);
        Object.keys(params || {}).forEach(function(k) {
            fd.append(k, params[k]);
        });
        return fetch(ajaxEndpoint, { method: 'POST', body: fd }).then(function(r) { return r.json(); });
    }

    // 1. Server Diagnostic Refresh & Autoconfig
    var wizardRunBtn = document.getElementById('juslintek-wizard-run-btn');
    var wizardSpinner = document.getElementById('juslintek-wizard-spinner');
    var userModeSelect = document.getElementById('juslintek-service-user-mode');
    var autoCfgBtn = document.getElementById('gs-srv-autoconfig-btn');
    var autoCfgMsg = document.getElementById('gs-srv-autoconfig-msg');

    function checkStatusLabel(s) {
        if (s === 'ok') return '✓ OK';
        if (s === 'warn') return '⚠ Warning';
        if (s === 'unverifiable') return '? Needs root';
        return '✗ Missing';
    }

    function stepStatusLabel(s) {
        if (s === 'done') return 'Done';
        if (s === 'action_needed') return 'Action Needed';
        if (s === 'manual_verify') return 'Verify as root';
        return 'Optional';
    }

    function renderCodeBlockDom(parent, title, code) {
        var wrap = el('div', null, 'gs-code-wrap');
        var head = el('div', null, 'gs-code-head');
        head.appendChild(el('span', title));
        var btn = el('button', 'Copy', 'button button-small juslintek-copy-btn');
        btn.type = 'button';
        btn.setAttribute('data-copy', code);
        head.appendChild(btn);
        wrap.appendChild(head);
        wrap.appendChild(el('pre', code, 'gs-code-pre'));
        parent.appendChild(wrap);
    }

    function renderWizard(data) {
        var summary = data.summary || {};
        var os = data.os || {};
        var runtime = data.runtime || {};
        var recs = data.recommendations || {};

        var checkedAt = document.getElementById('juslintek-wizard-checked-at');
        if (checkedAt) checkedAt.textContent = data.checked_at || '';

        var badge = document.getElementById('juslintek-wizard-overall-badge');
        if (badge) {
            var ov = summary.overall || 'warn';
            badge.className = badgeCls(ov === 'ok' ? 'ok' : (ov === 'needs_setup' ? 'fail' : 'warn'));
            badge.textContent = ov === 'ok' ? 'Ready' : (ov === 'needs_setup' ? 'Needs Setup' : 'Partial Setup');
        }

        var passed = document.getElementById('juslintek-wizard-passed-count');
        if (passed) passed.textContent = (summary.passed || 0) + ' / ' + (summary.total || 0);
        var osMeta = document.getElementById('juslintek-wizard-os-meta');
        if (osMeta) osMeta.textContent = (os.pretty_name || '') + ' (' + (os.machine || '') + ' / ' + (os.audit_arch || '') + ')';
        var rtMeta = document.getElementById('juslintek-wizard-runtime-meta');
        if (rtMeta) rtMeta.textContent = (runtime.user || 'unknown') + ':' + (runtime.group || 'unknown');
        var seMeta = document.getElementById('juslintek-wizard-selinux-meta');
        if (seMeta) seMeta.textContent = runtime.selinux || 'unknown';
        var initMeta = document.getElementById('juslintek-wizard-init-meta');
        if (initMeta) initMeta.textContent = os.init_system || 'none';
        var tierMeta = document.getElementById('juslintek-wizard-tier-meta');
        if (tierMeta) tierMeta.textContent = recs.tier || 'autonomous_php';

        var checksBody = document.getElementById('juslintek-wizard-checks-body');
        if (checksBody) {
            clearNode(checksBody);
            (data.checks || []).forEach(function(chk) {
                var tr = document.createElement('tr');
                var tdSt = document.createElement('td');
                tdSt.appendChild(el('span', checkStatusLabel(chk.status), badgeCls(chk.status)));
                var tdLbl = document.createElement('td');
                tdLbl.appendChild(el('strong', chk.label || ''));
                var tdDet = document.createElement('td');
                tdDet.appendChild(el('code', chk.detail || ''));
                tr.appendChild(tdSt);
                tr.appendChild(tdLbl);
                tr.appendChild(tdDet);
                checksBody.appendChild(tr);
            });
        }

        var procBox = document.getElementById('juslintek-wizard-processes');
        if (procBox) {
            clearNode(procBox);
            var procs = data.processes || [];
            if (!procs.length) {
                var sp = el('span', 'No running inotifywait processes detected');
                sp.style.color = '#646970';
                procBox.appendChild(sp);
            } else {
                procs.forEach(function(proc) {
                    var row = document.createElement('div');
                    row.style.marginBottom = '4px';
                    row.appendChild(el('code', 'PID ' + (proc.pid || '')));
                    row.appendChild(document.createTextNode(' (' + (proc.user || '') + ') '));
                    row.appendChild(el('span', proc.matches_web_dir ? 'Matching path' : 'Other path', badgeCls(proc.matches_web_dir ? 'ok' : 'warn')));
                    procBox.appendChild(row);
                });
            }
        }

        var toolsBox = document.getElementById('juslintek-wizard-tools');
        if (toolsBox) {
            clearNode(toolsBox);
            var tools = data.tools || {};
            ['auditctl', 'augenrules', 'inotifywait', 'systemctl', 'wp', 'aide', 'git'].forEach(function(tkey) {
                var avail = tools[tkey] && tools[tkey].available;
                toolsBox.appendChild(el('span', tkey + ': ' + (avail ? 'OK' : '-'), badgeCls(avail ? 'ok' : 'muted')));
            });
            var pkgName = (tools.pkg_manager && tools.pkg_manager.name) ? tools.pkg_manager.name : 'none';
            toolsBox.appendChild(el('span', 'pkg: ' + pkgName, 'gs-pill'));
        }

        var stepsBox = document.getElementById('juslintek-wizard-steps');
        if (stepsBox) {
            clearNode(stepsBox);
            (recs.steps || []).forEach(function(step, idx) {
                var st = step.status || 'optional';
                var ttl = (idx + 1) + '. ' + (step.title || '');
                var card = document.createElement('div');
                card.style.marginTop = '10px';
                card.style.border = '1px solid #dcdcde';
                card.style.borderRadius = '4px';
                card.style.padding = '10px 12px';
                card.style.background = '#fff';

                var hdr = document.createElement('div');
                hdr.style.display = 'flex';
                hdr.style.justifyContent = 'space-between';
                hdr.style.alignItems = 'center';
                hdr.appendChild(el('strong', ttl));
                hdr.appendChild(el('span', stepStatusLabel(st), badgeCls(st)));
                card.appendChild(hdr);

                if (step.reason) {
                    var pR = el('p', step.reason);
                    pR.style.margin = '4px 0';
                    pR.style.fontSize = '12px';
                    card.appendChild(pR);
                }
                if (step.note) {
                    var pN = el('p', step.note);
                    pN.style.margin = '0 0 6px 0';
                    pN.style.fontSize = '11px';
                    pN.style.color = '#646970';
                    card.appendChild(pN);
                }
                var cmd = (step.command || '').trim();
                if (cmd) renderCodeBlockDom(card, ttl, cmd);
                stepsBox.appendChild(card);
            });
        }

        var wpcliPre = document.getElementById('juslintek-wizard-wpcli-cmd');
        if (wpcliPre) {
            wpcliPre.textContent = recs.wpcli || '';
            var wrap = wpcliPre.closest('.gs-code-wrap');
            var cp = wrap ? wrap.querySelector('.juslintek-copy-btn') : null;
            if (cp) cp.setAttribute('data-copy', recs.wpcli || '');
        }
    }

    function runWizard() {
        if (wizardRunBtn) wizardRunBtn.disabled = true;
        if (wizardSpinner) wizardSpinner.classList.add('is-active');
        var mode = userModeSelect ? userModeSelect.value : 'php';
        postAjax('juslintek_security_server_wizard', { service_user_mode: mode })
            .then(function(res) {
                if (res && res.success && res.data) renderWizard(res.data);
            })
            .finally(function() {
                if (wizardRunBtn) wizardRunBtn.disabled = false;
                if (wizardSpinner) wizardSpinner.classList.remove('is-active');
            });
    }

    if (wizardRunBtn) wizardRunBtn.addEventListener('click', runWizard);
    if (userModeSelect) userModeSelect.addEventListener('change', runWizard);

    if (autoCfgBtn) {
        autoCfgBtn.addEventListener('click', function() {
            autoCfgBtn.disabled = true;
            if (wizardSpinner) wizardSpinner.classList.add('is-active');
            if (autoCfgMsg) {
                autoCfgMsg.style.color = '#2271b1';
                autoCfgMsg.textContent = 'Running PHP configuration...';
            }
            postAjax('juslintek_security_wizard_autoconfig', {
                waf_mode: 'monitor',
                sync_wp_checksums: '1',
                run_scans: '1'
            }).then(function(res) {
                if (res && res.success && res.data) {
                    if (autoCfgMsg) {
                        autoCfgMsg.style.color = '#00a32a';
                        autoCfgMsg.textContent = 'PHP configuration complete. Score: ' + ((res.data.audit && res.data.audit.score) || 0) + '/100.';
                    }
                    runWizard();
                    fetchDetections(1);
                } else if (autoCfgMsg) {
                    autoCfgMsg.style.color = '#d63638';
                    autoCfgMsg.textContent = 'Configuration failed.';
                }
            }).finally(function() {
                autoCfgBtn.disabled = false;
                if (wizardSpinner) wizardSpinner.classList.remove('is-active');
            });
        });
    }

    // 2. Paginated Detections UI
    var detSearch = document.getElementById('juslintek-det-search');
    var detSeverity = document.getElementById('juslintek-det-severity');
    var detStatus = document.getElementById('juslintek-det-status');
    var detClearBtn = document.getElementById('juslintek-det-clear-btn');
    var detPurgeBtn = document.getElementById('juslintek-det-purge-btn');
    var detBulkAckBtn = document.getElementById('juslintek-det-bulk-ack-btn');
    var trailNowBtn = document.getElementById('juslintek-trail-now-btn');
    var trailMsg = document.getElementById('juslintek-trail-msg');

    function renderDetectionCounts(counts) {
        var box = document.getElementById('juslintek-det-counts');
        if (!box || !counts) return;
        clearNode(box);
        var items = [
            ['Open:', counts.open || 0, '#f0f0f1', '#1d2327'],
            ['Critical:', counts.critical || 0, '#fcf0f1', '#b32d2e'],
            ['High:', counts.high || 0, '#fcf5eb', '#996800'],
            ['Medium:', counts.medium || 0, '#f0f6fc', '#135e96'],
            ['Total:', counts.total || 0, '#f0f0f1', '#1d2327']
        ];
        items.forEach(function(item) {
            var pill = el('span', null, 'gs-pill');
            pill.style.background = item[2];
            pill.style.color = item[3];
            pill.appendChild(el('strong', item[0] + ' '));
            pill.appendChild(document.createTextNode(String(item[1])));
            box.appendChild(pill);
        });
    }

    function renderDetections(data) {
        if (!data) return;
        renderDetectionCounts(data.counts || {});
        var tbody = document.getElementById('juslintek-detections-body');
        if (!tbody) return;
        clearNode(tbody);
        var rows = data.detections || [];
        if (!rows.length) {
            var emptyTr = document.createElement('tr');
            var emptyTd = el('td', 'No stored detections.');
            emptyTd.colSpan = 7;
            emptyTd.style.textAlign = 'center';
            emptyTd.style.color = '#646970';
            emptyTd.style.padding = '16px';
            emptyTr.appendChild(emptyTd);
            tbody.appendChild(emptyTr);
        } else {
            rows.forEach(function(det) {
                var tr = document.createElement('tr');
                var tdTime = document.createElement('td');
                var spT = el('span', det.event_time || det.detected_at || '');
                spT.style.fontSize = '12px';
                tdTime.appendChild(spT);

                var sev = det.severity || 'medium';
                var tdSev = document.createElement('td');
                tdSev.appendChild(el('span', sev.toUpperCase(), badgeCls(sev)));

                var tdTitle = document.createElement('td');
                tdTitle.appendChild(el('strong', det.title || ''));
                var dDiv = el('div', det.details || '');
                dDiv.style.fontSize = '11px';
                dDiv.style.color = '#646970';
                tdTitle.appendChild(dDiv);

                var tdPath = document.createElement('td');
                var cPath = el('code', det.path || '');
                cPath.style.wordBreak = 'break-all';
                tdPath.appendChild(cPath);

                var tdComp = document.createElement('td');
                tdComp.appendChild(el('code', det.component || ''));

                var st = det.status || 'open';
                var tdStat = document.createElement('td');
                tdStat.appendChild(el('span', st, badgeCls(st)));

                var tdAct = document.createElement('td');
                tdAct.style.whiteSpace = 'nowrap';
                var actions = [];
                if (st !== 'acknowledged') actions.push(['Acknowledge', 'acknowledged']);
                if (st !== 'resolved') actions.push(['Resolve', 'resolved']);
                if (st !== 'open') actions.push(['Reopen', 'open']);
                actions.forEach(function(act, i) {
                    var b = el('button', act[0], 'button button-small juslintek-det-action-btn');
                    b.type = 'button';
                    if (i < actions.length - 1) b.style.marginRight = '4px';
                    b.setAttribute('data-id', det.id || '');
                    b.setAttribute('data-status', act[1]);
                    tdAct.appendChild(b);
                });

                tr.appendChild(tdTime);
                tr.appendChild(tdSev);
                tr.appendChild(tdTitle);
                tr.appendChild(tdPath);
                tr.appendChild(tdComp);
                tr.appendChild(tdStat);
                tr.appendChild(tdAct);
                tbody.appendChild(tr);
            });
        }

        detPage = Number(data.page || 1);
        var totPages = Number(data.total_pages || 1);
        var totFilt = Number(data.total_filtered !== undefined ? data.total_filtered : rows.length);
        var infoEl = document.getElementById('juslintek-det-pager-info');
        var prevBtn = document.getElementById('juslintek-det-prev');
        var nextBtn = document.getElementById('juslintek-det-next');
        if (infoEl) infoEl.textContent = 'Page ' + detPage + ' of ' + totPages + ' (' + totFilt + ' total)';
        if (prevBtn) prevBtn.disabled = detPage <= 1;
        if (nextBtn) nextBtn.disabled = detPage >= totPages;
    }

    function currentDetFilters(pageOverride) {
        return {
            search: detSearch ? detSearch.value.trim() : '',
            severity: detSeverity ? detSeverity.value : 'all',
            status: detStatus ? detStatus.value : 'all',
            page: String(pageOverride || detPage),
            per_page: String(perPage)
        };
    }

    function fetchDetections(pageOverride) {
        var f = currentDetFilters(pageOverride);
        f.subaction = 'list';
        postAjax('juslintek_security_fim_detections', f).then(function(res) {
            if (res && res.success) renderDetections(res.data);
        });
    }

    var detTimer = null;
    if (detSearch) {
        detSearch.addEventListener('input', function() {
            clearTimeout(detTimer);
            detTimer = setTimeout(function() { fetchDetections(1); }, 250);
        });
    }
    if (detSeverity) detSeverity.addEventListener('change', function() { fetchDetections(1); });
    if (detStatus) detStatus.addEventListener('change', function() { fetchDetections(1); });

    var detPrev = document.getElementById('juslintek-det-prev');
    var detNext = document.getElementById('juslintek-det-next');
    if (detPrev) detPrev.addEventListener('click', function() { if (detPage > 1) fetchDetections(detPage - 1); });
    if (detNext) detNext.addEventListener('click', function() { fetchDetections(detPage + 1); });

    var detBody = document.getElementById('juslintek-detections-body');
    if (detBody) {
        detBody.addEventListener('click', function(e) {
            var btn = e.target && e.target.closest ? e.target.closest('.juslintek-det-action-btn') : null;
            if (!btn) return;
            var id = btn.getAttribute('data-id') || '';
            var newStatus = btn.getAttribute('data-status') || '';
            if (!id || !newStatus) return;
            var f = currentDetFilters(detPage);
            postAjax('juslintek_security_fim_detections', {
                subaction: 'update_status',
                id: id,
                status: newStatus,
                search: f.search,
                severity: f.severity,
                filter_status: f.status,
                page: f.page,
                per_page: f.per_page
            }).then(function(res) {
                if (res && res.success) renderDetections(res.data);
            });
        });
    }

    if (detPurgeBtn) {
        detPurgeBtn.addEventListener('click', function() {
            var f = currentDetFilters(1);
            postAjax('juslintek_security_fim_detections', {
                subaction: 'purge_verified',
                search: f.search,
                severity: f.severity,
                filter_status: f.status,
                page: '1',
                per_page: f.per_page
            }).then(function(res) {
                if (res && res.success) {
                    renderDetections(res.data);
                    if (trailMsg) {
                        trailMsg.style.color = '#00a32a';
                        trailMsg.textContent = 'Purged manifest-verified entries: ' + (res.data.removed || 0);
                    }
                }
            });
        });
    }

    if (detBulkAckBtn) {
        detBulkAckBtn.addEventListener('click', function() {
            if (!confirm('Acknowledge all filtered detections?')) return;
            var f = currentDetFilters(1);
            postAjax('juslintek_security_fim_detections', {
                subaction: 'bulk_status',
                new_status: 'acknowledged',
                search: f.search,
                severity: f.severity,
                filter_status: f.status,
                page: '1',
                per_page: f.per_page
            }).then(function(res) {
                if (res && res.success) {
                    renderDetections(res.data);
                    if (trailMsg) {
                        trailMsg.style.color = '#00a32a';
                        trailMsg.textContent = 'Acknowledged detections: ' + (res.data.updated || 0);
                    }
                }
            });
        });
    }

    if (detClearBtn) {
        detClearBtn.addEventListener('click', function() {
            if (!confirm('Clear all resolved detections?')) return;
            var f = currentDetFilters(1);
            postAjax('juslintek_security_fim_detections', {
                subaction: 'clear',
                clear_status: 'resolved',
                search: f.search,
                severity: f.severity,
                filter_status: f.status,
                page: '1',
                per_page: f.per_page
            }).then(function(res) {
                if (res && res.success) {
                    renderDetections(res.data);
                    if (trailMsg) {
                        trailMsg.style.color = '#00a32a';
                        trailMsg.textContent = 'Cleared detections: ' + (res.data.removed || 0);
                    }
                }
            });
        });
    }

    // 3. Paginated Log Trail & Filter UI
    var logSearch = document.getElementById('juslintek-log-search');
    var logEvent = document.getElementById('juslintek-log-event');
    var logComp = document.getElementById('juslintek-log-component');
    var logSince = document.getElementById('juslintek-log-since');
    var logSusp = document.getElementById('juslintek-log-suspicious');
    var logAuto = document.getElementById('juslintek-log-autotrail');
    var logRefreshBtn = document.getElementById('juslintek-log-refresh-btn');

    function renderSourcesSummary(sources, stateMap) {
        var infoEl = document.getElementById('juslintek-log-sources-info');
        if (!infoEl) return;
        var parts = [];
        if (sources && sources.length) {
            parts.push('Active sources: ' + sources.join(', '));
        } else {
            parts.push('No active readable log sources found');
        }
        if (stateMap && typeof stateMap === 'object') {
            var cursors = [];
            Object.keys(stateMap).forEach(function(k) {
                var c = stateMap[k] || {};
                var base = k.split('/').pop();
                cursors.push(base + ' (offset: ' + (c.offset || 0) + ', last trailed: ' + (c.last_trailed_at || '-') + ')');
            });
            if (cursors.length) parts.push('Cursors: ' + cursors.join('; '));
        }
        infoEl.textContent = parts.join(' | ');
    }

    function renderLogs(data, stateMap) {
        if (!data) return;
        if (stateMap !== undefined) renderSourcesSummary(data.sources || [], stateMap);
        var tbody = document.getElementById('juslintek-logs-body');
        if (!tbody) return;
        clearNode(tbody);
        var rows = data.events || [];
        if (!rows.length) {
            var emptyTr = document.createElement('tr');
            var emptyTd = el('td', 'No log entries or no active log source.');
            emptyTd.colSpan = 6;
            emptyTd.style.textAlign = 'center';
            emptyTd.style.color = '#646970';
            emptyTd.style.padding = '16px';
            emptyTr.appendChild(emptyTd);
            tbody.appendChild(emptyTr);
        } else {
            rows.forEach(function(ev) {
                var tr = document.createElement('tr');
                var tdTime = document.createElement('td');
                var sp = el('span', ev.time || '');
                sp.style.fontSize = '12px';
                tdTime.appendChild(sp);
                var tdSrc = document.createElement('td');
                tdSrc.appendChild(el('code', ev.source || ''));
                var tdEv = document.createElement('td');
                tdEv.appendChild(el('code', ev.event || ''));
                var tdPath = document.createElement('td');
                var cp = el('code', ev.path || '');
                cp.style.wordBreak = 'break-all';
                tdPath.appendChild(cp);
                var tdComp = document.createElement('td');
                tdComp.appendChild(el('code', ev.component || ''));
                var prev = ev.detection_preview || null;
                var tdEval = document.createElement('td', prev ? ((prev.severity || '') + ': ' + (prev.title || '')) : '-');
                tr.appendChild(tdTime);
                tr.appendChild(tdSrc);
                tr.appendChild(tdEv);
                tr.appendChild(tdPath);
                tr.appendChild(tdComp);
                tr.appendChild(tdEval);
                tbody.appendChild(tr);
            });
        }

        logsPage = Number(data.page || 1);
        var totPages = Number(data.total_pages || 1);
        var totFilt = Number(data.total_filtered !== undefined ? data.total_filtered : rows.length);
        var infoEl = document.getElementById('juslintek-logs-pager-info');
        var prevBtn = document.getElementById('juslintek-logs-prev');
        var nextBtn = document.getElementById('juslintek-logs-next');
        if (infoEl) infoEl.textContent = 'Page ' + logsPage + ' of ' + totPages + ' (' + totFilt + ' total)';
        if (prevBtn) prevBtn.disabled = logsPage <= 1;
        if (nextBtn) nextBtn.disabled = logsPage >= totPages;
    }

    function fetchLogs(pageOverride) {
        postAjax('juslintek_security_fim_logs', {
            search: logSearch ? logSearch.value.trim() : '',
            event: logEvent ? logEvent.value : 'all',
            component: logComp ? logComp.value : 'all',
            since: logSince ? logSince.value : 'all',
            only_suspicious: (logSusp && logSusp.checked) ? '1' : '0',
            page: String(pageOverride || logsPage),
            per_page: String(perPage)
        }).then(function(res) {
            if (res && res.success) renderLogs(res.data);
        });
    }

    function runTrailNow(silent) {
        if (trailNowBtn && !silent) trailNowBtn.disabled = true;
        postAjax('juslintek_security_fim_trail', { per_page: String(perPage) }).then(function(res) {
            if (!res || !res.success || !res.data) return;
            var tr = res.data.trail || {};
            if (trailMsg) {
                trailMsg.style.color = '#2271b1';
                trailMsg.textContent = 'Lines read: ' + (tr.lines_read || 0) + ', new detections: ' + (tr.new_detections || 0);
            }
            fetchDetections(1);
            renderSourcesSummary((res.data.events && res.data.events.sources) || [], tr.state || {});
            fetchLogs(1);
        }).finally(function() {
            if (trailNowBtn && !silent) trailNowBtn.disabled = false;
        });
    }

    if (trailNowBtn) trailNowBtn.addEventListener('click', function() { runTrailNow(false); });
    if (logRefreshBtn) logRefreshBtn.addEventListener('click', function() { fetchLogs(logsPage); });

    var logsPrev = document.getElementById('juslintek-logs-prev');
    var logsNext = document.getElementById('juslintek-logs-next');
    if (logsPrev) logsPrev.addEventListener('click', function() { if (logsPage > 1) fetchLogs(logsPage - 1); });
    if (logsNext) logsNext.addEventListener('click', function() { fetchLogs(logsPage + 1); });

    var logTimer = null;
    if (logSearch) {
        logSearch.addEventListener('input', function() {
            clearTimeout(logTimer);
            logTimer = setTimeout(function() { fetchLogs(1); }, 250);
        });
    }
    if (logEvent) logEvent.addEventListener('change', function() { fetchLogs(1); });
    if (logComp) logComp.addEventListener('change', function() { fetchLogs(1); });
    if (logSince) logSince.addEventListener('change', function() { fetchLogs(1); });
    if (logSusp) logSusp.addEventListener('change', function() { fetchLogs(1); });

    var autoInterval = null;
    if (logAuto) {
        logAuto.addEventListener('change', function() {
            if (autoInterval) {
                clearInterval(autoInterval);
                autoInterval = null;
            }
            if (logAuto.checked) {
                autoInterval = setInterval(function() { runTrailNow(true); }, 10000);
            }
        });
    }
    window.addEventListener('beforeunload', function() {
        if (autoInterval) {
            clearInterval(autoInterval);
            autoInterval = null;
        }
    });
});
JS;
        UiHelpers::print_inline_script($header . $body);
    }
}
