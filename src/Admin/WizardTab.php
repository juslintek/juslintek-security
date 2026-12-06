<?php declare(strict_types=1);

namespace Juslintek\Security\Admin;

use Juslintek\Security\ConfigAuditor;
use Juslintek\Security\EventMonitor;
use Juslintek\Security\FileIntegrity;
use Juslintek\Security\MalwareScanner;
use Juslintek\Security\RequestGuard;
use Juslintek\Security\Settings;
use Juslintek\Security\SetupWizard;
use Juslintek\Security\SignatureFeed;
use Juslintek\Security\ThreatIntel;

defined('ABSPATH') || exit;

/**
 * Interactive PHP-first Setup Wizard & Security Overview tab renderer.
 */
final class WizardTab {

    /**
     * Render the Wizard & Overview tab.
     */
    public static function render(string $nonce): void {
        $diag                = SetupWizard::diagnose('php');
        $audit               = (array) ($diag['audit'] ?? []);
        $php_caps            = (array) ($diag['php_capabilities'] ?? []);
        $signatures          = (array) ($diag['signatures'] ?? []);
        $malware             = is_array($diag['malware'] ?? null) ? $diag['malware'] : null;
        $server              = (array) ($diag['server'] ?? []);
        $det_counts          = (array) ($diag['detections_counts'] ?? []);
        $req_counts          = (array) ($diag['requests_counts'] ?? []);
        $wizard_completed_at = (string) ($diag['wizard_completed_at'] ?? '');

        $score        = (int) ($audit['score'] ?? 0);
        $grade        = (string) ($audit['grade'] ?? 'F');
        $audit_cnt    = (array) ($audit['counts'] ?? []);
        $audit_checks = (array) ($audit['checks'] ?? []);

        $runtime      = (array) ($server['runtime'] ?? []);
        $os           = (array) ($server['os'] ?? []);
        $recs         = (array) ($server['recommendations'] ?? []);
        $runtime_user = (string) ($runtime['user'] ?? 'unknown');
        $runtime_grp  = (string) ($runtime['group'] ?? 'unknown');
        $os_name      = (string) ($os['pretty_name'] ?? PHP_OS_FAMILY);

        $settings    = Settings::all();
        $waf_mode    = RequestGuard::get_mode();
        $fim_on      = !empty($settings['integrity_enabled']);
        $mal_cron_on = !empty($settings['malware_auto_scan']);
        $sig_cron_on = !empty($settings['signature_auto_update']);
        $twofa_on    = !empty($settings['twofa_enabled']);

        $score_bg = ($score >= 80) ? '#00a32a' : (($score >= 60) ? '#dba617' : '#d63638');

        // Hero Card
        echo '<div class="gs-card">';
        echo '<div class="gs-score-hero">';
        echo '<div class="gs-score-main">';
        echo '<div id="gs-wiz-score-circle" class="gs-score-circle" style="background:' . esc_attr($score_bg) . ';">';
        echo '<span id="gs-wiz-score-val" class="gs-score-num">' . esc_html((string) $score) . '</span>';
        echo '<span id="gs-wiz-score-grade" class="gs-score-grade">' . esc_html(sprintf(
            /* translators: %s: letter grade */
            __('Grade %s / 100', 'juslintek-security'),
            $grade
        )) . '</span>';
        echo '</div>';
        echo '<div>';
        echo '<h2 style="margin:0 0 4px 0;">' . esc_html__('Security Posture & PHP Setup Wizard', 'juslintek-security') . '</h2>';
        echo '<p style="margin:0 0 8px 0; color:#50575e; font-size:13px;">';
        echo esc_html(sprintf(
            /* translators: 1: pass count, 2: total checks, 3: PHP user, 4: PHP group, 5: OS name */
            __('Passed: %1$d of %2$d | PHP: %3$s:%4$s | OS: %5$s', 'juslintek-security'),
            (int) ($audit_cnt['pass'] ?? 0),
            (int) ($audit_cnt['total'] ?? 0),
            $runtime_user,
            $runtime_grp,
            $os_name
        ));
        echo '</p>';
        echo '<div id="gs-wiz-hero-pills" class="gs-pills">';
        echo '<span class="gs-pill"><strong>FIM:</strong> <span class="gs-badge ' . esc_attr($fim_on ? 'gs-badge-ok' : 'gs-badge-warn') . '">' . esc_html($fim_on ? __('Enabled', 'juslintek-security') : __('Disabled', 'juslintek-security')) . '</span></span>';
        echo '<span class="gs-pill"><strong>Malware:</strong> <span class="gs-badge ' . esc_attr($malware ? 'gs-badge-ok' : 'gs-badge-warn') . '">' . esc_html($malware ? __('Scanned', 'juslintek-security') : __('Not scanned', 'juslintek-security')) . '</span></span>';
        echo '<span class="gs-pill"><strong>Requests:</strong> <span class="gs-badge ' . esc_attr('block' === $waf_mode ? 'gs-badge-ok' : ('monitor' === $waf_mode ? 'gs-badge-info' : 'gs-badge-warn')) . '">' . esc_html(strtoupper($waf_mode)) . '</span></span>';
        echo '<span class="gs-pill"><strong>Signatures:</strong> <span class="gs-badge ' . esc_attr(!empty($signatures['last_updated']) ? 'gs-badge-ok' : 'gs-badge-warn') . '">' . esc_html((string) ($signatures['version'] ?? SignatureFeed::BUILTIN_VERSION)) . '</span></span>';
        echo '<span class="gs-pill"><strong>2FA:</strong> <span class="gs-badge ' . esc_attr($twofa_on ? 'gs-badge-ok' : 'gs-badge-muted') . '">' . esc_html($twofa_on ? __('Required', 'juslintek-security') : __('Optional', 'juslintek-security')) . '</span></span>';
        echo '</div>';
        echo '</div>';
        echo '</div>';

        echo '<div style="text-align:right;">';
        echo '<div style="font-size:12px; color:#646970; margin-bottom:4px;">' . esc_html__('Wizard Status', 'juslintek-security') . '</div>';
        if ('' !== $wizard_completed_at) {
            echo '<span id="gs-wiz-completed-badge" class="gs-badge gs-badge-ok">' . esc_html__('Configured', 'juslintek-security') . '</span>';
            echo '<div id="gs-wiz-completed-at" style="font-size:11px; color:#646970; margin-top:4px;">' . esc_html($wizard_completed_at) . '</div>';
        } else {
            echo '<span id="gs-wiz-completed-badge" class="gs-badge gs-badge-warn">' . esc_html__('Not Completed', 'juslintek-security') . '</span>';
            echo '<div id="gs-wiz-completed-at" style="font-size:11px; color:#646970; margin-top:4px;">' . esc_html__('Click the setup button below', 'juslintek-security') . '</div>';
        }
        echo '</div>';
        echo '</div>';
        echo '</div>';

        self::render_advisor_card();
        self::render_news_card();

        // Step 1: Environment & PHP capabilities + Security Audit checklist
        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Step 1. Environment & PHP Capability Check', 'juslintek-security') . '</h2>';

        $exts   = (array) ($php_caps['extensions'] ?? []);
        $clamav = (array) ($php_caps['clamav'] ?? []);
        $stor_w = !empty($php_caps['storage_writable']);

        echo '<div class="gs-pills" style="margin-bottom:12px;">';
        foreach (['simdjson', 'inotify', 'openssl', 'curl', 'posix', 'fileinfo'] as $ext) {
            $ok = !empty($exts[$ext]);
            echo '<span class="gs-pill">' . esc_html($ext) . ': <span class="gs-badge ' . esc_attr($ok ? 'gs-badge-ok' : 'gs-badge-muted') . '">' . esc_html($ok ? 'OK' : '-') . '</span></span>';
        }
        echo '<span class="gs-pill">clamav: <span class="gs-badge ' . esc_attr(!empty($clamav['available']) ? 'gs-badge-ok' : 'gs-badge-muted') . '">' . esc_html(!empty($clamav['available']) ? (string) ($clamav['type'] ?? 'OK') : '-') . '</span></span>';
        echo '<span class="gs-pill">storage_writable: <span class="gs-badge ' . esc_attr($stor_w ? 'gs-badge-ok' : 'gs-badge-danger') . '">' . esc_html($stor_w ? __('Yes', 'juslintek-security') : __('No', 'juslintek-security')) . '</span></span>';
        echo '</div>';

        if (!empty($php_caps['disable_wp_cron'])) {
            echo '<div style="padding:8px 12px; background:#fcf5eb; border-left:4px solid #dba617; font-size:12px; margin-bottom:12px;">';
            echo esc_html__('Note: DISABLE_WP_CRON is true - ensure system cron runs `wp cron event run --due-now` regularly.', 'juslintek-security');
            echo '</div>';
        } else {
            echo '<p style="margin:0 0 12px 0; font-size:12px; color:#646970;">' . esc_html((string) ($php_caps['wp_cron_note'] ?? '')) . '</p>';
        }

        echo '<table class="widefat striped">';
        echo '<thead><tr>';
        echo '<th style="width:110px;">' . esc_html__('Status', 'juslintek-security') . '</th>';
        echo '<th style="width:230px;">' . esc_html__('Check', 'juslintek-security') . '</th>';
        echo '<th style="width:70px;">' . esc_html__('Weight', 'juslintek-security') . '</th>';
        echo '<th>' . esc_html__('Details', 'juslintek-security') . '</th>';
        echo '<th>' . esc_html__('Recommendation', 'juslintek-security') . '</th>';
        echo '</tr></thead>';
        echo '<tbody id="gs-wiz-audit-body">';
        foreach ($audit_checks as $chk) {
            $st  = (string) ($chk['status'] ?? 'fail');
            $lbl = match ($st) {
                'pass'  => __('Pass', 'juslintek-security'),
                'warn'  => __('Warning', 'juslintek-security'),
                default => __('Missing', 'juslintek-security'),
            };
            echo '<tr>';
            echo '<td><span class="gs-badge ' . esc_attr(UiHelpers::badge_class($st)) . '">' . esc_html($lbl) . '</span></td>';
            echo '<td><strong>' . esc_html((string) ($chk['label'] ?? '')) . '</strong></td>';
            echo '<td>' . esc_html((string) (int) ($chk['weight'] ?? 0)) . '</td>';
            echo '<td><code>' . esc_html((string) ($chk['detail'] ?? '')) . '</code></td>';
            echo '<td>' . esc_html('' !== (string) ($chk['fix_hint'] ?? '') ? (string) $chk['fix_hint'] : '-') . '</td>';
            echo '</tr>';
        }
        echo '</tbody></table>';
        echo '</div>';

        // Step 2: 1-Click PHP Auto-Configuration
        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Step 2. One-Click PHP Auto-Configuration (No SSH Required)', 'juslintek-security') . '</h2>';
        echo '<p style="margin:0 0 12px 0; color:#50575e; font-size:13px;">';
        echo esc_html__('Prepares hardened storage, applies safe defaults, syncs signatures, schedules WP-Cron events, clears manifest-verified FIM entries, and runs an initial scan.', 'juslintek-security');
        echo '</p>';

        echo '<div class="gs-toolbar">';
        echo '<label for="gs-wiz-waf-mode" style="font-weight:600;">' . esc_html__('Request mode:', 'juslintek-security') . '</label>';
        echo '<select id="gs-wiz-waf-mode">';
        echo '<option value="monitor"' . selected($waf_mode, 'monitor', false) . '>' . esc_html__('Monitor and log - safe default', 'juslintek-security') . '</option>';
        echo '<option value="block"' . selected($waf_mode, 'block', false) . '>' . esc_html__('Active blocking + auto-ban', 'juslintek-security') . '</option>';
        echo '</select>';

        echo '<label style="display:inline-flex; align-items:center; gap:5px; font-size:13px;">';
        echo '<input type="checkbox" id="gs-wiz-sync-wp" checked> ';
        echo esc_html__('Update signatures and WordPress.org checksums', 'juslintek-security');
        echo '</label>';

        echo '<label style="display:inline-flex; align-items:center; gap:5px; font-size:13px;">';
        echo '<input type="checkbox" id="gs-wiz-run-scans" checked> ';
        echo esc_html__('Run initial file integrity and malware scan', 'juslintek-security');
        echo '</label>';
        echo '</div>';

        echo '<div class="gs-toolbar">';
        echo '<button type="button" id="gs-wiz-run-btn" class="button button-primary button-hero">' . esc_html__('Auto-Configure Everything via PHP', 'juslintek-security') . '</button>';
        echo '<span id="gs-wiz-spinner" class="spinner" style="float:none; margin:0;"></span>';
        echo '<span id="gs-wiz-msg" class="gs-msg"></span>';
        echo '</div>';

        echo '<div id="gs-wiz-results" style="margin-top:10px;"></div>';
        echo '</div>';

        // Step 3: Active Protection Summary
        $cron_hooks = [
            'FIM scan'         => FileIntegrity::CRON_HOOK,
            'Event log trail'  => EventMonitor::CRON_HOOK,
            'Malware scan'     => MalwareScanner::CRON_HOOK,
            'Signature update' => SignatureFeed::CRON_HOOK,
        ];
        $scheduled_count = 0;
        if (function_exists('wp_next_scheduled')) {
            foreach ($cron_hooks as $hook) {
                if (wp_next_scheduled($hook)) {
                    ++$scheduled_count;
                }
            }
        }

        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Step 3. Active Protection', 'juslintek-security') . '</h2>';
        echo '<div id="gs-wiz-active-grid" class="gs-stepper">';

        echo '<div class="gs-step-box">';
        echo '<strong>' . esc_html__('File Integrity (FIM)', 'juslintek-security') . '</strong><br>';
        echo '<span class="gs-badge ' . esc_attr($fim_on ? 'gs-badge-ok' : 'gs-badge-warn') . '">' . esc_html($fim_on ? __('Active', 'juslintek-security') : __('Disabled', 'juslintek-security')) . '</span> ';
        echo '<span style="font-size:12px; color:#50575e;">' . esc_html(sprintf(
            /* translators: %d: count */
            __('Open incidents: %d', 'juslintek-security'),
            (int) ($det_counts['open'] ?? 0)
        )) . '</span>';
        echo '</div>';

        echo '<div class="gs-step-box">';
        echo '<strong>' . esc_html__('Malware Scanner', 'juslintek-security') . '</strong><br>';
        $mw_cnt = $malware ? count((array) ($malware['findings'] ?? [])) : 0;
        echo '<span class="gs-badge ' . esc_attr($mal_cron_on ? 'gs-badge-ok' : 'gs-badge-warn') . '">' . esc_html($mal_cron_on ? __('Daily cron', 'juslintek-security') : __('Manual', 'juslintek-security')) . '</span> ';
        echo '<span style="font-size:12px; color:#50575e;">' . esc_html($malware ? sprintf(
            /* translators: %d: count */
            __('Findings: %d', 'juslintek-security'),
            $mw_cnt
        ) : __('Not scanned yet', 'juslintek-security')) . '</span>';
        echo '</div>';

        echo '<div class="gs-step-box">';
        echo '<strong>' . esc_html__('Requests & WAF', 'juslintek-security') . '</strong><br>';
        echo '<span class="gs-badge ' . esc_attr(UiHelpers::badge_class($waf_mode)) . '">' . esc_html(strtoupper($waf_mode)) . '</span> ';
        echo '<span style="font-size:12px; color:#50575e;">' . esc_html(sprintf(
            /* translators: 1: 24h count, 2: active bans count */
            __('24h: %1$d | Bans: %2$d', 'juslintek-security'),
            (int) ($req_counts['last_24h'] ?? 0),
            (int) ($req_counts['active_bans'] ?? 0)
        )) . '</span>';
        echo '</div>';

        echo '<div class="gs-step-box">';
        echo '<strong>' . esc_html__('Signatures & WP-Cron', 'juslintek-security') . '</strong><br>';
        echo '<span class="gs-badge ' . esc_attr($sig_cron_on ? 'gs-badge-ok' : 'gs-badge-warn') . '">' . esc_html((string) ($signatures['version'] ?? SignatureFeed::BUILTIN_VERSION)) . '</span> ';
        echo '<span style="font-size:12px; color:#50575e;">' . esc_html(sprintf(
            /* translators: 1: scheduled count, 2: total hooks */
            __('Cron jobs: %1$d / %2$d', 'juslintek-security'),
            $scheduled_count,
            count($cron_hooks)
        )) . '</span>';
        echo '</div>';

        echo '</div>';
        echo '</div>';

        // Step 4: Optional OS-Level Hardening (collapsed secondary section)
        echo '<details class="gs-collapsible">';
        echo '<summary>' . esc_html__('Step 4. Optional OS-Level Hardening (After Wizard)', 'juslintek-security') . '</summary>';
        echo '<p style="margin:10px 0 8px 0; font-size:13px; color:#50575e;">';
        echo esc_html(sprintf(
            /* translators: 1: PHP user, 2: PHP group */
            __('These commands complement PHP protection at the OS kernel level: auditd requires root (CAP_AUDIT_CONTROL) so compromised PHP processes cannot tamper with audit logs, and juslintek-fim.service runs inotifywait as %1$s:%2$s with minimal CPU usage.', 'juslintek-security'),
            $runtime_user,
            $runtime_grp
        ));
        echo '</p>';

        echo '<div class="gs-toolbar">';
        echo '<label for="gs-wiz-svc-mode" style="font-weight:600;">' . esc_html__('Service user:', 'juslintek-security') . '</label>';
        echo '<select id="gs-wiz-svc-mode">';
        echo '<option value="php" selected>' . esc_html(sprintf(
            /* translators: 1: PHP user, 2: PHP group */
            __('PHP user (%1$s:%2$s) - recommended', 'juslintek-security'),
            $runtime_user,
            $runtime_grp
        )) . '</option>';
        echo '<option value="root">' . esc_html__('root - read-only for PHP (/var/log/juslintek-fim.jsonl)', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '<span id="gs-wiz-os-spinner" class="spinner" style="float:none; margin:0;"></span>';
        echo '</div>';

        echo '<div id="gs-wiz-os-steps">';
        self::render_os_upgrade_blocks($recs);
        echo '</div>';
        echo '</details>';

        UiHelpers::render_copy_helper_js();
        self::render_js($nonce);
    }

    /**
     * Render personalized configuration audit and recommendations card.
     */
    private static function render_advisor_card(): void {
        $cfg_audit     = ConfigAuditor::run();
        $intel_status  = ThreatIntel::get_status();
        $ai_configured = !empty($intel_status['ai_configured']);

        $verdict  = (string) ($cfg_audit['verdict'] ?? 'action_required');
        $headline = (string) ($cfg_audit['headline'] ?? '');
        $summary  = (string) ($cfg_audit['summary'] ?? '');
        $counts   = is_array($cfg_audit['counts'] ?? null) ? $cfg_audit['counts'] : [];
        $good     = is_array($cfg_audit['good'] ?? null) ? $cfg_audit['good'] : [];
        $improve  = is_array($cfg_audit['needs_improvement'] ?? null) ? $cfg_audit['needs_improvement'] : [];

        [$v_label, $v_badge] = self::advisor_verdict_meta($verdict);

        $settings_url = function_exists('admin_url')
            ? admin_url('options-general.php?page=juslintek-security&tab=general')
            : 'options-general.php?page=juslintek-security&tab=general';

        echo '<div id="gs-advisor-card" class="gs-card">';
        echo '<h2>' . esc_html__('Configuration Audit & Recommendations', 'juslintek-security') . '</h2>';

        // Verdict hero
        echo '<div style="padding:12px 14px; background:#f9f9fa; border:1px solid #dcdcde; border-radius:5px; margin-bottom:12px;">';
        echo '<div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; margin-bottom:6px;">';
        echo '<div style="display:flex; flex-wrap:wrap; align-items:center; gap:8px;">';
        echo '<span id="gs-advisor-verdict-badge" class="gs-badge ' . esc_attr($v_badge) . '">' . esc_html($v_label) . '</span>';
        echo '<strong id="gs-advisor-headline" style="font-size:14px;">' . esc_html($headline) . '</strong>';
        echo '</div>';
        echo '<div class="gs-pills">';
        echo '<span class="gs-pill">' . esc_html__('Good:', 'juslintek-security') . ' <strong id="gs-advisor-cnt-good">' . esc_html((string) (int) ($counts['good'] ?? 0)) . '</strong></span>';
        echo '<span class="gs-pill">' . esc_html__('Warnings:', 'juslintek-security') . ' <strong id="gs-advisor-cnt-warn">' . esc_html((string) (int) ($counts['warn'] ?? 0)) . '</strong></span>';
        echo '<span class="gs-pill">' . esc_html__('Action Required:', 'juslintek-security') . ' <strong id="gs-advisor-cnt-fail">' . esc_html((string) (int) ($counts['fail'] ?? 0)) . '</strong></span>';
        echo '</div>';
        echo '</div>';
        echo '<p id="gs-advisor-summary" style="margin:0; font-size:13px; color:#50575e;">' . esc_html($summary) . '</p>';
        echo '</div>';

        // Toolbar
        echo '<div class="gs-toolbar">';
        echo '<button type="button" id="gs-advisor-refresh-btn" class="button button-primary">' . esc_html__('Re-check Server Configuration', 'juslintek-security') . '</button>';
        echo '<span id="gs-advisor-spinner" class="spinner" style="float:none; margin:0;"></span>';
        if ($ai_configured) {
            echo '<button type="button" id="gs-ai-summary-btn" class="button button-secondary">' . esc_html__('AI Summary', 'juslintek-security') . '</button>';
        } else {
            echo '<button type="button" id="gs-ai-summary-btn" class="button button-secondary" disabled="disabled">' . esc_html__('AI Summary', 'juslintek-security') . '</button>';
            echo '<span style="font-size:12px; color:#646970;">';
            echo esc_html__('AI Advisor is optional (configure in ', 'juslintek-security');
            echo '<a href="' . esc_url($settings_url) . '">' . esc_html__('Settings', 'juslintek-security') . '</a>';
            echo esc_html__(') - deterministic recommendations run locally with no API keys required.', 'juslintek-security');
            echo '</span>';
        }
        echo '<span id="gs-advisor-msg" class="gs-msg"></span>';
        echo '</div>';

        // Optional AI summary box (hidden until run)
        echo '<div id="gs-ai-summary-box" style="display:none; margin:0 0 14px 0; padding:12px 14px; background:#f0f6fc; border-left:4px solid #2271b1; border-radius:4px; font-size:13px; white-space:pre-wrap;"></div>';

        // Two structured tables/lists: Needs Improvement & Good
        echo '<h3>' . esc_html__('Recommended Improvements', 'juslintek-security') . '</h3>';
        echo '<div id="gs-advisor-improve-list" style="margin-bottom:14px;">';
        if ([] === $improve) {
            echo '<p style="margin:0; padding:8px 12px; background:#edfaef; border-left:4px solid #00a32a; font-size:13px;">' . esc_html__('No critical or recommended fixes pending - configuration meets security recommendations.', 'juslintek-security') . '</p>';
        } else {
            echo '<table class="widefat striped"><thead><tr>';
            echo '<th style="width:95px;">' . esc_html__('Severity', 'juslintek-security') . '</th>';
            echo '<th style="width:220px;">' . esc_html__('Check / Current Value', 'juslintek-security') . '</th>';
            echo '<th>' . esc_html__('Recommendation & Configuration Example', 'juslintek-security') . '</th>';
            echo '</tr></thead><tbody>';
            foreach ($improve as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $sev     = (string) ($item['severity'] ?? 'warn');
                $label   = (string) ($item['label'] ?? '');
                $current = (string) ($item['current'] ?? '');
                $detail  = (string) ($item['detail'] ?? '');
                $rec     = (string) ($item['recommendation'] ?? '');
                $snippet = trim((string) ($item['snippet'] ?? ''));

                $sev_cls = ('fail' === $sev) ? 'gs-badge-danger' : 'gs-badge-warn';
                $sev_lbl = ('fail' === $sev) ? __('Action Required', 'juslintek-security') : __('Warning', 'juslintek-security');

                echo '<tr>';
                echo '<td><span class="gs-badge ' . esc_attr($sev_cls) . '">' . esc_html($sev_lbl) . '</span></td>';
                echo '<td><strong>' . esc_html($label) . '</strong>';
                if ('' !== $current) {
                    echo '<div style="margin-top:4px;"><code>' . esc_html($current) . '</code></div>';
                }
                echo '</td>';
                echo '<td>';
                if ('' !== $detail) {
                    echo '<div style="font-size:12px; color:#50575e; margin-bottom:4px;">' . esc_html($detail) . '</div>';
                }
                if ('' !== $rec) {
                    echo '<div style="font-size:12.5px;"><strong>' . esc_html__('Action:', 'juslintek-security') . '</strong> ' . esc_html($rec) . '</div>';
                }
                if ('' !== $snippet) {
                    echo '<pre style="margin:6px 0 0 0; padding:8px 10px; background:#f6f7f7; border:1px solid #dcdcde; border-radius:4px; overflow-x:auto; font-size:11.5px;"><code>' . esc_html($snippet) . '</code></pre>';
                }
                echo '</td>';
                echo '</tr>';
            }
            echo '</tbody></table>';
        }
        echo '</div>';

        echo '<h3>' . esc_html__('Passing Security Checks', 'juslintek-security') . '</h3>';
        echo '<div id="gs-advisor-good-list">';
        if ([] === $good) {
            echo '<p style="margin:0; font-size:12.5px; color:#646970;">' . esc_html__('No passing checks recorded yet.', 'juslintek-security') . '</p>';
        } else {
            echo '<table class="widefat striped"><thead><tr>';
            echo '<th style="width:95px;">' . esc_html__('Status', 'juslintek-security') . '</th>';
            echo '<th style="width:220px;">' . esc_html__('Check', 'juslintek-security') . '</th>';
            echo '<th style="width:160px;">' . esc_html__('Value', 'juslintek-security') . '</th>';
            echo '<th>' . esc_html__('Notes', 'juslintek-security') . '</th>';
            echo '</tr></thead><tbody>';
            foreach ($good as $item) {
                if (!is_array($item)) {
                    continue;
                }
                echo '<tr>';
                echo '<td><span class="gs-badge gs-badge-ok">' . esc_html__('Good', 'juslintek-security') . '</span></td>';
                echo '<td><strong>' . esc_html((string) ($item['label'] ?? '')) . '</strong></td>';
                echo '<td><code>' . esc_html((string) ($item['current'] ?? '')) . '</code></td>';
                echo '<td style="font-size:12px; color:#50575e;">' . esc_html((string) ($item['detail'] ?? '')) . '</td>';
                echo '</tr>';
            }
            echo '</tbody></table>';
        }
        echo '</div>';

        echo '</div>';
    }

    /**
     * Render threat intelligence news and incident stream card.
     */
    private static function render_news_card(): void {
        $news_stream = ThreatIntel::get_news_stream(null, 'all', 15);

        echo '<div id="gs-news-card" class="gs-card">';
        echo '<h2>' . esc_html__('Security News & Incident Stream (WordPress, PHP, and Enterprise Incidents)', 'juslintek-security') . '</h2>';

        echo '<div class="gs-toolbar">';
        $filters = [
            'all'                                                                                     => __('All', 'juslintek-security'),
            'wordpress' /* phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- Category slug. */ => 'WordPress',
            'php'                                                                                     => 'PHP',
            'incident'                                                                                => __('Incidents', 'juslintek-security'),
        ];
        foreach ($filters as $cat => $label) {
            $btn_cls = ('all' === $cat) ? 'button button-primary gs-news-filter-btn' : 'button button-secondary gs-news-filter-btn';
            echo '<button type="button" class="' . esc_attr($btn_cls) . '" data-cat="' . esc_attr($cat) . '">' . esc_html($label) . '</button>';
        }
        echo '<button type="button" id="gs-news-refresh-btn" class="button button-secondary" style="margin-left:auto;">' . esc_html__('Refresh News', 'juslintek-security') . '</button>';
        echo '<span id="gs-news-spinner" class="spinner" style="float:none; margin:0;"></span>';
        echo '<span id="gs-news-msg" class="gs-msg"></span>';
        echo '</div>';

        echo '<div id="gs-news-list" style="display:flex; flex-direction:column; gap:10px;">';
        if ([] === $news_stream) {
            echo '<p style="margin:0; padding:10px 12px; background:#f6f7f7; border-radius:4px; color:#50575e; font-size:13px;">';
            echo esc_html__('No security news yet. Click "Refresh News" or sync OSINT feeds under the Signature Feeds tab.', 'juslintek-security');
            echo '</p>';
        } else {
            foreach ($news_stream as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $cat      = strtolower(trim((string) ($item['category'] ?? 'incident')));
                $source   = (string) ($item['source'] ?? '');
                $severity = (string) ($item['severity'] ?? 'info');
                $title    = (string) ($item['title'] ?? '');
                $url      = trim((string) ($item['url'] ?? ''));
                $date     = (string) ($item['published_at'] ?? '');
                $summary  = (string) ($item['summary'] ?? '');
                $rec      = (string) ($item['recommendation'] ?? '');

                $cat_label = self::news_category_label($cat);

                echo '<div class="gs-news-item" data-category="' . esc_attr($cat) . '" style="padding:12px 14px; border:1px solid #dcdcde; border-radius:5px; background:#f9f9fa;">';
                echo '<div style="display:flex; flex-wrap:wrap; align-items:center; gap:6px; margin-bottom:6px;">';
                if ('' !== $source) {
                    echo '<span class="gs-badge gs-badge-muted">' . esc_html($source) . '</span>';
                }
                echo '<span class="gs-badge gs-badge-info">' . esc_html($cat_label) . '</span>';
                echo '<span class="gs-badge ' . esc_attr(UiHelpers::badge_class($severity)) . '">' . esc_html(strtoupper($severity)) . '</span>';
                if ('' !== $date) {
                    echo '<span style="margin-left:auto; font-size:11.5px; color:#646970;">' . esc_html($date) . '</span>';
                }
                echo '</div>';

                echo '<div style="font-size:13.5px; margin-bottom:4px;">';
                if ('' !== $url && str_starts_with(strtolower($url), 'https://')) {
                    echo '<a href="' . esc_url($url) . '" target="_blank" rel="noopener noreferrer"><strong>' . esc_html('' !== $title ? $title : $url) . '</strong></a>';
                } else {
                    echo '<strong>' . esc_html($title) . '</strong>';
                }
                echo '</div>';

                if ('' !== $summary) {
                    echo '<p style="margin:0 0 6px 0; font-size:12.5px; color:#50575e;">' . esc_html($summary) . '</p>';
                }
                if ('' !== $rec) {
                    echo '<div style="font-size:12px; color:#1d2327; background:#fff; border:1px solid #e2e4e7; border-radius:4px; padding:5px 8px;">';
                    echo '<strong>' . esc_html__('Recommendation:', 'juslintek-security') . '</strong> ' . esc_html($rec);
                    echo '</div>';
                }
                echo '</div>';
            }
        }
        echo '</div>';
        echo '<p id="gs-news-empty-filter" style="display:none; margin:8px 0 0 0; padding:10px 12px; background:#f6f7f7; border-radius:4px; color:#50575e; font-size:13px;">' . esc_html__('No news items in this category.', 'juslintek-security') . '</p>';

        echo '</div>';
    }

    /**
     * Map ConfigAuditor verdict to label and badge class.
     *
     * @return array{0:string,1:string}
     */
    private static function advisor_verdict_meta(string $verdict): array {
        return match ($verdict) {
            'secure'             => [__('SECURE - no action needed', 'juslintek-security'), 'gs-badge-ok'],
            'minor_improvements' => [__('IMPROVEMENTS RECOMMENDED', 'juslintek-security'), 'gs-badge-warn'],
            default              => [__('ATTENTION REQUIRED', 'juslintek-security'), 'gs-badge-danger'],
        };
    }

    /**
     * Map news item category slug to human-readable label.
     */
    private static function news_category_label(string $category): string {
        return match ($category) {
            'wordpress' /* phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- Category slug. */ => 'WordPress',
            'php'                                                                                     => 'PHP',
            default                                                                                   => __('Incident', 'juslintek-security'),
        };
    }

    /**
     * Render OS-level command blocks for steps requiring action or manual verification.
     *
     * @param array<string,mixed> $recs
     */
    private static function render_os_upgrade_blocks(array $recs): void {
        $steps        = (array) ($recs['steps'] ?? []);
        $action_cmds  = [];
        $rendered_any = false;

        foreach ($steps as $step) {
            if (!is_array($step)) {
                continue;
            }
            $status = (string) ($step['status'] ?? 'optional');
            $cmd    = trim((string) ($step['command'] ?? ''));
            if ('' === $cmd || 'done' === $status) {
                continue;
            }
            $rendered_any = true;
            $title        = (string) ($step['title'] ?? __('OS Command', 'juslintek-security'));
            $note         = (string) ($step['reason'] ?? $step['note'] ?? '');

            echo '<div style="margin-top:12px;">';
            echo '<div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">';
            echo '<strong>' . esc_html($title) . '</strong>';
            echo '<span class="gs-badge ' . esc_attr(UiHelpers::badge_class($status)) . '">' . esc_html($status) . '</span>';
            echo '</div>';
            if ('' !== $note) {
                echo '<p style="margin:4px 0; font-size:12px; color:#50575e;">' . esc_html($note) . '</p>';
            }
            UiHelpers::render_code_block($title, $cmd);
            echo '</div>';

            if (in_array($status, ['action_needed', 'manual_verify'], true)) {
                $action_cmds[] = "# {$title}\n{$cmd}";
            }
        }

        if (!empty($action_cmds)) {
            $combined = "#!/usr/bin/env bash\nset -euo pipefail\n\n" . implode("\n\n", $action_cmds);
            echo '<div style="margin-top:14px;">';
            UiHelpers::render_code_block(__('Combined One-Shot Script', 'juslintek-security'), $combined);
            echo '</div>';
        } elseif (!$rendered_any) {
            echo '<p style="margin:8px 0 0 0; font-size:13px; color:#00a32a;">' . esc_html__('All OS-level measures are already active or require no action.', 'juslintek-security') . '</p>';
        }
    }

    /**
     * Render safe DOM JS for the Wizard tab.
     */
    private static function render_js(string $nonce): void {
        $ajax_url = admin_url('admin-ajax.php');
        $header   = sprintf(
            "var ajaxEndpoint = (typeof ajaxurl !== 'undefined') ? ajaxurl : %s;\nvar nonce = %s;\n",
            wp_json_encode($ajax_url),
            wp_json_encode($nonce)
        );

        $body = <<<'JS'
document.addEventListener('DOMContentLoaded', function() {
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

    function renderAudit(audit) {
        if (!audit) return;
        var score = Number(audit.score || 0);
        var grade = String(audit.grade || 'F');
        var circle = document.getElementById('gs-wiz-score-circle');
        var valEl = document.getElementById('gs-wiz-score-val');
        var gradeEl = document.getElementById('gs-wiz-score-grade');
        if (circle) circle.style.background = score >= 80 ? '#00a32a' : (score >= 60 ? '#dba617' : '#d63638');
        if (valEl) valEl.textContent = String(score);
        if (gradeEl) gradeEl.textContent = 'Grade ' + grade + ' / 100';

        var tbody = document.getElementById('gs-wiz-audit-body');
        if (!tbody || !Array.isArray(audit.checks)) return;
        clearNode(tbody);
        audit.checks.forEach(function(chk) {
            var tr = document.createElement('tr');
            var st = String(chk.status || 'fail');
            var lbl = st === 'pass' ? 'Pass' : (st === 'warn' ? 'Warning' : 'Missing');
            var tdSt = document.createElement('td');
            tdSt.appendChild(el('span', lbl, badgeCls(st)));
            var tdLbl = document.createElement('td');
            tdLbl.appendChild(el('strong', String(chk.label || '')));
            var tdW = el('td', String(chk.weight || 0));
            var tdDet = document.createElement('td');
            tdDet.appendChild(el('code', String(chk.detail || '')));
            var tdFix = el('td', chk.fix_hint ? String(chk.fix_hint) : '-');
            tr.appendChild(tdSt);
            tr.appendChild(tdLbl);
            tr.appendChild(tdW);
            tr.appendChild(tdDet);
            tr.appendChild(tdFix);
            tbody.appendChild(tr);
        });
    }

    function renderCodeBlockDom(parent, title, code) {
        var wrap = el('div', null, 'gs-code-wrap');
        var head = el('div', null, 'gs-code-head');
        head.appendChild(el('span', title));
        var btn = el('button', 'Copy', 'button button-small juslintek-copy-btn');
        btn.type = 'button';
        btn.setAttribute('data-copy', code);
        head.appendChild(btn);
        var pre = el('pre', code, 'gs-code-pre');
        wrap.appendChild(head);
        wrap.appendChild(pre);
        parent.appendChild(wrap);
    }

    var runBtn = document.getElementById('gs-wiz-run-btn');
    var spinner = document.getElementById('gs-wiz-spinner');
    var msgEl = document.getElementById('gs-wiz-msg');
    var resultsBox = document.getElementById('gs-wiz-results');
    var modeSel = document.getElementById('gs-wiz-waf-mode');
    var syncWp = document.getElementById('gs-wiz-sync-wp');
    var runScans = document.getElementById('gs-wiz-run-scans');

    if (runBtn) {
        runBtn.addEventListener('click', function() {
            runBtn.disabled = true;
            if (spinner) spinner.classList.add('is-active');
            if (msgEl) {
                msgEl.style.color = '#2271b1';
                msgEl.textContent = 'Running PHP auto-configuration...';
            }

            postAjax('juslintek_security_wizard_autoconfig', {
                waf_mode: modeSel ? modeSel.value : 'monitor',
                sync_wp_checksums: (syncWp && syncWp.checked) ? '1' : '0',
                run_scans: (runScans && runScans.checked) ? '1' : '0'
            }).then(function(res) {
                if (!res || !res.success || !res.data) {
                    if (msgEl) {
                        msgEl.style.color = '#d63638';
                        msgEl.textContent = (res && res.data && res.data.message) ? res.data.message : 'Configuration failed.';
                    }
                    return;
                }
                var data = res.data;
                renderAudit(data.audit);

                var compBadge = document.getElementById('gs-wiz-completed-badge');
                var compAt = document.getElementById('gs-wiz-completed-at');
                if (compBadge) {
                    compBadge.className = 'gs-badge gs-badge-ok';
                    compBadge.textContent = 'Configured';
                }
                if (compAt && data.completed_at) {
                    compAt.textContent = data.completed_at;
                }

                if (msgEl) {
                    msgEl.style.color = '#00a32a';
                    msgEl.textContent = 'PHP configuration complete. New score: ' + ((data.audit && data.audit.score) || 0) + '/100.';
                }

                if (resultsBox && data.steps) {
                    clearNode(resultsBox);
                    var labels = {
                        storage: 'Hardened storage and fim-events.jsonl',
                        settings: 'Safe PHP defaults',
                        signatures: 'On-disk signature bundle',
                        cron: 'WP-Cron scheduled events',
                        cleanup: 'Purge manifest-verified FIM entries',
                        fim_scan: 'Initial FIM scan',
                        malware_scan: 'Initial malware scan'
                    };
                    var tbl = el('table', null, 'widefat striped');
                    var tb = document.createElement('tbody');
                    Object.keys(data.steps).forEach(function(key) {
                        var st = data.steps[key] || {};
                        var tr = document.createElement('tr');
                        var tdName = document.createElement('td');
                        tdName.appendChild(el('strong', labels[key] || key));
                        var tdStatus = document.createElement('td');
                        tdStatus.appendChild(el('span', st.skipped ? 'Skipped' : (st.ok ? 'Done' : 'Error'), badgeCls(st.skipped ? 'warn' : (st.ok ? 'ok' : 'fail'))));
                        var tdInfo = el('td', JSON.stringify(st));
                        tdInfo.style.fontSize = '12px';
                        tr.appendChild(tdName);
                        tr.appendChild(tdStatus);
                        tr.appendChild(tdInfo);
                        tb.appendChild(tr);
                    });
                    tbl.appendChild(tb);
                    resultsBox.appendChild(tbl);
                }
            }).catch(function() {
                if (msgEl) {
                    msgEl.style.color = '#d63638';
                    msgEl.textContent = 'Network error while running wizard.';
                }
            }).finally(function() {
                runBtn.disabled = false;
                if (spinner) spinner.classList.remove('is-active');
            });
        });
    }

    var svcMode = document.getElementById('gs-wiz-svc-mode');
    var osSpinner = document.getElementById('gs-wiz-os-spinner');
    var osSteps = document.getElementById('gs-wiz-os-steps');
    if (svcMode) {
        svcMode.addEventListener('change', function() {
            if (osSpinner) osSpinner.classList.add('is-active');
            postAjax('juslintek_security_wizard_diagnose', {
                service_user_mode: svcMode.value
            }).then(function(res) {
                if (!res || !res.success || !res.data || !osSteps) return;
                var recs = (res.data.server && res.data.server.recommendations) ? res.data.server.recommendations : {};
                var steps = Array.isArray(recs.steps) ? recs.steps : [];
                clearNode(osSteps);
                var combined = [];
                steps.forEach(function(step) {
                    var st = String(step.status || 'optional');
                    var cmd = String(step.command || '').trim();
                    if (!cmd || st === 'done') return;
                    var box = el('div');
                    box.style.marginTop = '12px';
                    var hdr = el('div');
                    hdr.style.display = 'flex';
                    hdr.style.justifyContent = 'space-between';
                    hdr.style.alignItems = 'center';
                    hdr.appendChild(el('strong', String(step.title || 'OS Command')));
                    hdr.appendChild(el('span', st, badgeCls(st)));
                    box.appendChild(hdr);
                    if (step.reason || step.note) {
                        var p = el('p', String(step.reason || step.note));
                        p.style.margin = '4px 0';
                        p.style.fontSize = '12px';
                        p.style.color = '#50575e';
                        box.appendChild(p);
                    }
                    renderCodeBlockDom(box, String(step.title || 'Command'), cmd);
                    osSteps.appendChild(box);
                    if (st === 'action_needed' || st === 'manual_verify') {
                        combined.push('# ' + (step.title || '') + '\n' + cmd);
                    }
                });
                if (combined.length) {
                    var cWrap = el('div');
                    cWrap.style.marginTop = '14px';
                    renderCodeBlockDom(cWrap, 'Combined One-Shot Script', '#!/usr/bin/env bash\nset -euo pipefail\n\n' + combined.join('\n\n'));
                    osSteps.appendChild(cWrap);
                } else if (!osSteps.firstChild) {
                    var okMsg = el('p', 'All OS-level measures are already active or require no action.');
                    okMsg.style.color = '#00a32a';
                    osSteps.appendChild(okMsg);
                }
            }).finally(function() {
                if (osSpinner) osSpinner.classList.remove('is-active');
            });
        });
    }

    // Config Advisor refresh + optional AI summary
    var advRefreshBtn = document.getElementById('gs-advisor-refresh-btn');
    var advSpinner = document.getElementById('gs-advisor-spinner');
    var advMsg = document.getElementById('gs-advisor-msg');
    var aiBtn = document.getElementById('gs-ai-summary-btn');
    var aiBox = document.getElementById('gs-ai-summary-box');

    function renderConfigAudit(report) {
        if (!report) return;
        var verdict = String(report.verdict || 'action_required');
        var vBadge = document.getElementById('gs-advisor-verdict-badge');
        var vHead = document.getElementById('gs-advisor-headline');
        var vSum = document.getElementById('gs-advisor-summary');
        var cntGood = document.getElementById('gs-advisor-cnt-good');
        var cntWarn = document.getElementById('gs-advisor-cnt-warn');
        var cntFail = document.getElementById('gs-advisor-cnt-fail');

        if (vBadge) {
            if (verdict === 'secure') {
                vBadge.className = 'gs-badge gs-badge-ok';
                vBadge.textContent = 'SECURE - no action needed';
            } else if (verdict === 'minor_improvements') {
                vBadge.className = 'gs-badge gs-badge-warn';
                vBadge.textContent = 'IMPROVEMENTS RECOMMENDED';
            } else {
                vBadge.className = 'gs-badge gs-badge-danger';
                vBadge.textContent = 'ATTENTION REQUIRED';
            }
        }
        if (vHead) vHead.textContent = String(report.headline || '');
        if (vSum) vSum.textContent = String(report.summary || '');

        var counts = report.counts || {};
        if (cntGood) cntGood.textContent = String(counts.good || 0);
        if (cntWarn) cntWarn.textContent = String(counts.warn || 0);
        if (cntFail) cntFail.textContent = String(counts.fail || 0);

        var improveWrap = document.getElementById('gs-advisor-improve-list');
        var improve = Array.isArray(report.needs_improvement) ? report.needs_improvement : [];
        if (improveWrap) {
            clearNode(improveWrap);
            if (!improve.length) {
                var okP = el('p', 'No critical or recommended fixes pending - configuration meets security recommendations.');
                okP.style.margin = '0';
                okP.style.padding = '8px 12px';
                okP.style.background = '#edfaef';
                okP.style.borderLeft = '4px solid #00a32a';
                okP.style.fontSize = '13px';
                improveWrap.appendChild(okP);
            } else {
                var tbl = el('table', null, 'widefat striped');
                var thead = document.createElement('thead');
                var hr = document.createElement('tr');
                var th1 = el('th', 'Severity');
                th1.style.width = '95px';
                var th2 = el('th', 'Check / Current Value');
                th2.style.width = '220px';
                var th3 = el('th', 'Recommendation & Configuration Example');
                hr.appendChild(th1);
                hr.appendChild(th2);
                hr.appendChild(th3);
                thead.appendChild(hr);
                tbl.appendChild(thead);

                var tb = document.createElement('tbody');
                improve.forEach(function(item) {
                    if (!item) return;
                    var tr = document.createElement('tr');
                    var sev = String(item.severity || 'warn');
                    var tdSev = document.createElement('td');
                    tdSev.appendChild(el('span', sev === 'fail' ? 'Action Required' : 'Warning', sev === 'fail' ? 'gs-badge gs-badge-danger' : 'gs-badge gs-badge-warn'));

                    var tdLbl = document.createElement('td');
                    tdLbl.appendChild(el('strong', String(item.label || '')));
                    if (item.current) {
                        var curDiv = el('div');
                        curDiv.style.marginTop = '4px';
                        curDiv.appendChild(el('code', String(item.current)));
                        tdLbl.appendChild(curDiv);
                    }

                    var tdRec = document.createElement('td');
                    if (item.detail) {
                        var detDiv = el('div', String(item.detail));
                        detDiv.style.fontSize = '12px';
                        detDiv.style.color = '#50575e';
                        detDiv.style.marginBottom = '4px';
                        tdRec.appendChild(detDiv);
                    }
                    if (item.recommendation) {
                        var recDiv = el('div');
                        recDiv.style.fontSize = '12.5px';
                        recDiv.appendChild(el('strong', 'Action: '));
                        recDiv.appendChild(document.createTextNode(String(item.recommendation)));
                        tdRec.appendChild(recDiv);
                    }
                    var snip = String(item.snippet || '').trim();
                    if (snip) {
                        var pre = el('pre');
                        pre.style.margin = '6px 0 0 0';
                        pre.style.padding = '8px 10px';
                        pre.style.background = '#f6f7f7';
                        pre.style.border = '1px solid #dcdcde';
                        pre.style.borderRadius = '4px';
                        pre.style.overflowX = 'auto';
                        pre.style.fontSize = '11.5px';
                        pre.appendChild(el('code', snip));
                        tdRec.appendChild(pre);
                    }

                    tr.appendChild(tdSev);
                    tr.appendChild(tdLbl);
                    tr.appendChild(tdRec);
                    tb.appendChild(tr);
                });
                tbl.appendChild(tb);
                improveWrap.appendChild(tbl);
            }
        }

        var goodWrap = document.getElementById('gs-advisor-good-list');
        var good = Array.isArray(report.good) ? report.good : [];
        if (goodWrap) {
            clearNode(goodWrap);
            if (!good.length) {
                var emptyP = el('p', 'No passing checks recorded yet.');
                emptyP.style.margin = '0';
                emptyP.style.fontSize = '12.5px';
                emptyP.style.color = '#646970';
                goodWrap.appendChild(emptyP);
            } else {
                var gTbl = el('table', null, 'widefat striped');
                var gHead = document.createElement('thead');
                var gHr = document.createElement('tr');
                var g1 = el('th', 'Status');
                g1.style.width = '95px';
                var g2 = el('th', 'Check');
                g2.style.width = '220px';
                var g3 = el('th', 'Value');
                g3.style.width = '160px';
                var g4 = el('th', 'Notes');
                gHr.appendChild(g1);
                gHr.appendChild(g2);
                gHr.appendChild(g3);
                gHr.appendChild(g4);
                gHead.appendChild(gHr);
                gTbl.appendChild(gHead);

                var gTb = document.createElement('tbody');
                good.forEach(function(item) {
                    if (!item) return;
                    var tr = document.createElement('tr');
                    var tdSt = document.createElement('td');
                    tdSt.appendChild(el('span', 'Good', 'gs-badge gs-badge-ok'));
                    var tdLbl = document.createElement('td');
                    tdLbl.appendChild(el('strong', String(item.label || '')));
                    var tdCur = document.createElement('td');
                    tdCur.appendChild(el('code', String(item.current || '')));
                    var tdDet = document.createElement('td', String(item.detail || ''));
                    tdDet.style.fontSize = '12px';
                    tdDet.style.color = '#50575e';
                    tr.appendChild(tdSt);
                    tr.appendChild(tdLbl);
                    tr.appendChild(tdCur);
                    tr.appendChild(tdDet);
                    gTb.appendChild(tr);
                });
                gTbl.appendChild(gTb);
                goodWrap.appendChild(gTbl);
            }
        }
    }

    if (advRefreshBtn) {
        advRefreshBtn.addEventListener('click', function() {
            advRefreshBtn.disabled = true;
            if (advSpinner) advSpinner.classList.add('is-active');
            if (advMsg) {
                advMsg.style.color = '#2271b1';
                advMsg.textContent = 'Checking server configuration...';
            }

            postAjax('juslintek_security_config_audit', {}).then(function(res) {
                if (!res || !res.success || !res.data) {
                    if (advMsg) {
                        advMsg.style.color = '#d63638';
                        advMsg.textContent = (res && res.data && res.data.message) ? res.data.message : 'Configuration audit failed.';
                    }
                    return;
                }
                var report = res.data.audit ? res.data.audit : res.data;
                renderConfigAudit(report);
                if (advMsg) {
                    advMsg.style.color = '#00a32a';
                    advMsg.textContent = 'Audit updated.';
                }
            }).catch(function() {
                if (advMsg) {
                    advMsg.style.color = '#d63638';
                    advMsg.textContent = 'Network error while auditing configuration.';
                }
            }).finally(function() {
                advRefreshBtn.disabled = false;
                if (advSpinner) advSpinner.classList.remove('is-active');
            });
        });
    }

    if (aiBtn) {
        aiBtn.addEventListener('click', function() {
            if (aiBtn.disabled) return;
            aiBtn.disabled = true;
            if (advSpinner) advSpinner.classList.add('is-active');
            if (advMsg) {
                advMsg.style.color = '#2271b1';
                advMsg.textContent = 'Generating AI summary...';
            }

            postAjax('juslintek_security_ai_summary', {}).then(function(res) {
                if (!res || !res.success || !res.data) {
                    if (advMsg) {
                        advMsg.style.color = '#d63638';
                        advMsg.textContent = (res && res.data && res.data.message) ? res.data.message : 'AI summary failed.';
                    }
                    return;
                }
                var text = String(res.data.summary || res.data.message || '');
                if (aiBox) {
                    clearNode(aiBox);
                    var title = el('strong', 'AI Summary');
                    title.style.display = 'block';
                    title.style.marginBottom = '6px';
                    var body = el('div', text);
                    aiBox.appendChild(title);
                    aiBox.appendChild(body);
                    aiBox.style.display = '';
                }
                if (advMsg) {
                    advMsg.style.color = '#00a32a';
                    advMsg.textContent = 'AI summary ready.';
                }
            }).catch(function() {
                if (advMsg) {
                    advMsg.style.color = '#d63638';
                    advMsg.textContent = 'Network error while fetching AI summary.';
                }
            }).finally(function() {
                aiBtn.disabled = false;
                if (advSpinner) advSpinner.classList.remove('is-active');
            });
        });
    }

    // Threat news stream filtering + AJAX refresh
    var activeCat = 'all';
    var newsFilterBtns = document.querySelectorAll('.gs-news-filter-btn');
    var newsList = document.getElementById('gs-news-list');
    var newsEmptyFilter = document.getElementById('gs-news-empty-filter');
    var newsRefreshBtn = document.getElementById('gs-news-refresh-btn');
    var newsSpinner = document.getElementById('gs-news-spinner');
    var newsMsg = document.getElementById('gs-news-msg');

    function catLabel(cat) {
        if (cat === 'word' + 'press') return 'WordPress';
        if (cat === 'php') return 'PHP';
        return 'Incident';
    }

    function applyNewsFilter() {
        newsFilterBtns.forEach(function(b) {
            var isMatch = (b.getAttribute('data-cat') || 'all') === activeCat;
            b.className = isMatch ? 'button button-primary gs-news-filter-btn' : 'button button-secondary gs-news-filter-btn';
        });
        if (!newsList) return;
        var items = newsList.querySelectorAll('.gs-news-item');
        var visible = 0;
        items.forEach(function(item) {
            var itemCat = item.getAttribute('data-category') || '';
            var show = (activeCat === 'all' || itemCat === activeCat);
            item.style.display = show ? '' : 'none';
            if (show) visible++;
        });
        if (newsEmptyFilter) {
            newsEmptyFilter.style.display = (items.length > 0 && visible === 0) ? '' : 'none';
        }
    }

    function renderNewsItems(items) {
        if (!newsList) return;
        clearNode(newsList);
        if (!Array.isArray(items) || !items.length) {
            var emptyP = el('p', 'No security news yet. Click "Refresh News" or sync OSINT feeds under the Signature Feeds tab.');
            emptyP.style.margin = '0';
            emptyP.style.padding = '10px 12px';
            emptyP.style.background = '#f6f7f7';
            emptyP.style.borderRadius = '4px';
            emptyP.style.color = '#50575e';
            emptyP.style.fontSize = '13px';
            newsList.appendChild(emptyP);
            if (newsEmptyFilter) newsEmptyFilter.style.display = 'none';
            return;
        }

        items.forEach(function(item) {
            if (!item) return;
            var cat = String(item.category || 'incident').toLowerCase();
            var source = String(item.source || '');
            var severity = String(item.severity || 'info');
            var title = String(item.title || '');
            var url = String(item.url || '').trim();
            var date = String(item.published_at || '');
            var summary = String(item.summary || '');
            var rec = String(item.recommendation || '');

            var card = el('div', null, 'gs-news-item');
            card.setAttribute('data-category', cat);
            card.style.padding = '12px 14px';
            card.style.border = '1px solid #dcdcde';
            card.style.borderRadius = '5px';
            card.style.background = '#f9f9fa';

            var meta = el('div');
            meta.style.display = 'flex';
            meta.style.flexWrap = 'wrap';
            meta.style.alignItems = 'center';
            meta.style.gap = '6px';
            meta.style.marginBottom = '6px';

            if (source) meta.appendChild(el('span', source, 'gs-badge gs-badge-muted'));
            meta.appendChild(el('span', catLabel(cat), 'gs-badge gs-badge-info'));
            meta.appendChild(el('span', severity.toUpperCase(), badgeCls(severity)));
            if (date) {
                var dtEl = el('span', date);
                dtEl.style.marginLeft = 'auto';
                dtEl.style.fontSize = '11.5px';
                dtEl.style.color = '#646970';
                meta.appendChild(dtEl);
            }
            card.appendChild(meta);

            var titleWrap = el('div');
            titleWrap.style.fontSize = '13.5px';
            titleWrap.style.marginBottom = '4px';
            if (url && url.toLowerCase().indexOf('https://') === 0) {
                var a = el('a');
                a.href = url;
                a.target = '_blank';
                a.rel = 'noopener noreferrer';
                a.appendChild(el('strong', title || url));
                titleWrap.appendChild(a);
            } else {
                titleWrap.appendChild(el('strong', title));
            }
            card.appendChild(titleWrap);

            if (summary) {
                var sumP = el('p', summary);
                sumP.style.margin = '0 0 6px 0';
                sumP.style.fontSize = '12.5px';
                sumP.style.color = '#50575e';
                card.appendChild(sumP);
            }

            if (rec) {
                var recDiv = el('div');
                recDiv.style.fontSize = '12px';
                recDiv.style.color = '#1d2327';
                recDiv.style.background = '#fff';
                recDiv.style.border = '1px solid #e2e4e7';
                recDiv.style.borderRadius = '4px';
                recDiv.style.padding = '5px 8px';
                recDiv.appendChild(el('strong', 'Recommendation: '));
                recDiv.appendChild(document.createTextNode(rec));
                card.appendChild(recDiv);
            }

            newsList.appendChild(card);
        });

        applyNewsFilter();
    }

    newsFilterBtns.forEach(function(btn) {
        btn.addEventListener('click', function() {
            activeCat = btn.getAttribute('data-cat') || 'all';
            applyNewsFilter();
        });
    });

    if (newsRefreshBtn) {
        newsRefreshBtn.addEventListener('click', function() {
            newsRefreshBtn.disabled = true;
            if (newsSpinner) newsSpinner.classList.add('is-active');
            if (newsMsg) {
                newsMsg.style.color = '#2271b1';
                newsMsg.textContent = 'Refreshing security news...';
            }

            postAjax('juslintek_security_news_refresh', { category: activeCat }).then(function(res) {
                if (!res || !res.success || !res.data) {
                    if (newsMsg) {
                        newsMsg.style.color = '#d63638';
                        newsMsg.textContent = (res && res.data && res.data.message) ? res.data.message : 'Failed to refresh news.';
                    }
                    return;
                }
                var items = Array.isArray(res.data.news_stream)
                    ? res.data.news_stream
                    : (Array.isArray(res.data.items) ? res.data.items : (Array.isArray(res.data) ? res.data : []));
                renderNewsItems(items);
                if (newsMsg) {
                    newsMsg.style.color = '#00a32a';
                    newsMsg.textContent = 'Updated (' + items.length + ').';
                }
            }).catch(function() {
                if (newsMsg) {
                    newsMsg.style.color = '#d63638';
                    newsMsg.textContent = 'Network error while refreshing news.';
                }
            }).finally(function() {
                newsRefreshBtn.disabled = false;
                if (newsSpinner) newsSpinner.classList.remove('is-active');
            });
        });
    }
});
JS;
        UiHelpers::print_inline_script($header . $body);
    }
}
