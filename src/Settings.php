<?php declare(strict_types=1);

namespace Juslintek\Security;

defined('ABSPATH') || exit;

/**
 * Global security settings, stored as a single option array and exposed via the
 * WordPress Settings API. Features File Integrity & Server Monitoring dashboards,
 * hardening guides, and WAF request logs.
 */
final class Settings {

    /** Option name holding core plugin settings. */
    public const OPTION = 'juslintek_security_settings';

    /** Settings group / page slug. */
    private const GROUP = 'juslintek_security_settings_group';
    private const PAGE  = 'juslintek-security';

    /**
     * Default values for every setting.
     *
     * @return array<string,mixed>
     */
    public static function defaults(): array {
        return [
            'waf_enabled'             => 0,
            'waf_mode'                => 'monitor',
            'block_xmlrpc'            => 1,
            'headers_enabled'         => 1,
            'csp'                     => '',
            'login_protection'        => 1,
            'login_max_tries'         => 5,
            'login_lockout'           => 15,
            'auto_ban_enabled'        => 1,
            'auto_ban_threshold'      => 5,
            'auto_ban_minutes'        => 60,
            'integrity_enabled'       => 1,
            'malware_auto_scan'       => 1,
            'use_clamav'              => 0,
            'verify_wporg_plugins'    => 1,
            'use_yara'                => 1,
            'cve_auto_scan'           => 1,
            'scanner_mode'            => 'cron',
            'daemon_autostart'        => 0,
            'daemon_cpu_limit_pct'    => 20,
            'daemon_memory_limit_mb'  => 64,
            'daemon_interval_sec'     => 300,
            'daemon_allow_loopback'   => 1,
            'signature_auto_update'   => 1,
            'sync_wp_checksums'       => 1,
            'sync_public_ip_feeds'    => 1,
            'use_yara_forge'          => 1,
            'signature_feed_url'      => '',
            'signature_feed_token'    => '',
            'ip_feed_url'             => '',
            'intelowl_url'            => '',
            'intelowl_api_key'        => '',
            'otx_api_key'             => '',
            'abusech_auth_key'        => '',
            'notify_email_on_fim'     => 1,
            'notify_email_on_malware' => 1,
            'twofa_enabled'           => 0,
            'wizard_completed_at'     => '',
            'ai_provider'             => 'none',
            'ai_endpoint'             => '',
            'ai_model'                => '',
            'ai_api_key'              => '',
        ];
    }

    /**
     * Fetch the merged settings array (stored values over defaults).
     *
     * @return array<string,mixed>
     */
    public static function all(): array {
        $stored = function_exists('get_option') ? get_option(self::OPTION, []) : [];
        if (!is_array($stored)) {
            $stored = [];
        }
        $merged = array_merge(self::defaults(), $stored);
        if (!array_key_exists('waf_mode', $stored) && !empty($stored['waf_enabled'])) {
            $merged['waf_mode'] = 'block';
        }
        return $merged;
    }

    public static function get_bool(string $key, bool $fallback = false): bool {
        $all = self::all();
        return isset($all[$key]) ? (bool) $all[$key] : $fallback;
    }

    public static function get_int(string $key, int $fallback = 0): int {
        $all = self::all();
        return isset($all[$key]) ? (int) $all[$key] : $fallback;
    }

    public static function get_string(string $key, string $fallback = ''): string {
        $all = self::all();
        return isset($all[$key]) ? (string) $all[$key] : $fallback;
    }

    /**
     * Register the settings page under the Settings menu.
     */
    public static function register_menu(): void {
        add_options_page(
            __('Juslintek Security', 'juslintek-security'),
            __('Juslintek Security', 'juslintek-security'),
            'manage_options',
            self::PAGE,
            [__CLASS__, 'render_page']
        );
    }

    /**
     * Enqueue admin stylesheet on plugin settings and dashboard screens.
     */
    public static function enqueue_admin_assets(string $hook_suffix): void {
        if ('settings_page_' . self::PAGE === $hook_suffix || 'index.php' === $hook_suffix) {
            Admin\UiHelpers::render_styles();
        }
    }

    /**
     * Register settings and sanitisation.
     */
    public static function register_settings(): void {
        register_setting(
            self::GROUP,
            self::OPTION,
            [
                'type'              => 'array',
                'sanitize_callback' => [__CLASS__, 'sanitize'],
                'default'           => self::defaults(),
            ]
        );
    }

    /**
     * Register AJAX hooks.
     */
    public static function register_ajax(): void {
        add_action('wp_ajax_juslintek_security_fim_scan', [__CLASS__, 'ajax_scan']);
        add_action('wp_ajax_juslintek_security_fim_diff', [__CLASS__, 'ajax_diff']);
        add_action('wp_ajax_juslintek_security_fim_baseline', [__CLASS__, 'ajax_baseline']);
        add_action('wp_ajax_juslintek_security_server_wizard', [__CLASS__, 'ajax_server_wizard']);
        add_action('wp_ajax_juslintek_security_fim_trail', [__CLASS__, 'ajax_fim_trail']);
        add_action('wp_ajax_juslintek_security_fim_logs', [__CLASS__, 'ajax_fim_logs']);
        add_action('wp_ajax_juslintek_security_fim_detections', [__CLASS__, 'ajax_fim_detections']);

        add_action('wp_ajax_juslintek_security_wizard_diagnose', [__CLASS__, 'ajax_wizard_diagnose']);
        add_action('wp_ajax_juslintek_security_wizard_autoconfig', [__CLASS__, 'ajax_wizard_autoconfig']);
        add_action('wp_ajax_juslintek_security_malware_scan', [__CLASS__, 'ajax_malware_scan']);
        add_action('wp_ajax_juslintek_security_malware_action', [__CLASS__, 'ajax_malware_action']);
        add_action('wp_ajax_juslintek_security_cve_scan', [__CLASS__, 'ajax_cve_scan']);
        add_action('wp_ajax_juslintek_security_requests_query', [__CLASS__, 'ajax_requests_query']);
        add_action('wp_ajax_juslintek_security_requests_ip', [__CLASS__, 'ajax_requests_ip']);
        add_action('wp_ajax_juslintek_security_signatures_update', [__CLASS__, 'ajax_signatures_update']);
        add_action('wp_ajax_juslintek_security_signatures_save_feeds', [__CLASS__, 'ajax_signatures_save_feeds']);
        add_action('wp_ajax_juslintek_security_threat_intel_sync', [__CLASS__, 'ajax_threat_intel_sync']);
        add_action('wp_ajax_juslintek_security_shodan_lookup', [__CLASS__, 'ajax_shodan_lookup']);
        add_action('wp_ajax_juslintek_security_config_audit', [__CLASS__, 'ajax_config_audit']);
        add_action('wp_ajax_juslintek_security_news_refresh', [__CLASS__, 'ajax_news_refresh']);
        add_action('wp_ajax_juslintek_security_ai_summary', [__CLASS__, 'ajax_ai_summary']);
        add_action('wp_ajax_juslintek_security_daemon_action', [__CLASS__, 'ajax_daemon_action']);
        add_action('wp_ajax_juslintek_security_daemon_tick', [__CLASS__, 'ajax_daemon_tick']);
        add_action('wp_ajax_nopriv_juslintek_security_daemon_tick', [__CLASS__, 'ajax_daemon_tick']);
    }

    /**
     * Register WP REST API routes for live scanner status.
     */
    public static function register_rest(): void {
        if (!function_exists('register_rest_route')) {
            return;
        }

        register_rest_route(
            'juslintek-security/v1',
            '/scanner/status',
            [
                'methods'             => 'GET',
                'permission_callback' => static fn(): bool => current_user_can('manage_options'),
                'callback'            => static function () {
                    $payload = [
                        'daemon'         => ScannerDaemon::get_status(),
                        'malware_report' => MalwareScanner::get_last_report(),
                    ];
                    if (class_exists('\WP_REST_Response')) {
                        return new \WP_REST_Response($payload, 200);
                    }
                    return $payload;
                },
            ]
        );
    }

    /**
     * Sanitise incoming settings while preserving keys owned by other tabs.
     *
     * @param mixed $input
     * @return array<string,mixed>
     */
    public static function sanitize($input): array {
        $input    = is_array($input) ? $input : [];
        $existing = function_exists('get_option') ? get_option(self::OPTION, []) : [];
        if (!is_array($existing)) {
            $existing = [];
        }
        $base = array_merge(self::defaults(), $existing);

        $is_general_form = !empty($input['_general_form']);
        $is_feeds_form   = !empty($input['_feeds_form']);

        $general_bool_keys = [
            'block_xmlrpc',
            'headers_enabled',
            'login_protection',
            'auto_ban_enabled',
            'integrity_enabled',
            'malware_auto_scan',
            'use_clamav',
            'verify_wporg_plugins',
            'use_yara',
            'cve_auto_scan',
            'daemon_autostart',
            'daemon_allow_loopback',
            'notify_email_on_fim',
            'notify_email_on_malware',
            'twofa_enabled',
        ];
        foreach ($general_bool_keys as $key) {
            if ($is_general_form || array_key_exists($key, $input)) {
                $base[$key] = empty($input[$key]) ? 0 : 1;
            }
        }

        if (array_key_exists('scanner_mode', $input)) {
            $scanner_mode = sanitize_key((string) $input['scanner_mode']);
            if (!in_array($scanner_mode, ['on_demand', 'cron', 'process'], true)) {
                $scanner_mode = 'cron';
            }
            $base['scanner_mode'] = $scanner_mode;
        }
        if (array_key_exists('daemon_cpu_limit_pct', $input)) {
            $base['daemon_cpu_limit_pct'] = max(10, min(80, absint($input['daemon_cpu_limit_pct'])));
        }
        if (array_key_exists('daemon_memory_limit_mb', $input)) {
            $base['daemon_memory_limit_mb'] = max(32, min(512, absint($input['daemon_memory_limit_mb'])));
        }
        if (array_key_exists('daemon_interval_sec', $input)) {
            $base['daemon_interval_sec'] = max(60, min(86400, absint($input['daemon_interval_sec'])));
        }

        if (function_exists('get_option') && !empty($existing['daemon_autostart']) && 0 === (int) $base['daemon_autostart']) {
            $storage = FileIntegrity::get_storage_dir();
            if (!is_dir($storage) && function_exists('wp_mkdir_p')) {
                wp_mkdir_p($storage);
            }
            if (is_dir($storage)) {
                // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Signal daemon stop when autostart is disabled.
                @file_put_contents($storage . '/' . ScannerDaemon::STOP_FILE, gmdate('c'), LOCK_EX);
            }
            if (function_exists('wp_clear_scheduled_hook')) {
                wp_clear_scheduled_hook(ScannerDaemon::CRON_HOOK);
            }
        }

        if (isset($input['waf_mode'])) {
            $mode = strtolower(trim((string) $input['waf_mode']));
            if (!in_array($mode, ['monitor', 'block', 'off'], true)) {
                $mode = 'monitor';
            }
            $base['waf_mode']    = $mode;
            $base['waf_enabled'] = ('block' === $mode) ? 1 : 0;
        } elseif ($is_general_form || array_key_exists('waf_enabled', $input)) {
            $waf_enabled         = empty($input['waf_enabled']) ? 0 : 1;
            $base['waf_enabled'] = $waf_enabled;
            $base['waf_mode']    = $waf_enabled ? 'block' : 'off';
        }

        if (array_key_exists('csp', $input)) {
            $base['csp'] = sanitize_text_field((string) $input['csp']);
        }
        if (array_key_exists('login_max_tries', $input)) {
            $base['login_max_tries'] = max(1, absint($input['login_max_tries']));
        }
        if (array_key_exists('login_lockout', $input)) {
            $base['login_lockout'] = max(1, absint($input['login_lockout']));
        }
        if (array_key_exists('auto_ban_threshold', $input)) {
            $base['auto_ban_threshold'] = max(1, absint($input['auto_ban_threshold']));
        }
        if (array_key_exists('auto_ban_minutes', $input)) {
            $base['auto_ban_minutes'] = max(1, absint($input['auto_ban_minutes']));
        }

        $feed_bool_keys = ['signature_auto_update', 'sync_wp_checksums', 'sync_public_ip_feeds', 'use_yara_forge'];
        foreach ($feed_bool_keys as $key) {
            if ($is_feeds_form || array_key_exists($key, $input)) {
                $base[$key] = empty($input[$key]) ? 0 : 1;
            }
        }

        foreach (['signature_feed_url', 'ip_feed_url'] as $url_key) {
            if (array_key_exists($url_key, $input)) {
                $raw_url = trim((string) $input[$url_key]);
                $base[$url_key] = '' !== $raw_url ? esc_url_raw($raw_url, ['https', 'http']) : '';
            }
        }
        if (array_key_exists('intelowl_url', $input)) {
            $raw_intelowl_url     = trim((string) $input['intelowl_url']);
            $clean_intelowl_url   = '' !== $raw_intelowl_url ? esc_url_raw($raw_intelowl_url, ['https']) : '';
            $base['intelowl_url'] = ('' !== $clean_intelowl_url && str_starts_with(strtolower($clean_intelowl_url), 'https://'))
                ? $clean_intelowl_url
                : '';
        }
        foreach (['signature_feed_token', 'intelowl_api_key', 'otx_api_key', 'abusech_auth_key', 'ai_model', 'ai_api_key'] as $secret_key) {
            if (array_key_exists($secret_key, $input)) {
                $base[$secret_key] = sanitize_text_field(trim((string) $input[$secret_key]));
            }
        }
        if (array_key_exists('ai_provider', $input)) {
            $ai_provider = strtolower(trim(sanitize_key((string) $input['ai_provider'])));
            if (!in_array($ai_provider, ['none', 'ollama', 'openai'], true)) {
                $ai_provider = 'none';
            }
            $base['ai_provider'] = $ai_provider;
        }
        if (array_key_exists('ai_endpoint', $input)) {
            $base['ai_endpoint'] = self::sanitize_ai_endpoint((string) $input['ai_endpoint'], (string) $base['ai_provider']);
        }
        if (array_key_exists('wizard_completed_at', $input)) {
            $base['wizard_completed_at'] = sanitize_text_field(trim((string) $input['wizard_completed_at']));
        }

        return $base;
    }

    /**
     * Sanitize optional AI advisor endpoint (HTTPS anywhere, or HTTP strictly on localhost/loopback for Ollama).
     */
    private static function sanitize_ai_endpoint(string $raw_url, string $provider): string {
        $raw_url = trim($raw_url);
        if ('' === $raw_url) {
            return '';
        }

        $parsed = function_exists('wp_parse_url')
            ? wp_parse_url($raw_url)
            : parse_url($raw_url); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Fallback when executed outside WordPress runtime.

        if (!is_array($parsed)) {
            return '';
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host   = strtolower(trim((string) ($parsed['host'] ?? ''), '[]'));
        if ('' === $host) {
            return '';
        }

        if ('https' === $scheme) {
            $clean = esc_url_raw($raw_url, ['https']);
            return ('' !== $clean && str_starts_with(strtolower($clean), 'https://')) ? $clean : '';
        }

        if ('ollama' === $provider && 'http' === $scheme && in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
            $clean = esc_url_raw($raw_url, ['http']);
            return ('' !== $clean && str_starts_with(strtolower($clean), 'http://')) ? $clean : '';
        }

        return '';
    }

    /**
     * Render the admin page with navigation tabs.
     */
    public static function render_page(): void {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You do not have permission to access this page.', 'juslintek-security'));
        }

        self::maybe_handle_actions();

        $default_tab = ('' === self::get_string('wizard_completed_at', '')) ? 'wizard' : 'fim';
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $raw_tab = isset($_GET['tab']) ? sanitize_key((string) $_GET['tab']) : $default_tab;
        $tab     = ('blocks' === $raw_tab) ? 'requests' : $raw_tab;
        $allowed = ['wizard', 'fim', 'malware', 'requests', 'feeds', 'server', 'general'];
        if (!in_array($tab, $allowed, true)) {
            $tab = $default_tab;
        }

        $nonce = wp_create_nonce('juslintek_security_nonce');

        Admin\UiHelpers::render_styles();

        echo '<div class="wrap juslintek-security-wrap">';
        echo '<h1>' . esc_html__('Juslintek Security', 'juslintek-security') . '</h1>';
        echo '<p class="description">' . esc_html__('High-performance file integrity monitoring, malware scanning, WAF protection, and signature verification without MySQL overhead.', 'juslintek-security') . '</p>';

        self::render_tabs($tab);

        switch ($tab) {
            case 'wizard':
                Admin\WizardTab::render($nonce);
                break;
            case 'fim':
                self::render_fim_tab();
                break;
            case 'malware':
                Admin\MalwareTab::render($nonce);
                break;
            case 'requests':
                Admin\RequestsTab::render($nonce);
                break;
            case 'feeds':
                Admin\FeedsTab::render($nonce);
                break;
            case 'server':
                Admin\ServerTab::render($nonce);
                break;
            case 'general':
            default:
                self::render_general_tab();
                break;
        }

        echo '</div>';
    }

    /**
     * Render navigation tabs.
     */
    private static function render_tabs(string $active_tab): void {
        $tabs = [
            'wizard'   => __('Setup & Overview', 'juslintek-security'),
            'fim'      => __('File Integrity (FIM)', 'juslintek-security'),
            'malware'  => __('Malware Scanner', 'juslintek-security'),
            'requests' => __('Requests & WAF', 'juslintek-security'),
            'feeds'    => __('Signature Feeds', 'juslintek-security'),
            'server'   => __('Server & Logs', 'juslintek-security'),
            'general'  => __('Settings', 'juslintek-security'),
        ];

        echo '<nav class="nav-tab-wrapper" style="margin-bottom: 20px;">';
        foreach ($tabs as $key => $label) {
            $url   = admin_url('options-general.php?page=' . self::PAGE . '&tab=' . $key);
            $class = ($key === $active_tab) ? 'nav-tab nav-tab-active' : 'nav-tab';
            echo '<a href="' . esc_url($url) . '" class="' . esc_attr($class) . '">' . esc_html($label) . '</a>';
        }
        echo '</nav>';
    }

    /**
     * Render the File Integrity Monitoring dashboard tab.
     */
    private static function render_fim_tab(): void {
        $caps = FileIntegrity::detect_server_capabilities();
        $report = FileIntegrity::get_last_report();

        // Server capabilities status strip
        echo '<div class="juslintek-card-grid" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 15px; margin-bottom: 20px;">';

        // 1. Manifest / Revision Card
        echo '<div class="card" style="margin: 0; padding: 15px; border-left: 4px solid ' . ($caps['has_manifests'] ? '#46b450' : '#ffb900') . ';">';
        echo '<h3 style="margin: 0 0 5px 0;">' . esc_html__('Versioned Signatures', 'juslintek-security') . '</h3>';
        if ($caps['has_manifests']) {
            echo '<p style="margin: 0; font-size: 13px; color: #46b450; font-weight: 600;">✓ ' . esc_html__('Active (SOURCE-MANIFEST)', 'juslintek-security') . '</p>';
            if (!empty($caps['revision'])) {
                echo '<p style="margin: 3px 0 0; font-size: 12px; color: #666;">Rev: <code>' . esc_html(substr((string) $caps['revision'], 0, 8)) . '</code></p>';
            }
        } else {
            echo '<p style="margin: 0; font-size: 13px; color: #666;">' . esc_html__('Baseline (Local disk)', 'juslintek-security') . '</p>';
        }
        echo '</div>';

        // 2. SIMDJSON Card
        echo '<div class="card" style="margin: 0; padding: 15px; border-left: 4px solid ' . ($caps['simdjson'] ? '#46b450' : '#999') . ';">';
        echo '<h3 style="margin: 0 0 5px 0;">' . esc_html__('SIMD-JSON Accelerator', 'juslintek-security') . '</h3>';
        if ($caps['simdjson']) {
            echo '<p style="margin: 0; font-size: 13px; color: #46b450; font-weight: 600;">✓ ' . esc_html__('Active (No MySQL)', 'juslintek-security') . '</p>';
            echo '<p style="margin: 3px 0 0; font-size: 12px; color: #666;">V: ' . esc_html((string) $caps['simdjson_version']) . '</p>';
        } else {
            echo '<p style="margin: 0; font-size: 13px; color: #666;">' . esc_html__('Native PHP fallback', 'juslintek-security') . '</p>';
        }
        echo '</div>';

        // 3. Linux Kernel / Auditd Card
        $audit_ok = $caps['auditd_active'] || $caps['inotifywait'];
        echo '<div class="card" style="margin: 0; padding: 15px; border-left: 4px solid ' . ($audit_ok ? '#46b450' : '#2271b1') . ';">';
        echo '<h3 style="margin: 0 0 5px 0;">' . esc_html__('Server OS & Shield', 'juslintek-security') . '</h3>';
        echo '<p style="margin: 0; font-size: 12px; font-weight: 600;">' . esc_html($caps['os']) . '</p>';
        $shield_status = [];
        if ($caps['auditd_active']) {
            $shield_status[] = 'auditd (active)';
        }
        if ($caps['inotifywait']) {
            $shield_status[] = 'inotifywait';
        }
        if ($caps['aide']) {
            $shield_status[] = 'aide';
        }
        echo '<p style="margin: 3px 0 0; font-size: 12px; color: #666;">' . esc_html(implode(', ', $shield_status) ?: __('Standard', 'juslintek-security')) . '</p>';
        echo '</div>';

        // 4. Scan Summary Card
        $changed_total = $report ? ($report['modified_count'] + $report['missing_count'] + $report['untracked_count']) : 0;
        $card_color = ($changed_total > 0) ? '#d63638' : '#46b450';
        echo '<div class="card" style="margin: 0; padding: 15px; border-left: 4px solid ' . esc_attr($card_color) . ';">';
        echo '<h3 style="margin: 0 0 5px 0;">' . esc_html__('File Status', 'juslintek-security') . '</h3>';
        if ($report) {
            if ($changed_total > 0) {
                echo '<p style="margin: 0; font-size: 13px; color: #d63638; font-weight: 600;">⚠ ' . sprintf(/* translators: %d count */ esc_html__('Changes: %d', 'juslintek-security'), absint($changed_total)) . '</p>';
            } else {
                echo '<p style="margin: 0; font-size: 13px; color: #46b450; font-weight: 600;">✓ ' . esc_html__('All signatures match', 'juslintek-security') . '</p>';
            }
            echo '<p style="margin: 3px 0 0; font-size: 12px; color: #666;">' . esc_html(sprintf(/* translators: %d files */ __('Checked: %d files', 'juslintek-security'), $report['total_checked'])) . '</p>';
        } else {
            echo '<p style="margin: 0; font-size: 13px; color: #666;">' . esc_html__('Scan has not been run yet', 'juslintek-security') . '</p>';
        }
        echo '</div>';

        echo '</div>';

        // Actions toolbar
        echo '<div class="juslintek-toolbar" style="display: flex; gap: 10px; align-items: center; margin-bottom: 20px; background: #fff; padding: 12px 16px; border: 1px solid #ccd0d4; border-radius: 4px;">';
        echo '<button type="button" id="juslintek-scan-btn" class="button button-primary" style="display: inline-flex; align-items: center; gap: 6px;">';
        echo '<span class="dashicons dashicons-shield"></span> ' . esc_html__('Scan File Signatures Now', 'juslintek-security');
        echo '</button>';
        echo '<button type="button" id="juslintek-baseline-btn" class="button button-secondary">';
        echo esc_html__('Rebuild Baseline', 'juslintek-security');
        echo '</button>';
        echo '<span id="juslintek-scan-spinner" class="spinner" style="float: none; margin: 0 10px;"></span>';
        echo '<span id="juslintek-scan-msg" style="font-weight: 600; font-size: 13px;"></span>';

        if ($report && !empty($report['scanned_at'])) {
            echo '<span style="margin-left: auto; font-size: 12px; color: #666;">' . sprintf(/* translators: %s datetime */ esc_html__('Last scan: %s', 'juslintek-security'), esc_html($report['scanned_at'])) . '</span>';
        }
        echo '</div>';

        // Filters and Table
        self::render_fim_table($report);

        // Diff Modal Container
        self::render_diff_modal();

        // Enqueue inline JS for instant client-side filtering and AJAX
        self::render_fim_scripts();
    }

    /**
     * Render the interactive file table with client-side filtering.
     *
     * @param array<string,mixed>|null $report
     */
    private static function render_fim_table(?array $report): void {
        $files = $report['files'] ?? [];

        echo '<div class="juslintek-table-container" style="background: #fff; border: 1px solid #ccd0d4; border-radius: 4px; padding: 16px;">';

        // Filter Controls
        echo '<div style="display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: center; margin-bottom: 16px;">';
        echo '<div style="display: flex; gap: 8px; align-items: center;">';
        echo '<input type="search" id="juslintek-search-input" placeholder="' . esc_attr__('Filter by filename or path...', 'juslintek-security') . '" style="width: 280px; height: 32px;">';
        echo '<select id="juslintek-component-filter" style="height: 32px;">';
        echo '<option value="">' . esc_html__('All components', 'juslintek-security') . '</option>';
        echo '<option value="core">' . esc_html__('WordPress Core', 'juslintek-security') . '</option>';
        echo '<option value="mu-plugins">' . esc_html__('MU-Plugins', 'juslintek-security') . '</option>';
        echo '<option value="plugins">' . esc_html__('Plugins', 'juslintek-security') . '</option>';
        echo '<option value="themes">' . esc_html__('Themes', 'juslintek-security') . '</option>';
        echo '<option value="vendor">' . esc_html__('Vendor packages', 'juslintek-security') . '</option>';
        echo '<option value="config">' . esc_html__('Configuration', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '<select id="juslintek-status-filter" style="height: 32px;">';
        echo '<option value="">' . esc_html__('All statuses', 'juslintek-security') . '</option>';
        echo '<option value="modified">' . esc_html__('Modified', 'juslintek-security') . '</option>';
        echo '<option value="missing">' . esc_html__('Missing', 'juslintek-security') . '</option>';
        echo '<option value="untracked">' . esc_html__('Untracked', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '</div>';

        echo '<div style="font-size: 13px; color: #666;">';
        echo '<span id="juslintek-filtered-count">' . count($files) . '</span> ' . esc_html__('files listed', 'juslintek-security');
        echo '</div>';
        echo '</div>';

        if (empty($files)) {
            echo '<div id="juslintek-no-files" style="padding: 40px; text-align: center; color: #46b450;">';
            echo '<span class="dashicons dashicons-yes-alt" style="font-size: 48px; width: 48px; height: 48px; margin-bottom: 10px;"></span>';
            echo '<h3 style="margin: 0 0 5px 0;">' . esc_html__('All files match versioned signatures!', 'juslintek-security') . '</h3>';
            echo '<p style="margin: 0; color: #666;">' . esc_html__('No modified, missing, or untracked files detected.', 'juslintek-security') . '</p>';
            echo '</div>';
            echo '</div>';
            return;
        }

        echo '<table class="widefat striped" id="juslintek-files-table">';
        echo '<thead><tr>';
        echo '<th>' . esc_html__('File Path', 'juslintek-security') . '</th>';
        echo '<th style="width: 130px;">' . esc_html__('Component', 'juslintek-security') . '</th>';
        echo '<th style="width: 110px;">' . esc_html__('Status', 'juslintek-security') . '</th>';
        echo '<th style="width: 110px;">' . esc_html__('Size', 'juslintek-security') . '</th>';
        echo '<th style="width: 150px;">' . esc_html__('Modified', 'juslintek-security') . '</th>';
        echo '<th style="width: 120px; text-align: right;">' . esc_html__('Actions', 'juslintek-security') . '</th>';
        echo '</tr></thead>';
        echo '<tbody>';

        foreach ($files as $file) {
            $path = (string) ($file['path'] ?? '');
            $component = (string) ($file['component'] ?? 'other');
            $status = (string) ($file['status'] ?? 'modified');
            $size = isset($file['size']) && $file['size'] > 0 ? size_format((int) $file['size'], 1) : '-';
            $mtime = (string) ($file['mtime'] ?? '-');

            $status_color = '#d63638';
            $status_label = __('Modified', 'juslintek-security');
            if ($status === 'missing') {
                $status_color = '#b32d2e';
                $status_label = __('Missing', 'juslintek-security');
            } elseif ($status === 'untracked') {
                $status_color = '#2271b1';
                $status_label = __('New', 'juslintek-security');
            }

            echo '<tr class="juslintek-file-row" data-path="' . esc_attr(strtolower($path)) . '" data-component="' . esc_attr($component) . '" data-status="' . esc_attr($status) . '">';
            echo '<td><code style="word-break: break-all;">' . esc_html($path) . '</code></td>';
            echo '<td><span class="badge" style="background:#f0f0f1; padding:3px 8px; border-radius:3px; font-size:11px;">' . esc_html($component) . '</span></td>';
            echo '<td><span style="display:inline-block; padding:3px 8px; border-radius:3px; font-size:11px; font-weight:600; color:#fff; background:' . esc_attr($status_color) . ';">' . esc_html($status_label) . '</span></td>';
            echo '<td>' . esc_html($size) . '</td>';
            echo '<td><span style="font-size:12px; color:#555;">' . esc_html($mtime) . '</span></td>';
            echo '<td style="text-align: right;">';
            if ($status !== 'missing') {
                echo '<button type="button" class="button button-small juslintek-diff-btn" data-file="' . esc_attr($path) . '">';
                echo esc_html__('Diff / Inspect', 'juslintek-security');
                echo '</button>';
            }
            echo '</td>';
            echo '</tr>';
        }

        echo '</tbody></table>';
        echo '</div>';
    }

    /**
     * Render the diff viewer modal.
     */
    private static function render_diff_modal(): void {
        echo '<div id="juslintek-diff-modal" style="display:none; position:fixed; z-index:100000; left:0; top:0; width:100%; height:100%; background:rgba(0,0,0,0.6); align-items:center; justify-content:center;">';
        echo '<div style="background:#fff; width:85%; max-width:1000px; height:80%; max-height:700px; border-radius:6px; display:flex; flex-direction:column; box-shadow:0 10px 25px rgba(0,0,0,0.4); overflow:hidden;">';
        echo '<div style="padding:14px 20px; background:#f6f7f7; border-bottom:1px solid #dcdcde; display:flex; justify-content:space-between; align-items:center;">';
        echo '<div><h3 id="juslintek-modal-title" style="margin:0; font-size:15px; font-family:monospace;"></h3><span id="juslintek-modal-info" style="font-size:12px; color:#666;"></span></div>';
        echo '<button type="button" id="juslintek-modal-close" class="button button-link" style="font-size:20px; text-decoration:none; color:#555;">&times;</button>';
        echo '</div>';
        echo '<div style="flex:1; overflow:auto; padding:16px; background:#1e1e1e; color:#d4d4d4; font-family:Consolas, Monaco, monospace; font-size:13px; line-height:1.5;">';
        echo '<pre id="juslintek-modal-content" style="margin:0; white-space:pre-wrap; word-break:break-all;"></pre>';
        echo '</div>';
        echo '</div>';
        echo '</div>';
    }

    /**
     * Render the General settings tab.
     */
    private static function render_general_tab(): void {
        $settings = self::all();
        $waf_mode = (string) ($settings['waf_mode'] ?? 'monitor');
        if (!in_array($waf_mode, ['off', 'monitor', 'block'], true)) {
            $waf_mode = !empty($settings['waf_enabled']) ? 'block' : 'monitor';
        }

        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('General Security Settings', 'juslintek-security') . '</h2>';
        echo '<form method="post" action="options.php">';
        settings_fields(self::GROUP);
        echo '<input type="hidden" name="' . esc_attr(self::OPTION) . '[_general_form]" value="1">';
        echo '<table class="form-table" role="presentation"><tbody>';

        echo '<tr><th scope="row"><label for="gs_waf_mode">' . esc_html__('Request Inspection & WAF Mode', 'juslintek-security') . '</label></th><td>';
        echo '<select id="gs_waf_mode" name="' . esc_attr(self::OPTION) . '[waf_mode]">';
        echo '<option value="off"' . selected($waf_mode, 'off', false) . '>' . esc_html__('Disabled (off)', 'juslintek-security') . '</option>';
        echo '<option value="monitor"' . selected($waf_mode, 'monitor', false) . '>' . esc_html__('Monitor and log (monitor - safe default)', 'juslintek-security') . '</option>';
        echo '<option value="block"' . selected($waf_mode, 'block', false) . '>' . esc_html__('Active blocking (block)', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '<p class="description">' . esc_html__('Monitor mode records suspicious requests (SQLi, XSS, LFI, RCE, scanners) without false-positive blocks.', 'juslintek-security') . '</p>';
        echo '</td></tr>';

        self::checkbox_row($settings, 'auto_ban_enabled', __('Automatic IP Blocking (Auto-Ban)', 'juslintek-security'), __('Temporarily ban IP addresses after repeated attacks or 404 probing.', 'juslintek-security'));

        echo '<tr><th scope="row"><label for="gs_ban_threshold">' . esc_html__('Auto-Ban Threshold (strikes)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="number" min="1" id="gs_ban_threshold" class="small-text" name="' . esc_attr(self::OPTION) . '[auto_ban_threshold]" value="' . esc_attr((string) (int) ($settings['auto_ban_threshold'] ?? 5)) . '">';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs_ban_minutes">' . esc_html__('Auto-Ban Duration (minutes)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="number" min="1" id="gs_ban_minutes" class="small-text" name="' . esc_attr(self::OPTION) . '[auto_ban_minutes]" value="' . esc_attr((string) (int) ($settings['auto_ban_minutes'] ?? 60)) . '">';
        echo '</td></tr>';

        self::checkbox_row($settings, 'block_xmlrpc', __('Block XML-RPC', 'juslintek-security'), __('Reject all xmlrpc.php requests (common brute-force target).', 'juslintek-security'));
        self::checkbox_row($settings, 'headers_enabled', __('Security Headers', 'juslintek-security'), __('Send X-Frame-Options, X-Content-Type-Options, and Referrer-Policy headers.', 'juslintek-security'));

        echo '<tr><th scope="row"><label for="gs_csp">' . esc_html__('Content-Security-Policy', 'juslintek-security') . '</label></th><td>';
        echo '<input type="text" id="gs_csp" class="large-text" name="' . esc_attr(self::OPTION) . '[csp]" value="' . esc_attr((string) ($settings['csp'] ?? '')) . '"> ';
        echo '<p class="description">' . esc_html__('Optional. Leave empty if you do not manage a CSP header here.', 'juslintek-security') . '</p>';
        echo '</td></tr>';

        self::checkbox_row($settings, 'login_protection', __('Login Attempt Limiting', 'juslintek-security'), __('Lock out IP addresses after excessive failed login attempts.', 'juslintek-security'));

        echo '<tr><th scope="row"><label for="gs_max_tries">' . esc_html__('Max Login Attempts', 'juslintek-security') . '</label></th><td>';
        echo '<input type="number" min="1" id="gs_max_tries" class="small-text" name="' . esc_attr(self::OPTION) . '[login_max_tries]" value="' . esc_attr((string) (int) ($settings['login_max_tries'] ?? 5)) . '">';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs_lockout">' . esc_html__('Lockout Duration (minutes)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="number" min="1" id="gs_lockout" class="small-text" name="' . esc_attr(self::OPTION) . '[login_lockout]" value="' . esc_attr((string) (int) ($settings['login_lockout'] ?? 15)) . '">';
        echo '</td></tr>';

        self::checkbox_row($settings, 'integrity_enabled', __('File Integrity Monitoring Enabled (FIM)', 'juslintek-security'), __('Verify file hashes against manifests and WordPress Core checksums.', 'juslintek-security'));
        self::checkbox_row($settings, 'malware_auto_scan', __('Scheduled Malware Scanning', 'juslintek-security'), __('Run daily malware scans via WP-Cron.', 'juslintek-security'));
        self::checkbox_row($settings, 'use_clamav', __('Local ClamAV Daemon (disabled in pure-PHP mode)', 'juslintek-security'), __('Pure-PHP signature and YARA scanning is used without spawning external shell binaries.', 'juslintek-security'));
        self::checkbox_row($settings, 'verify_wporg_plugins', __('Verify WordPress.org Plugin Checksums', 'juslintek-security'), __('Skip verified plugin files matching official WordPress.org SHA-256 and MD5 checksums.', 'juslintek-security'));
        self::checkbox_row($settings, 'use_yara', __('Enable Pure-PHP YARA Signature Engine', 'juslintek-security'), __('Scan unverified files using built-in pure-PHP YARA rules and optional YARA Forge rulesets.', 'juslintek-security'));
        self::checkbox_row($settings, 'cve_auto_scan', __('Daily CVE Vulnerability Check', 'juslintek-security'), __('Check WordPress Core, plugin, and theme versions against the WPVulnerability database.', 'juslintek-security'));

        $scanner_mode = (string) ($settings['scanner_mode'] ?? 'cron');
        if (!in_array($scanner_mode, ['on_demand', 'cron', 'process'], true)) {
            $scanner_mode = 'cron';
        }
        echo '<tr><th scope="row"><label for="gs_scanner_mode">' . esc_html__('Scanner Execution Mode', 'juslintek-security') . '</label></th><td>';
        echo '<select id="gs_scanner_mode" name="' . esc_attr(self::OPTION) . '[scanner_mode]">';
        echo '<option value="on_demand"' . selected($scanner_mode, 'on_demand', false) . '>' . esc_html__('Manual / on-demand only', 'juslintek-security') . '</option>';
        echo '<option value="cron"' . selected($scanner_mode, 'cron', false) . '>' . esc_html__('Scheduled WP-Cron', 'juslintek-security') . '</option>';
        echo '<option value="process"' . selected($scanner_mode, 'process', false) . '>' . esc_html__('Background worker with self-watchdog', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '</td></tr>';

        self::checkbox_row($settings, 'daemon_autostart', __('Automatically start and keep background scanner active', 'juslintek-security'), __('Allow WP-Cron and admin health checks to revive a stopped background scanner cycle.', 'juslintek-security'));
        self::checkbox_row($settings, 'daemon_allow_loopback', __('Use pure-PHP HTTP loopback scanner cycles', 'juslintek-security'), __('Run short background scan cycles over authenticated HTTP loopback requests without shelling out.', 'juslintek-security'));

        echo '<tr><th scope="row"><label for="gs_daemon_cpu_limit">' . esc_html__('Background Scanner CPU Limit (%)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="number" min="10" max="80" id="gs_daemon_cpu_limit" class="small-text" name="' . esc_attr(self::OPTION) . '[daemon_cpu_limit_pct]" value="' . esc_attr((string) max(10, min(80, (int) ($settings['daemon_cpu_limit_pct'] ?? 20)))) . '"> ';
        echo '<span class="description">' . esc_html__('Allowed range: 10-80%.', 'juslintek-security') . '</span>';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs_daemon_mem_limit">' . esc_html__('Background Scanner RAM Limit (MB)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="number" min="32" max="512" id="gs_daemon_mem_limit" class="small-text" name="' . esc_attr(self::OPTION) . '[daemon_memory_limit_mb]" value="' . esc_attr((string) max(32, min(512, (int) ($settings['daemon_memory_limit_mb'] ?? 64)))) . '"> ';
        echo '<span class="description">' . esc_html__('Allowed range: 32-512 MB.', 'juslintek-security') . '</span>';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs_daemon_interval">' . esc_html__('Background Scanner Interval (sec)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="number" min="60" max="86400" id="gs_daemon_interval" class="small-text" name="' . esc_attr(self::OPTION) . '[daemon_interval_sec]" value="' . esc_attr((string) max(60, min(86400, (int) ($settings['daemon_interval_sec'] ?? 300)))) . '"> ';
        echo '<span class="description">' . esc_html__('Allowed range: 60-86400s.', 'juslintek-security') . '</span>';
        echo '</td></tr>';

        self::checkbox_row($settings, 'notify_email_on_fim', __('Email Alerts on FIM Incidents', 'juslintek-security'), __('Send an email to the site administrator when unauthorized file changes are detected.', 'juslintek-security'));
        self::checkbox_row($settings, 'notify_email_on_malware', __('Email Alerts on Malware Detections', 'juslintek-security'), __('Send an email to the site administrator when critical or high severity malware is found.', 'juslintek-security'));
        self::checkbox_row($settings, 'twofa_enabled', __('Two-Factor Authentication (2FA)', 'juslintek-security'), __('Require a TOTP verification code for administrators.', 'juslintek-security'));

        echo '</tbody></table>';

        $ai_provider = strtolower(trim((string) ($settings['ai_provider'] ?? 'none')));
        if (!in_array($ai_provider, ['none', 'ollama', 'openai'], true)) {
            $ai_provider = 'none';
        }
        echo '<h3>' . esc_html__('AI Advisor (Optional - Local Ollama or BYO API Key)', 'juslintek-security') . '</h3>';
        echo '<p class="description">' . esc_html__('The built-in deterministic configuration audit works completely locally with no AI keys required. If you want an optional executive summary (without sending passwords or API keys), connect a local Ollama server or your own OpenAI-compatible API.', 'juslintek-security') . '</p>';
        echo '<table class="form-table" role="presentation"><tbody>';

        echo '<tr><th scope="row"><label for="gs_ai_provider">' . esc_html__('AI Provider', 'juslintek-security') . '</label></th><td>';
        echo '<select id="gs_ai_provider" name="' . esc_attr(self::OPTION) . '[ai_provider]">';
        echo '<option value="none"' . selected($ai_provider, 'none', false) . '>' . esc_html__('Disabled (use built-in deterministic audit)', 'juslintek-security') . '</option>';
        echo '<option value="ollama"' . selected($ai_provider, 'ollama', false) . '>' . esc_html__('Local Ollama', 'juslintek-security') . '</option>';
        echo '<option value="openai"' . selected($ai_provider, 'openai', false) . '>' . esc_html__('OpenAI-compatible HTTPS API', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs_ai_endpoint">' . esc_html__('AI API Endpoint URL', 'juslintek-security') . '</label></th><td>';
        echo '<input type="url" id="gs_ai_endpoint" class="regular-text" placeholder="http://localhost:11434" name="' . esc_attr(self::OPTION) . '[ai_endpoint]" value="' . esc_attr((string) ($settings['ai_endpoint'] ?? '')) . '">';
        echo '<p class="description">' . esc_html__('HTTPS URL (e.g. https://api.openai.com) or local http://localhost:11434 (Ollama only).', 'juslintek-security') . '</p>';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs_ai_model">' . esc_html__('AI Model', 'juslintek-security') . '</label></th><td>';
        echo '<input type="text" id="gs_ai_model" class="regular-text" placeholder="llama3.2 / gpt-4o-mini" name="' . esc_attr(self::OPTION) . '[ai_model]" value="' . esc_attr((string) ($settings['ai_model'] ?? '')) . '">';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs_ai_api_key">' . esc_html__('AI API Key (optional)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="password" id="gs_ai_api_key" class="regular-text" autocomplete="new-password" name="' . esc_attr(self::OPTION) . '[ai_api_key]" value="' . esc_attr((string) ($settings['ai_api_key'] ?? '')) . '">';
        echo '<p class="description">' . esc_html__('Only required for an external OpenAI-compatible API (not needed for local Ollama).', 'juslintek-security') . '</p>';
        echo '</td></tr>';

        echo '</tbody></table>';
        submit_button();
        echo '</form>';
        echo '</div>';
    }

    private static function checkbox_row(array $settings, string $key, string $label, string $description): void {
        echo '<tr><th scope="row">' . esc_html($label) . '</th><td>';
        echo '<label><input type="checkbox" name="' . esc_attr(self::OPTION) . '[' . esc_attr($key) . ']" value="1"' . checked((int) ($settings[$key] ?? 0), 1, false) . '> ';
        echo esc_html($description) . '</label>';
        echo '</td></tr>';
    }

    private static function maybe_handle_actions(): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $action = isset($_POST['juslintek_security_action']) ? sanitize_key(wp_unslash($_POST['juslintek_security_action'])) : '';
        if ('' === $action || !current_user_can('manage_options')) {
            return;
        }
        check_admin_referer('juslintek_security_action');

        if ('clear_blocks' === $action) {
            WAF::clear_blocks();
            add_settings_error('juslintek_security', 'blocks', __('Block log cleared.', 'juslintek-security'), 'success');
        }

        settings_errors('juslintek_security');
    }

    /**
     * AJAX handler to run scan and return JSON.
     */
    public static function ajax_scan(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $report = FileIntegrity::scan();
        wp_send_json_success($report);
    }

    /**
     * AJAX handler to fetch file diff.
     */
    public static function ajax_diff(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $file = isset($_POST['file']) ? sanitize_text_field(wp_unslash($_POST['file'])) : '';
        if ('' === $file) {
            wp_send_json_error(['message' => 'Missing file parameter']);
        }

        $diff = FileIntegrity::get_file_diff($file);
        wp_send_json_success($diff);
    }

    /**
     * AJAX handler to rebuild local baseline.
     */
    public static function ajax_baseline(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $count = FileIntegrity::build_baseline();
        wp_send_json_success(['count' => $count]);
    }

    /**
     * AJAX handler to run live server diagnostic inspection.
     */
    public static function ajax_server_wizard(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $mode_raw = isset($_POST['service_user_mode']) ? sanitize_key(wp_unslash($_POST['service_user_mode'])) : 'php';
        $mode     = ('root' === $mode_raw) ? 'root' : 'php';
        wp_send_json_success(ServerInspector::inspect($mode));
    }

    /**
     * AJAX handler to trail configured event logs and return updated detections and recent events.
     */
    public static function ajax_fim_trail(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $per_page   = isset($_POST['per_page']) ? max(1, min(200, absint($_POST['per_page']))) : 20;
        $trail      = EventMonitor::trail();
        $detections = EventMonitor::query_detections(['page' => 1, 'per_page' => $per_page]);
        $events     = EventMonitor::query_events(['page' => 1, 'per_page' => $per_page]);

        wp_send_json_success([
            'trail'      => $trail,
            'detections' => $detections,
            'events'     => $events,
        ]);
    }

    /**
     * AJAX handler to filter and return recent raw event logs.
     */
    public static function ajax_fim_logs(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $filters = [
            'search'          => isset($_POST['search']) ? sanitize_text_field(wp_unslash($_POST['search'])) : '',
            'event'           => isset($_POST['event']) ? sanitize_text_field(wp_unslash($_POST['event'])) : '',
            'component'       => isset($_POST['component']) ? sanitize_key(wp_unslash($_POST['component'])) : '',
            'source'          => isset($_POST['source']) ? sanitize_key(wp_unslash($_POST['source'])) : '',
            'since'           => isset($_POST['since']) ? sanitize_key(wp_unslash($_POST['since'])) : 'all',
            'only_suspicious' => !empty($_POST['only_suspicious']) && 'false' !== $_POST['only_suspicious'] && '0' !== $_POST['only_suspicious'],
            'page'            => isset($_POST['page']) ? max(1, absint($_POST['page'])) : 1,
            'per_page'        => isset($_POST['per_page']) ? max(1, min(500, absint($_POST['per_page']))) : 20,
        ];
        if (isset($_POST['limit'])) {
            $filters['limit'] = max(1, min(500, absint($_POST['limit'])));
        }

        wp_send_json_success(EventMonitor::query_events($filters));
    }

    /**
     * AJAX handler to list, update status, bulk update, purge verified, or clear persisted detections.
     */
    public static function ajax_fim_detections(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $subaction = isset($_POST['subaction']) ? sanitize_key(wp_unslash($_POST['subaction'])) : 'list';
        if (!in_array($subaction, ['list', 'update_status', 'bulk_status', 'purge_verified', 'clear'], true)) {
            $subaction = 'list';
        }

        $filters = [
            'search'    => isset($_POST['search']) ? sanitize_text_field(wp_unslash($_POST['search'])) : '',
            'severity'  => isset($_POST['severity']) ? sanitize_key(wp_unslash($_POST['severity'])) : '',
            'status'    => isset($_POST['filter_status'])
                ? sanitize_key(wp_unslash($_POST['filter_status']))
                : (('list' === $subaction && isset($_POST['status'])) ? sanitize_key(wp_unslash($_POST['status'])) : ''),
            'component' => isset($_POST['component']) ? sanitize_key(wp_unslash($_POST['component'])) : '',
            'page'      => isset($_POST['page']) ? max(1, absint($_POST['page'])) : 1,
            'per_page'  => isset($_POST['per_page']) ? max(1, min(500, absint($_POST['per_page']))) : 20,
        ];
        if (isset($_POST['limit'])) {
            $filters['limit'] = max(1, min(500, absint($_POST['limit'])));
        }

        if ('update_status' === $subaction) {
            $id     = isset($_POST['id']) ? sanitize_text_field(wp_unslash($_POST['id'])) : '';
            $status = isset($_POST['status']) ? sanitize_key(wp_unslash($_POST['status'])) : '';
            if (!in_array($status, ['open', 'acknowledged', 'resolved'], true) || '' === $id || !EventMonitor::update_detection_status($id, $status)) {
                wp_send_json_error(['message' => __('Failed to update detection status.', 'juslintek-security')]);
            }
            wp_send_json_success(EventMonitor::query_detections($filters));
        }

        if ('bulk_status' === $subaction) {
            $new_status = isset($_POST['new_status']) ? sanitize_key(wp_unslash($_POST['new_status'])) : 'acknowledged';
            if (!in_array($new_status, ['open', 'acknowledged', 'resolved'], true)) {
                wp_send_json_error(['message' => __('Invalid status.', 'juslintek-security')], 400);
            }
            $updated = EventMonitor::bulk_update_status($filters, $new_status);
            wp_send_json_success(array_merge(['updated' => $updated], EventMonitor::query_detections($filters)));
        }

        if ('purge_verified' === $subaction) {
            $purge = EventMonitor::purge_verified_detections();
            wp_send_json_success(array_merge($purge, EventMonitor::query_detections($filters)));
        }

        if ('clear' === $subaction) {
            $clear_status = isset($_POST['clear_status']) ? sanitize_key(wp_unslash($_POST['clear_status'])) : 'resolved';
            if (!in_array($clear_status, ['resolved', 'acknowledged', 'all'], true)) {
                $clear_status = 'resolved';
            }
            $removed = EventMonitor::clear_detections($clear_status);
            wp_send_json_success(array_merge(['removed' => $removed], EventMonitor::query_detections($filters)));
        }

        wp_send_json_success(EventMonitor::query_detections($filters));
    }

    /**
     * AJAX handler to return full SetupWizard diagnostic posture.
     */
    public static function ajax_wizard_diagnose(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $mode_raw = isset($_POST['service_user_mode']) ? sanitize_key(wp_unslash($_POST['service_user_mode'])) : 'php';
        $mode     = ('root' === $mode_raw) ? 'root' : 'php';
        wp_send_json_success(SetupWizard::diagnose($mode));
    }

    /**
     * AJAX handler to run 1-click PHP-only security auto-configuration.
     */
    public static function ajax_wizard_autoconfig(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $waf_mode_raw = isset($_POST['waf_mode']) ? sanitize_key(wp_unslash($_POST['waf_mode'])) : 'monitor';
        $waf_mode     = in_array($waf_mode_raw, ['monitor', 'block', 'off'], true) ? $waf_mode_raw : 'monitor';
        $sync_wp      = !isset($_POST['sync_wp_checksums']) || ('0' !== $_POST['sync_wp_checksums'] && 'false' !== $_POST['sync_wp_checksums']);
        $run_scans    = !isset($_POST['run_scans']) || ('0' !== $_POST['run_scans'] && 'false' !== $_POST['run_scans']);

        $res = SetupWizard::run_auto_configure([
            'waf_mode'          => $waf_mode,
            'sync_wp_checksums' => $sync_wp,
            'run_scans'         => $run_scans,
        ]);
        wp_send_json_success($res);
    }

    /**
     * AJAX handler to run an on-demand malware scan.
     */
    public static function ajax_malware_scan(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $deep_raw   = isset($_POST['deep']) ? sanitize_text_field(wp_unslash($_POST['deep'])) : '';
        $clam_raw   = isset($_POST['use_clamav']) ? sanitize_text_field(wp_unslash($_POST['use_clamav'])) : '';
        $deep       = '' !== $deep_raw && '0' !== $deep_raw && 'false' !== $deep_raw;
        $use_clamav = '' !== $clam_raw && '0' !== $clam_raw && 'false' !== $clam_raw;

        if (isset($_POST['use_yara'])) {
            $yara_raw = sanitize_text_field(wp_unslash($_POST['use_yara']));
            $use_yara = '' !== $yara_raw && '0' !== $yara_raw && 'false' !== $yara_raw;
        } else {
            $use_yara = self::get_bool('use_yara', true);
        }

        $report = MalwareScanner::scan(null, [
            'deep'            => $deep,
            'use_clamav'      => $use_clamav,
            'use_yara'        => $use_yara,
            'fetch_checksums' => self::get_bool('verify_wporg_plugins', true),
        ]);
        wp_send_json_success($report);
    }

    /**
     * AJAX handler to run a CVE vulnerability scan via WPVulnerability API.
     */
    public static function ajax_cve_scan(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $refresh_raw = isset($_POST['refresh']) ? sanitize_text_field(wp_unslash($_POST['refresh'])) : '';
        $refresh     = '' !== $refresh_raw && '0' !== $refresh_raw && 'false' !== $refresh_raw;
        $report      = VulnerabilityScanner::scan(['force_refresh' => $refresh]);

        wp_send_json_success($report);
    }

    /**
     * AJAX handler for quarantine, restore, delete, and whitelist actions.
     */
    public static function ajax_malware_action(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $subaction = isset($_POST['subaction']) ? sanitize_key(wp_unslash($_POST['subaction'])) : '';
        if (!in_array($subaction, ['quarantine', 'restore', 'delete_quarantine', 'whitelist', 'remove_whitelist'], true)) {
            wp_send_json_error(['message' => __('Unknown action.', 'juslintek-security')], 400);
        }

        $file   = isset($_POST['file']) ? sanitize_text_field(wp_unslash($_POST['file'])) : '';
        $id     = isset($_POST['id']) ? sanitize_text_field(wp_unslash($_POST['id'])) : '';
        $reason = isset($_POST['reason']) ? sanitize_text_field(wp_unslash($_POST['reason'])) : '';
        $msg    = '';

        if ('quarantine' === $subaction) {
            $res = MalwareScanner::quarantine_file($file, null, null, $reason);
            if (empty($res['success'])) {
                wp_send_json_error(['message' => (string) ($res['error'] ?? 'Quarantine failed')]);
            }
            $msg = __('File moved to quarantine.', 'juslintek-security');
        } elseif ('restore' === $subaction) {
            $res = MalwareScanner::restore_quarantine($id);
            if (empty($res['success'])) {
                wp_send_json_error(['message' => (string) ($res['error'] ?? 'Restore failed')]);
            }
            $msg = __('File restored from quarantine.', 'juslintek-security');
        } elseif ('delete_quarantine' === $subaction) {
            $res = MalwareScanner::delete_quarantine($id);
            if (empty($res['success'])) {
                wp_send_json_error(['message' => (string) ($res['error'] ?? 'Delete failed')]);
            }
            $msg = __('File permanently deleted.', 'juslintek-security');
        } elseif ('whitelist' === $subaction) {
            $res = MalwareScanner::whitelist_file($file);
            if (empty($res['success'])) {
                wp_send_json_error(['message' => (string) ($res['error'] ?? 'Whitelist failed')]);
            }
            $msg = __('File added to whitelist.', 'juslintek-security');
        } else {
            if (!MalwareScanner::remove_whitelist($file)) {
                wp_send_json_error(['message' => __('File not found in whitelist.', 'juslintek-security')]);
            }
            $msg = __('File removed from whitelist.', 'juslintek-security');
        }

        $report   = MalwareScanner::get_last_report();
        $findings = is_array($report) ? (array) ($report['findings'] ?? []) : [];
        if (in_array($subaction, ['quarantine', 'whitelist'], true) && '' !== $file) {
            $norm_target = ltrim(str_replace('\\', '/', $file), '/');
            $findings    = array_values(array_filter(
                $findings,
                static fn(array $f): bool => ltrim(str_replace('\\', '/', (string) ($f['file'] ?? '')), '/') !== $norm_target
            ));
        }

        wp_send_json_success([
            'message'    => $msg,
            'quarantine' => MalwareScanner::list_quarantine(),
            'whitelist'  => (object) MalwareScanner::get_whitelist(),
            'findings'   => $findings,
        ]);
    }

    /**
     * AJAX handler to query paginated malicious requests.
     */
    public static function ajax_requests_query(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $filters = [
            'search'   => isset($_POST['search']) ? sanitize_text_field(wp_unslash($_POST['search'])) : '',
            'category' => isset($_POST['category']) ? sanitize_key(wp_unslash($_POST['category'])) : 'all',
            'severity' => isset($_POST['severity']) ? sanitize_key(wp_unslash($_POST['severity'])) : 'all',
            'action'   => isset($_POST['action_filter']) ? sanitize_key(wp_unslash($_POST['action_filter'])) : 'all',
            'since'    => isset($_POST['since']) ? sanitize_key(wp_unslash($_POST['since'])) : 'all',
            'page'     => isset($_POST['page']) ? max(1, absint($_POST['page'])) : 1,
            'per_page' => isset($_POST['per_page']) ? max(1, min(200, absint($_POST['per_page']))) : 25,
        ];

        wp_send_json_success(RequestGuard::query_requests($filters));
    }

    /**
     * AJAX handler to manage IP blocklist, allowlist, active bans, and request logs.
     */
    public static function ajax_requests_ip(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $subaction = isset($_POST['subaction']) ? sanitize_key(wp_unslash($_POST['subaction'])) : '';
        if (!in_array($subaction, ['block', 'allow', 'remove_rule', 'unban', 'clear_logs'], true)) {
            wp_send_json_error(['message' => __('Unknown action.', 'juslintek-security')], 400);
        }

        $ip   = isset($_POST['ip']) ? trim(sanitize_text_field(wp_unslash($_POST['ip']))) : '';
        $note = isset($_POST['note']) ? sanitize_text_field(wp_unslash($_POST['note'])) : '';
        $msg  = '';

        if ('block' === $subaction) {
            $res = RequestGuard::add_ip_rule($ip, 'blocklist', $note);
            if (empty($res['success'])) {
                wp_send_json_error(['message' => (string) ($res['error'] ?? 'Invalid IP/CIDR')]);
            }
            $msg = __('IP added to blocklist.', 'juslintek-security');
        } elseif ('allow' === $subaction) {
            $res = RequestGuard::add_ip_rule($ip, 'allowlist', $note);
            if (empty($res['success'])) {
                wp_send_json_error(['message' => (string) ($res['error'] ?? 'Invalid IP/CIDR')]);
            }
            $msg = __('IP added to allowlist.', 'juslintek-security');
        } elseif ('remove_rule' === $subaction) {
            $list = isset($_POST['list']) ? sanitize_key(wp_unslash($_POST['list'])) : '';
            if (!in_array($list, ['blocklist', 'allowlist'], true) || !RequestGuard::remove_ip_rule($ip, $list)) {
                wp_send_json_error(['message' => __('IP rule not found.', 'juslintek-security')]);
            }
            $msg = __('IP rule removed.', 'juslintek-security');
        } elseif ('unban' === $subaction) {
            if (!RequestGuard::unban_ip($ip)) {
                wp_send_json_error(['message' => __('No active ban found for this IP.', 'juslintek-security')]);
            }
            $msg = __('IP unbanned.', 'juslintek-security');
        } else {
            RequestGuard::clear_requests();
            $msg = __('Request log cleared.', 'juslintek-security');
        }

        wp_send_json_success([
            'message' => $msg,
            'rules'   => RequestGuard::get_ip_rules(),
            'bans'    => array_values(RequestGuard::get_active_bans()),
        ]);
    }

    /**
     * AJAX handler to update threat signatures and WP core checksums.
     */
    public static function ajax_signatures_update(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        wp_send_json_success(SignatureFeed::update());
    }

    /**
     * AJAX handler to persist signature & IP feed subscription settings.
     */
    public static function ajax_signatures_save_feeds(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $current = self::all();

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized immediately via esc_url_raw() below.
        $feed_url = isset($_POST['signature_feed_url']) ? esc_url_raw(trim((string) wp_unslash($_POST['signature_feed_url']))) : '';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized immediately via esc_url_raw() below.
        $ip_feed_url = isset($_POST['ip_feed_url']) ? esc_url_raw(trim((string) wp_unslash($_POST['ip_feed_url']))) : '';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized immediately via esc_url_raw() below.
        $intelowl_url = isset($_POST['intelowl_url']) ? esc_url_raw(trim((string) wp_unslash($_POST['intelowl_url']))) : (string) ($current['intelowl_url'] ?? '');
        $token        = isset($_POST['signature_feed_token']) ? trim(sanitize_text_field(wp_unslash($_POST['signature_feed_token']))) : '';
        $intelowl_key = isset($_POST['intelowl_api_key']) ? trim(sanitize_text_field(wp_unslash($_POST['intelowl_api_key']))) : (string) ($current['intelowl_api_key'] ?? '');
        $otx_key      = isset($_POST['otx_api_key']) ? trim(sanitize_text_field(wp_unslash($_POST['otx_api_key']))) : (string) ($current['otx_api_key'] ?? '');
        $abusech_key  = isset($_POST['abusech_auth_key']) ? trim(sanitize_text_field(wp_unslash($_POST['abusech_auth_key']))) : (string) ($current['abusech_auth_key'] ?? '');

        foreach (['signature_feed_url' => $feed_url, 'ip_feed_url' => $ip_feed_url, 'intelowl_url' => $intelowl_url] as $label => $u) {
            if ('' !== $u) {
                $clean = esc_url_raw($u, ['https']);
                if ('' === $clean || !str_starts_with(strtolower($clean), 'https://')) {
                    /* translators: %s: form field name */
                    wp_send_json_error(['message' => sprintf(__('%s must start with https://', 'juslintek-security'), $label)], 400);
                }
            }
        }

        $merged = array_merge($current, [
            'signature_auto_update' => (!isset($_POST['signature_auto_update']) || ('0' !== $_POST['signature_auto_update'] && 'false' !== $_POST['signature_auto_update'])) ? 1 : 0,
            'sync_wp_checksums'     => (!isset($_POST['sync_wp_checksums']) || ('0' !== $_POST['sync_wp_checksums'] && 'false' !== $_POST['sync_wp_checksums'])) ? 1 : 0,
            'sync_public_ip_feeds'  => (!isset($_POST['sync_public_ip_feeds']) || ('0' !== $_POST['sync_public_ip_feeds'] && 'false' !== $_POST['sync_public_ip_feeds'])) ? 1 : 0,
            'use_yara_forge'        => (!isset($_POST['use_yara_forge']) || ('0' !== $_POST['use_yara_forge'] && 'false' !== $_POST['use_yara_forge'])) ? 1 : 0,
            'signature_feed_url'    => '' !== $feed_url ? esc_url_raw($feed_url, ['https']) : '',
            'signature_feed_token'  => $token,
            'ip_feed_url'           => '' !== $ip_feed_url ? esc_url_raw($ip_feed_url, ['https']) : '',
            'intelowl_url'          => '' !== $intelowl_url ? esc_url_raw($intelowl_url, ['https']) : '',
            'intelowl_api_key'      => $intelowl_key,
            'otx_api_key'           => $otx_key,
            'abusech_auth_key'      => $abusech_key,
        ]);

        update_option(self::OPTION, $merged);

        wp_send_json_success([
            'saved'    => true,
            'settings' => self::all(),
        ]);
    }

    /**
     * AJAX handler to synchronize OSINT threat intelligence and optional YARA Forge ruleset.
     */
    public static function ajax_threat_intel_sync(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $sync_yf = self::get_bool('use_yara_forge', true);
        if (isset($_POST['yara_forge'])) {
            $raw_yf  = strtolower(trim(sanitize_text_field(wp_unslash($_POST['yara_forge']))));
            $sync_yf = !in_array($raw_yf, ['0', 'false', 'off', 'no', ''], true);
        }

        $intel_status = ThreatIntel::refresh_all(null, ['sync_yara_forge' => $sync_yf]);
        wp_send_json_success($intel_status);
    }

    /**
     * AJAX handler to query Shodan InternetDB and optional threat connectors for an IP address.
     */
    public static function ajax_shodan_lookup(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $ip = isset($_POST['ip']) ? trim(sanitize_text_field(wp_unslash($_POST['ip']))) : '';
        if ('' === $ip) {
            wp_send_json_error(['message' => __('Enter a public IPv4 or IPv6 address.', 'juslintek-security')], 400);
        }

        $res = ThreatIntel::lookup_shodan_ip($ip);
        if (empty($res['ok'])) {
            wp_send_json_error([
                'message' => (string) ($res['error'] ?? __('Shodan InternetDB query failed.', 'juslintek-security')),
                'shodan'  => $res,
            ], 400);
        }

        $res['connectors'] = ThreatIntel::query_optional_connectors($ip, 'ip');
        wp_send_json_success($res);
    }

    /**
     * AJAX handler to run the pure-PHP configuration and webroot exposure audit.
     */
    public static function ajax_config_audit(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        wp_send_json_success(ConfigAuditor::run());
    }

    /**
     * AJAX handler to refresh threat intelligence feeds and return the normalized security news stream.
     */
    public static function ajax_news_refresh(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $category = isset($_POST['category']) ? sanitize_key(wp_unslash($_POST['category'])) : 'all';
        if (!in_array($category, ['all', 'wordpress', 'php', 'incident'], true)) {
            $category = 'all';
        }

        ThreatIntel::refresh_all();

        wp_send_json_success([
            'items'  => ThreatIntel::get_news_stream(null, $category, 15),
            'status' => ThreatIntel::get_status(),
        ]);
    }

    /**
     * AJAX handler to generate an optional opt-in AI summary of the sanitized ConfigAuditor report.
     */
    public static function ajax_ai_summary(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $res = ThreatIntel::generate_ai_summary(ConfigAuditor::run());
        if (empty($res['ok'])) {
            wp_send_json_error([
                'message'    => (string) ($res['message'] ?? $res['error'] ?? __('Failed to generate AI summary.', 'juslintek-security')),
                'configured' => !empty($res['configured']),
            ]);
        }

        wp_send_json_success($res);
    }

    /**
     * AJAX handler for background scanner daemon control and live telemetry.
     */
    public static function ajax_daemon_action(): void {
        check_ajax_referer('juslintek_security_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }

        $subaction = isset($_POST['subaction']) ? sanitize_key(wp_unslash($_POST['subaction'])) : '';
        $allowed   = ['status', 'start', 'stop', 'disable_autostart', 'enable_autostart', 'scan_now', 'save_limits'];
        if (!in_array($subaction, $allowed, true)) {
            wp_send_json_error(['message' => __('Unknown action.', 'juslintek-security')], 400);
        }

        switch ($subaction) {
            case 'status':
                wp_send_json_success([
                    'status' => ScannerDaemon::get_status(),
                ]);
                break;

            case 'start':
                $autostart = null;
                if (isset($_POST['autostart'])) {
                    $raw_auto  = sanitize_text_field(wp_unslash($_POST['autostart']));
                    $autostart = ('1' === $raw_auto || 'true' === $raw_auto);
                }
                $res = ScannerDaemon::start(null, $autostart);
                if (empty($res['success'])) {
                    wp_send_json_error([
                        'message' => (string) ($res['error'] ?? __('Failed to start background scanner.', 'juslintek-security')),
                        'status'  => ScannerDaemon::get_status(),
                    ]);
                }
                wp_send_json_success([
                    'message' => !empty($res['already_running'])
                        ? __('Background scanner is already running.', 'juslintek-security')
                        : __('Background scanner started.', 'juslintek-security'),
                    'status'  => $res['status'] ?? ScannerDaemon::get_status(),
                ]);
                break;

            case 'stop':
                $res = ScannerDaemon::stop(null, false);
                wp_send_json_success([
                    'message' => __('Stop signal sent to background scanner.', 'juslintek-security'),
                    'status'  => $res['status'] ?? ScannerDaemon::get_status(),
                ]);
                break;

            case 'disable_autostart':
                $res = ScannerDaemon::stop(null, true);
                wp_send_json_success([
                    'message' => __('Background scanner stopped and autostart disabled.', 'juslintek-security'),
                    'status'  => $res['status'] ?? ScannerDaemon::get_status(),
                ]);
                break;

            case 'enable_autostart':
                $current                     = self::all();
                $current['daemon_autostart'] = 1;
                $current['scanner_mode']     = 'process';
                update_option(self::OPTION, $current);
                if (function_exists('wp_schedule_event') && function_exists('wp_next_scheduled') && !wp_next_scheduled(ScannerDaemon::CRON_HOOK)) {
                    wp_schedule_event(time() + 60, 'juslintek_security_five_minutes', ScannerDaemon::CRON_HOOK);
                }
                $res = ScannerDaemon::start(null, true);
                if (empty($res['success'])) {
                    wp_send_json_error([
                        'message' => (string) ($res['error'] ?? __('Failed to enable background scanner.', 'juslintek-security')),
                        'status'  => ScannerDaemon::get_status(),
                    ]);
                }
                wp_send_json_success([
                    'message' => __('Autostart enabled and background scanner started.', 'juslintek-security'),
                    'status'  => $res['status'] ?? ScannerDaemon::get_status(),
                ]);
                break;

            case 'scan_now':
                $sock_res = ScannerDaemon::send_socket_command('scan');
                if (is_array($sock_res) && !empty($sock_res['ok'])) {
                    wp_send_json_success([
                        'message' => __('Scan cycle queued.', 'juslintek-security'),
                        'status'  => ScannerDaemon::get_status(),
                    ]);
                }
                $res = ScannerDaemon::start(null, null);
                if (empty($res['success'])) {
                    wp_send_json_error([
                        'message' => (string) ($res['error'] ?? __('Failed to start scan cycle.', 'juslintek-security')),
                        'status'  => ScannerDaemon::get_status(),
                    ]);
                }
                wp_send_json_success([
                    'message' => !empty($res['already_running'])
                        ? __('Background scanner is already running.', 'juslintek-security')
                        : __('Scan cycle started.', 'juslintek-security'),
                    'status'  => $res['status'] ?? ScannerDaemon::get_status(),
                ]);
                break;

            case 'save_limits':
                $current = self::all();
                if (isset($_POST['cpu_limit_pct'])) {
                    $current['daemon_cpu_limit_pct'] = max(10, min(80, absint(wp_unslash($_POST['cpu_limit_pct']))));
                }
                if (isset($_POST['memory_limit_mb'])) {
                    $current['daemon_memory_limit_mb'] = max(32, min(512, absint(wp_unslash($_POST['memory_limit_mb']))));
                }
                if (isset($_POST['interval_sec'])) {
                    $current['daemon_interval_sec'] = max(60, min(86400, absint(wp_unslash($_POST['interval_sec']))));
                }
                update_option(self::OPTION, $current);
                wp_send_json_success([
                    'message' => __('Background scanner limits saved.', 'juslintek-security'),
                    'status'  => ScannerDaemon::get_status(),
                ]);
                break;
        }
    }

    /**
     * HMAC-authenticated background loopback tick endpoint (no cookie auth required).
     */
    public static function ajax_daemon_tick(): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Authenticated strictly via per-site HMAC signature in ScannerDaemon::handle_loopback_tick().
        $ts = isset($_POST['ts']) ? absint(wp_unslash($_POST['ts'])) : 0;
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Authenticated strictly via per-site HMAC signature in ScannerDaemon::handle_loopback_tick().
        $nonce = isset($_POST['nonce']) ? sanitize_text_field(wp_unslash($_POST['nonce'])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Authenticated strictly via per-site HMAC signature in ScannerDaemon::handle_loopback_tick().
        $sig = isset($_POST['sig']) ? sanitize_text_field(wp_unslash($_POST['sig'])) : '';

        $res = ScannerDaemon::handle_loopback_tick([
            'ts'    => $ts,
            'nonce' => $nonce,
            'sig'   => $sig,
        ]);

        if (empty($res['success'])) {
            wp_send_json_error(['message' => (string) ($res['error'] ?? 'Forbidden')], (int) ($res['code'] ?? 403));
        }

        wp_send_json_success($res);
    }

    /**
     * Inline script for fast filtering, AJAX scan, and diff modal.
     */
    private static function render_fim_scripts(): void {
        $nonce    = wp_create_nonce('juslintek_security_nonce');
        $ajax_url = admin_url('admin-ajax.php');
        $header   = sprintf(
            "var ajaxEndpoint = (typeof ajaxurl !== 'undefined') ? ajaxurl : %s;\nvar fimNonce = %s;\nvar fimI18n = %s;\n",
            wp_json_encode($ajax_url),
            wp_json_encode($nonce),
            wp_json_encode([
                'checking'      => __('Checking file signatures...', 'juslintek-security'),
                'scanDone'      => __('Scan complete. Reloading...', 'juslintek-security'),
                'confirmBase'   => __('Are you sure you want to rebuild the baseline from current files?', 'juslintek-security'),
                'baselineSaved' => __('Baseline saved', 'juslintek-security'),
                'filesWord'     => __('files', 'juslintek-security'),
                'error'         => __('Error', 'juslintek-security'),
                'netError'      => __('Connection error', 'juslintek-security'),
                'loading'       => __('Loading...', 'juslintek-security'),
                'loadingDiff'   => __('Loading file differences...', 'juslintek-security'),
                'noChanges'     => __('No changes found', 'juslintek-security'),
                'diffFail'      => __('Failed to read diff.', 'juslintek-security'),
                'serverFail'    => __('Failed to contact server.', 'juslintek-security'),
            ])
        );
        $body = <<<'JS'
document.addEventListener('DOMContentLoaded', function() {
    var searchInput = document.getElementById('juslintek-search-input');
    var compFilter = document.getElementById('juslintek-component-filter');
    var statusFilter = document.getElementById('juslintek-status-filter');
    var rows = document.querySelectorAll('.juslintek-file-row');
    var countEl = document.getElementById('juslintek-filtered-count');

    function filterRows() {
        var search = searchInput ? searchInput.value.toLowerCase().trim() : '';
        var comp = compFilter ? compFilter.value : '';
        var stat = statusFilter ? statusFilter.value : '';
        var visibleCount = 0;

        rows.forEach(function(row) {
            var path = row.getAttribute('data-path') || '';
            var rComp = row.getAttribute('data-component') || '';
            var rStat = row.getAttribute('data-status') || '';

            var matchSearch = !search || path.indexOf(search) !== -1;
            var matchComp = !comp || rComp === comp;
            var matchStat = !stat || rStat === stat;

            if (matchSearch && matchComp && matchStat) {
                row.style.display = '';
                visibleCount++;
            } else {
                row.style.display = 'none';
            }
        });

        if (countEl) {
            countEl.textContent = visibleCount;
        }
    }

    if (searchInput) searchInput.addEventListener('input', filterRows);
    if (compFilter) compFilter.addEventListener('change', filterRows);
    if (statusFilter) statusFilter.addEventListener('change', filterRows);

    // AJAX Scan
    var scanBtn = document.getElementById('juslintek-scan-btn');
    var baselineBtn = document.getElementById('juslintek-baseline-btn');
    var spinner = document.getElementById('juslintek-scan-spinner');
    var msg = document.getElementById('juslintek-scan-msg');

    if (scanBtn) {
        scanBtn.addEventListener('click', function() {
            scanBtn.disabled = true;
            if (spinner) spinner.classList.add('is-active');
            if (msg) {
                msg.style.color = '#2271b1';
                msg.textContent = fimI18n.checking;
            }

            var formData = new FormData();
            formData.append('action', 'juslintek_security_fim_scan');
            formData.append('nonce', fimNonce);

            fetch(ajaxEndpoint, {
                method: 'POST',
                body: formData
            })
            .then(function(res) { return res.json(); })
            .then(function(data) {
                scanBtn.disabled = false;
                if (spinner) spinner.classList.remove('is-active');
                if (data.success) {
                    if (msg) {
                        msg.style.color = '#46b450';
                        msg.textContent = fimI18n.scanDone;
                    }
                    setTimeout(function() { window.location.reload(); }, 600);
                } else {
                    if (msg) {
                        msg.style.color = '#d63638';
                        msg.textContent = data.data && data.data.message ? data.data.message : fimI18n.error;
                    }
                }
            })
            .catch(function() {
                scanBtn.disabled = false;
                if (spinner) spinner.classList.remove('is-active');
                if (msg) {
                    msg.style.color = '#d63638';
                    msg.textContent = fimI18n.netError;
                }
            });
        });
    }

    if (baselineBtn) {
        baselineBtn.addEventListener('click', function() {
            if (!confirm(fimI18n.confirmBase)) {
                return;
            }
            baselineBtn.disabled = true;
            if (spinner) spinner.classList.add('is-active');

            var formData = new FormData();
            formData.append('action', 'juslintek_security_fim_baseline');
            formData.append('nonce', fimNonce);

            fetch(ajaxEndpoint, {
                method: 'POST',
                body: formData
            })
            .then(function(res) { return res.json(); })
            .then(function(data) {
                baselineBtn.disabled = false;
                if (spinner) spinner.classList.remove('is-active');
                if (data.success) {
                    alert(fimI18n.baselineSaved + ' (' + data.data.count + ' ' + fimI18n.filesWord + ')');
                    window.location.reload();
                }
            });
        });
    }

    // Diff Modal
    var modal = document.getElementById('juslintek-diff-modal');
    var modalClose = document.getElementById('juslintek-modal-close');
    var modalTitle = document.getElementById('juslintek-modal-title');
    var modalInfo = document.getElementById('juslintek-modal-info');
    var modalContent = document.getElementById('juslintek-modal-content');

    document.querySelectorAll('.juslintek-diff-btn').forEach(function(btn) {
        btn.addEventListener('click', function() {
            var file = btn.getAttribute('data-file');
            if (!file) return;

            modalTitle.textContent = file;
            modalInfo.textContent = fimI18n.loading;
            modalContent.textContent = fimI18n.loadingDiff;
            modal.style.display = 'flex';

            var formData = new FormData();
            formData.append('action', 'juslintek_security_fim_diff');
            formData.append('nonce', fimNonce);
            formData.append('file', file);

            fetch(ajaxEndpoint, {
                method: 'POST',
                body: formData
            })
            .then(function(res) { return res.json(); })
            .then(function(data) {
                if (data.success && data.data) {
                    modalInfo.textContent = data.data.info || '';
                    modalContent.textContent = data.data.diff || fimI18n.noChanges;
                } else {
                    modalInfo.textContent = fimI18n.error;
                    modalContent.textContent = fimI18n.diffFail;
                }
            })
            .catch(function() {
                modalInfo.textContent = fimI18n.error;
                modalContent.textContent = fimI18n.serverFail;
            });
        });
    });

    if (modalClose) {
        modalClose.addEventListener('click', function() {
            modal.style.display = 'none';
        });
    }
    if (modal) {
        modal.addEventListener('click', function(e) {
            if (e.target === modal) {
                modal.style.display = 'none';
            }
        });
    }
});
JS;
        Admin\UiHelpers::print_inline_script($header . $body);
    }
}
