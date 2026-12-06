<?php declare(strict_types=1);

if (!defined('ABSPATH') && PHP_SAPI !== 'cli') {
    exit;
}

PHP_SAPI === 'cli' || exit(1);

error_reporting(E_ALL); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.prevent_path_disclosure_error_reporting,WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_error_reporting -- Standalone CLI test fixture/stub.

set_error_handler(static function (int $severity, string $message, string $file, int $line): bool { // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Standalone CLI test fixture/stub.
    if (!(error_reporting() & $severity)) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions.prevent_path_disclosure_error_reporting,WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_error_reporting -- Standalone CLI test fixture/stub.
        return false;
    }
    // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- CLI test harness error handler.
    throw new \ErrorException($message, 0, $severity, $file, $line);
});

$tmp_root    = sys_get_temp_dir() . '/juslintek_sec_admin_' . bin2hex(random_bytes(4));
$tmp_web     = $tmp_root . '/web';
$tmp_wp      = $tmp_web . '/wp';
$tmp_uploads = $tmp_web . '/app/uploads';
$tmp_storage = $tmp_uploads . '/juslintek-security';

@mkdir($tmp_wp . '/wp-includes', 0755, true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Standalone CLI test fixture/stub.
@mkdir($tmp_uploads, 0755, true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Standalone CLI test fixture/stub.
@mkdir($tmp_web . '/app/plugins/demo-plugin', 0755, true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Standalone CLI test fixture/stub.
@mkdir($tmp_storage, 0755, true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Standalone CLI test fixture/stub.

define('ABSPATH', $tmp_wp . '/');
define('WP_CONTENT_DIR', $tmp_web . '/app');

$GLOBALS['juslintek_test_options'] = [];
$GLOBALS['juslintek_test_crons']   = [];
$GLOBALS['juslintek_test_widgets'] = [];

if (!function_exists('__')) {
    function __(string $text, string $domain = 'default'): string { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return $text;
    }
}
if (!function_exists('esc_html')) {
    function esc_html(string $text): string {
        return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    }
}
if (!function_exists('esc_html__')) {
    function esc_html__(string $text, string $domain = 'default'): string { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return esc_html($text);
    }
}
if (!function_exists('esc_attr')) {
    function esc_attr(string $text): string {
        return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    }
}
if (!function_exists('esc_attr__')) {
    function esc_attr__(string $text, string $domain = 'default'): string { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return esc_attr($text);
    }
}
if (!function_exists('esc_url')) {
    function esc_url(string $url): string {
        return htmlspecialchars($url, ENT_QUOTES, 'UTF-8');
    }
}
if (!function_exists('esc_url_raw')) {
    function esc_url_raw(string $url, ?array $protocols = null): string {
        $url = trim($url);
        if ('' === $url) {
            return '';
        }
        if (is_array($protocols) && !empty($protocols)) {
            $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME)); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Standalone CLI test fixture/stub.
            if ('' !== $scheme && !in_array($scheme, $protocols, true)) {
                return '';
            }
        }
        return filter_var($url, FILTER_SANITIZE_URL) ?: '';
    }
}
if (!function_exists('esc_js')) {
    function esc_js(string $text): string {
        return str_replace(['\\', "'", '"', "\n", "\r"], ['\\\\', "\\'", '\\"', '\\n', '\\r'], $text);
    }
}
if (!function_exists('wp_create_nonce')) {
    function wp_create_nonce(string|int $action = -1): string {
        return 'test_nonce_' . md5((string) $action);
    }
}
if (!function_exists('admin_url')) {
    function admin_url(string $path = '', string $scheme = 'admin'): string { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return 'https://example.test/wp-admin/' . ltrim($path, '/');
    }
}
if (!function_exists('home_url')) {
    function home_url(string $path = '', ?string $scheme = null): string { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return 'https://example.test/' . ltrim($path, '/');
    }
}
if (!function_exists('wp_upload_dir')) {
    function wp_upload_dir(): array {
        return ['basedir' => WP_CONTENT_DIR . '/uploads'];
    }
}
if (!function_exists('wp_mkdir_p')) {
    function wp_mkdir_p(string $target): bool {
        return is_dir($target) || @mkdir($target, 0755, true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Standalone CLI test fixture/stub.
    }
}
if (!function_exists('wp_next_scheduled')) {
    function wp_next_scheduled(string $hook): int|false {
        return $GLOBALS['juslintek_test_crons'][$hook] ?? false;
    }
}
if (!function_exists('current_user_can')) {
    function current_user_can(string $capability, mixed ...$args): bool { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return true;
    }
}
if (!function_exists('get_option')) {
    function get_option(string $option, mixed $default_value = false): mixed {
        return $GLOBALS['juslintek_test_options'][$option] ?? $default_value;
    }
}
if (!function_exists('update_option')) {
    function update_option(string $option, mixed $value): bool {
        $GLOBALS['juslintek_test_options'][$option] = $value;
        return true;
    }
}
if (!function_exists('delete_option')) {
    function delete_option(string $option): bool {
        unset($GLOBALS['juslintek_test_options'][$option]);
        return true;
    }
}
if (!function_exists('get_date_from_gmt')) {
    function get_date_from_gmt(string $date_string, string $format = 'Y-m-d H:i:s'): string {
        $ts = strtotime($date_string . ' UTC');
        return false !== $ts ? gmdate($format, $ts) : $date_string;
    }
}
if (!function_exists('size_format')) {
    function size_format(int|float|string $bytes, int $decimals = 0): string|false {
        $bytes = (float) $bytes;
        if ($bytes >= 1048576) {
            return number_format($bytes / 1048576, $decimals) . ' MB';
        }
        if ($bytes >= 1024) {
            return number_format($bytes / 1024, $decimals) . ' KB';
        }
        return number_format($bytes, $decimals) . ' B';
    }
}
if (!function_exists('wp_unslash')) {
    function wp_unslash(string|array $value): string|array {
        return is_array($value) ? array_map('stripslashes', $value) : stripslashes($value);
    }
}
if (!function_exists('sanitize_key')) {
    function sanitize_key(string $key): string {
        return (string) preg_replace('/[^a-z0-9_\-]/', '', strtolower($key));
    }
}
if (!function_exists('sanitize_text_field')) {
    function sanitize_text_field(string $str): string {
        return trim(strip_tags($str)); // phpcs:ignore WordPress.WP.AlternativeFunctions.strip_tags_strip_tags -- Standalone CLI test fixture/stub.
    }
}
if (!function_exists('absint')) {
    function absint(mixed $maybeint): int {
        return abs((int) $maybeint);
    }
}
if (!function_exists('checked')) {
    function checked(mixed $checked, mixed $current = true, bool $display = true): string {
        $res = ((string) $checked === (string) $current) ? " checked='checked'" : '';
        if ($display) {
            echo $res; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static checked attribute.
        }
        return $res;
    }
}
if (!function_exists('selected')) {
    function selected(mixed $selected, mixed $current = true, bool $display = true): string {
        $res = ((string) $selected === (string) $current) ? " selected='selected'" : '';
        if ($display) {
            echo $res; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static selected attribute.
        }
        return $res;
    }
}
if (!function_exists('settings_fields')) {
    function settings_fields(string $option_group): void {
        echo '<input type="hidden" name="option_page" value="' . esc_attr($option_group) . '">';
    }
}
if (!function_exists('submit_button')) {
    function submit_button(?string $text = null): void {
        echo '<p class="submit"><input type="submit" name="submit" id="submit" class="button button-primary" value="' . esc_attr($text ?? 'Save Changes') . '"></p>';
    }
}
if (!function_exists('settings_errors')) {
    function settings_errors(string $setting = ''): void {
    }
}
if (!function_exists('wp_nonce_field')) {
    function wp_nonce_field(string|int $action = -1, string $name = '_wpnonce', bool $referer = true, bool $display = true): string {
        $field = '<input type="hidden" id="' . esc_attr($name) . '" name="' . esc_attr($name) . '" value="' . esc_attr(wp_create_nonce($action)) . '">';
        if ($display) {
            echo $field; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- All dynamic attributes escaped above.
        }
        return $field;
    }
}
if (!function_exists('get_bloginfo')) {
    function get_bloginfo(string $show = '', string $filter = 'raw'): string { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return 'version' === $show ? '6.7.1' : 'Juslintek Test';
    }
}
if (!function_exists('is_ssl')) {
    function is_ssl(): bool {
        return true;
    }
}
if (!function_exists('is_admin')) {
    function is_admin(): bool {
        return true;
    }
}
if (!function_exists('apply_filters')) {
    function apply_filters(string $hook_name, mixed $value, mixed ...$args): mixed { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return $value;
    }
}
if (!function_exists('do_action')) {
    function do_action(string $hook_name, mixed ...$args): void {
    }
}
if (!function_exists('wp_json_encode')) {
    function wp_json_encode(mixed $data, int $flags = 0, int $depth = 512): string|false {
        return json_encode($data, $flags, $depth); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- Standalone CLI test fixture/stub.
    }
}
if (!function_exists('wp_die')) {
    function wp_die(string $message = ''): never {
        throw new \RuntimeException('wp_die: ' . esc_html($message));
    }
}
if (!function_exists('wp_add_dashboard_widget')) {
    function wp_add_dashboard_widget(string $widget_id, string $widget_name, callable $callback): void {
        $GLOBALS['juslintek_test_widgets'][$widget_id] = [
            'name'     => $widget_name,
            'callback' => $callback,
        ];
    }
}
if (!function_exists('wp_enqueue_style')) {
    function wp_enqueue_style(string $handle, string $src = '', array $deps = [], string|bool|null $ver = false, string $media = 'all'): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
    }
}
if (!function_exists('wp_register_script')) {
    function wp_register_script(string $handle, string|false $src, array $deps = [], string|bool|null $ver = false, array|bool $args = []): bool { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return true;
    }
}
if (!function_exists('wp_enqueue_script')) {
    function wp_enqueue_script(string $handle, string $src = '', array $deps = [], string|bool|null $ver = false, array|bool $args = []): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
    }
}
if (!function_exists('wp_add_inline_script')) {
    function wp_add_inline_script(string $handle, string $data, string $position = 'after'): bool { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        return true;
    }
}
if (!function_exists('wp_print_inline_script_tag')) {
    function wp_print_inline_script_tag(string $data, array $attributes = []): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Standalone CLI test fixture/stub.
        echo "<script>\n" . $data . "\n</script>\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone CLI test fixture/stub echoing script body for DOM/XSS checks.
    }
}

require_once dirname(__DIR__) . '/autoload.php';

use Juslintek\Security\Admin\DashboardWidget;
use Juslintek\Security\EventMonitor;
use Juslintek\Security\FileIntegrity;
use Juslintek\Security\RequestGuard;
use Juslintek\Security\Settings;
use Juslintek\Security\ThreatIntel;
use Juslintek\Security\VulnerabilityScanner;

function rm_rf(string $dir): void {
    if (!is_dir($dir)) {
        return;
    }
    $items = scandir($dir);
    if (!is_array($items)) {
        return;
    }
    foreach ($items as $item) {
        if ('.' === $item || '..' === $item) {
            continue;
        }
        $path = $dir . '/' . $item;
        if (is_dir($path) && !is_link($path)) {
            rm_rf($path);
        } else {
            @unlink($path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Standalone CLI test fixture/stub.
        }
    }
    @rmdir($dir); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Standalone CLI test fixture/stub.
}

try {
    // Seed 30 synthetic FIM detections so pagination (> 25/page) renders on server tab.
    $det_lines = [];
    $now       = time();
    for ($i = 1; $i <= 30; $i++) {
        $det_lines[] = json_encode([ // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- Standalone CLI test fixture/stub.
            'id'          => sprintf('det_%03d', $i),
            'event_time'  => gmdate('Y-m-d H:i:s', $now - ($i * 60)),
            'detected_at' => gmdate('c', $now - ($i * 60)),
            'severity'    => ($i % 3 === 0) ? 'critical' : (($i % 2 === 0) ? 'high' : 'medium'),
            'status'      => 'open',
            'rule'        => 'php_write_untrusted',
            'title'       => "Synthetic FIM event #{$i}",
            'details'     => "Modified php file #{$i}",
            'path'        => "web/app/uploads/suspect-{$i}.php",
            'component'   => 'uploads',
            'event'       => 'CLOSE_WRITE',
        ], JSON_UNESCAPED_SLASHES);
    }
    file_put_contents($tmp_storage . '/' . EventMonitor::DETECTIONS_FILE, implode("\n", $det_lines) . "\n"); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Standalone CLI test fixture/stub.

    // Seed 30 synthetic malicious requests so pagination (> 25/page) renders on requests/blocks tabs.
    $req_lines = [];
    for ($i = 1; $i <= 30; $i++) {
        $ts          = $now - ($i * 30);
        $req_lines[] = json_encode([ // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- Standalone CLI test fixture/stub.
            'time'            => gmdate('Y-m-d H:i:s', $ts),
            'timestamp'       => $ts,
            'ip'              => '198.51.100.' . $i,
            'method'          => 'GET',
            'uri'             => '/?s=' . $i,
            'query'           => 'id=1 UNION SELECT 1,2',
            'user_agent'      => 'SyntheticTest/1.0',
            'category'        => 'sqli',
            'severity'        => 'high',
            'action'          => ($i % 2 === 0) ? 'blocked' : 'logged',
            'rule'            => 'sqli_union_select',
            'label'           => 'SQL Injection UNION SELECT',
            'matched_snippet' => 'UNION SELECT 1,2',
        ], JSON_UNESCAPED_SLASHES);
    }
    file_put_contents($tmp_storage . '/' . RequestGuard::LOG_FILE, implode("\n", $req_lines) . "\n"); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Standalone CLI test fixture/stub.

    // Seed sample news items before rendering WizardTab and DashboardWidget.
    $sample_wp_news_title   = 'WP Security 6.7.2 Advisory';
    $sample_cisa_news_title = 'CISA Advisory AA26-337B';
    $wp_news_res = ThreatIntel::fetch_wp_security_news(
        $tmp_storage,
        '<rss><channel><item><title>' . $sample_wp_news_title . '</title><link>https://wordpress.org/news/2026/sec-672</link><pubDate>Thu, 03 Dec 2026 11:00:00 +0000</pubDate><description>Update immediately.</description></item></channel></rss>'
    );
    assert($wp_news_res['ok'] === true);

    $composer_news_res = ThreatIntel::fetch_php_composer_advisories(
        $tmp_storage,
        FileIntegrity::simd_encode([
            [
                'ghsa_id'         => 'GHSA-admin-0001',
                'cve_id'          => 'CVE-2026-7777',
                'severity'        => 'high',
                'summary'         => 'Sample Composer PHP security advisory',
                'html_url'        => 'https://github.com/advisories/GHSA-admin-0001',
                'published_at'    => '2026-12-03T10:30:00Z',
                'vulnerabilities' => [['package' => ['name' => 'vendor/demo']]],
            ],
        ])
    );
    assert($composer_news_res['ok'] === true);

    $cisa_news_res = ThreatIntel::fetch_cisa_advisories(
        $tmp_storage,
        '<rss><channel><item><title>' . $sample_cisa_news_title . '</title><link>https://www.cisa.gov/news-events/alerts/2026/12/03/aa26-337b</link><pubDate>Thu, 03 Dec 2026 09:30:00 +0000</pubDate><description>Active exploit warning.</description></item></channel></rss>'
    );
    assert($cisa_news_res['ok'] === true);

    // Verify all 8 tabs render cleanly with zero warnings/notices and zero innerHTML.
    $tab_expectations = [
        'wizard'   => [
            'gs-wiz-run-btn',
            'gs-wiz-waf-mode',
            'gs-code-head',
            'gs-advisor-card',
            'gs-advisor-verdict-badge',
            'gs-advisor-refresh-btn',
            'gs-news-card',
            'gs-news-list',
            'gs-news-refresh-btn',
            'gs-advisor-good-list',
            'gs-advisor-improve-list',
        ],
        'fim'      => ['juslintek-scan-btn', 'juslintek-baseline-btn'],
        'malware'  => [
            'gs-malware-quick-btn',
            'gs-malware-deep-btn',
            'gs-quarantine-body',
            'gs-yara-card',
            'gs-yara-status-badge',
            'gs-daemon-card',
            'gs-daemon-state-badge',
            'gs-daemon-start-btn',
            'gs-daemon-stop-btn',
            'gs-daemon-stop-disable-btn',
            'gs-daemon-enable-auto-btn',
            'gs-daemon-scan-now-btn',
            'gs-daemon-refresh-btn',
            'gs-daemon-save-limits-btn',
            'gs-cve-card',
            'gs-cve-scan-btn',
            'gs-daemon-live-box',
            'gs-daemon-live-phase',
            'gs-daemon-live-file',
            'gs-daemon-live-findings',
            'Pure-PHP Signatures',
        ],
        'requests' => ['gs-requests-body', 'gs-requests-pager', 'Page 1 of 2 (30 total)'],
        'blocks'   => ['gs-requests-body', 'gs-requests-pager', 'Page 1 of 2 (30 total)'],
        'feeds'    => [
            'gs-feeds-update-btn',
            'signature_feed_url',
            'gs-intel-sync-btn',
            'gs-shodan-ip-input',
            'gs-shodan-lookup-btn',
            'gs-kev-list',
            'gs-wpnews-list',
            'gs-darknet-list',
            'gs-feed-sync-public-ips',
            'gs-feed-use-yara-forge',
            'gs-intelowl-url',
        ],
        'server'   => ['juslintek-detections-body', 'juslintek-det-pager', 'juslintek-logs-body', 'gs-code-head', 'Page 1 of 2 (30 total)'],
        'general'  => ['waf_mode', 'auto_ban_enabled', 'verify_wporg_plugins', 'use_yara', 'cve_auto_scan', 'scanner_mode', 'daemon_autostart', 'daemon_cpu_limit_pct', 'daemon_memory_limit_mb', 'daemon_interval_sec', 'daemon_allow_loopback', 'ai_provider', 'ai_endpoint', 'ai_model'],
    ];

    foreach ($tab_expectations as $tab_name => $markers) {
        $_GET['tab'] = $tab_name;
        ob_start();
        Settings::render_page();
        $html = (string) ob_get_clean();

        assert('' !== trim($html), "Tab '{$tab_name}' rendered empty HTML.");
        assert(!str_contains($html, 'innerHTML'), "Tab '{$tab_name}' contains forbidden innerHTML.");

        foreach ($markers as $marker) {
            assert(str_contains($html, $marker), "Tab '{$tab_name}' missing expected marker '{$marker}'.");
        }
    }

    // Confirm pagination next buttons are enabled (not disabled) when 30 rows (> 25 per page) are seeded.
    $_GET['tab'] = 'requests';
    ob_start();
    Settings::render_page();
    $req_html = (string) ob_get_clean();
    assert(str_contains($req_html, '<button type="button" id="gs-req-next" class="button button-small">'), 'Requests pagination next button should be enabled for 30 entries.');

    $_GET['tab'] = 'server';
    ob_start();
    Settings::render_page();
    $srv_html = (string) ob_get_clean();
    assert(str_contains($srv_html, '<button type="button" id="juslintek-det-next" class="button button-small">'), 'Detections pagination next button should be enabled for 30 entries.');

    // Seed a sample CVE vulnerability report and verify MalwareTab renders it cleanly without notices or innerHTML.
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Standalone CLI test fixture/stub.
    file_put_contents(
        $tmp_storage . '/' . VulnerabilityScanner::REPORT_FILE,
        FileIntegrity::simd_encode([
            'wp_version' => '6.7.1',
            'checked'    => ['core' => 1, 'plugins' => 2, 'themes' => 1],
            'counts'     => ['total' => 2, 'critical' => 1, 'high' => 1, 'medium' => 0, 'low' => 0],
            'scanned_at' => '2026-12-03T12:00:00+00:00',
            'duration'   => 0.12,
            'findings'   => [
                [
                    'type'              => 'plugin',
                    'slug'              => 'demo-plugin',
                    'component'         => 'Demo Plugin',
                    'installed_version' => '2.0.5',
                    'name'              => 'Demo Plugin Arbitrary Code Execution',
                    'cve'               => 'CVE-2026-0001',
                    'severity'          => 'critical',
                    'fixed_in'          => '2.1.0',
                    'unfixed'           => false,
                    'cisa_kev'          => true,
                    'link'              => 'https://www.cve.org/CVERecord?id=CVE-2026-0001',
                ],
                [
                    'type'              => 'core',
                    'slug'              => 'wordpress',
                    'component'         => 'WordPress Core',
                    'installed_version' => '6.7.1',
                    'name'              => 'Core Unpatched Test Issue',
                    'cve'               => 'CVE-2026-0002',
                    'severity'          => 'high',
                    'fixed_in'          => '',
                    'unfixed'           => true,
                    'link'              => '',
                ],
            ],
        ])
    );

    $_GET['tab'] = 'malware';
    ob_start();
    Settings::render_page();
    $cve_mw_html = (string) ob_get_clean();
    assert('' !== trim($cve_mw_html));
    assert(!str_contains($cve_mw_html, 'innerHTML'), 'Seeded CVE malware tab contains forbidden innerHTML.');
    assert(str_contains($cve_mw_html, 'CVE-2026-0001'));
    assert(str_contains($cve_mw_html, 'CISA KEV'));
    assert(str_contains($cve_mw_html, 'Demo Plugin'));
    assert(str_contains($cve_mw_html, '2.1.0'));
    assert(str_contains($cve_mw_html, 'CVE-2026-0002'));
    assert(str_contains($cve_mw_html, 'Unpatched'));

    // Test Settings::sanitize() preserves feed and wizard keys when saving General settings.
    $GLOBALS['juslintek_test_options'][Settings::OPTION] = [
        'signature_feed_url'   => 'https://feeds.example/sigs.json',
        'signature_feed_token' => 'secret123',
        'ip_feed_url'          => 'https://feeds.example/ips.txt',
        'wizard_completed_at'  => '2026-11-23T00:00:00+00:00',
    ];

    $sanitized = Settings::sanitize([
        'waf_mode'          => 'block',
        'block_xmlrpc'      => '1',
        'headers_enabled'   => '1',
        'login_protection'  => '1',
        'integrity_enabled' => '1',
    ]);

    assert($sanitized['waf_mode'] === 'block', 'waf_mode should update to block.');
    assert($sanitized['waf_enabled'] === 1, 'waf_enabled should sync to 1 for block mode.');
    assert($sanitized['signature_feed_url'] === 'https://feeds.example/sigs.json', 'signature_feed_url must be preserved.');
    assert($sanitized['signature_feed_token'] === 'secret123', 'signature_feed_token must be preserved.');
    assert($sanitized['ip_feed_url'] === 'https://feeds.example/ips.txt', 'ip_feed_url must be preserved.');
    assert($sanitized['wizard_completed_at'] === '2026-11-23T00:00:00+00:00', 'wizard_completed_at must be preserved.');

    // Also verify explicit _general_form submission preserves feed + wizard keys while toggling unchecked general checkboxes to 0.
    $sanitized_general = Settings::sanitize([
        '_general_form'     => '1',
        'waf_mode'          => 'monitor',
        'block_xmlrpc'      => '1',
        'headers_enabled'   => '1',
        'login_protection'  => '1',
        'integrity_enabled' => '1',
    ]);

    assert($sanitized_general['waf_mode'] === 'monitor');
    assert($sanitized_general['waf_enabled'] === 0);
    assert($sanitized_general['auto_ban_enabled'] === 0);
    assert($sanitized_general['verify_wporg_plugins'] === 0);
    assert($sanitized_general['use_yara'] === 0);
    assert($sanitized_general['cve_auto_scan'] === 0);
    assert($sanitized_general['signature_feed_url'] === 'https://feeds.example/sigs.json');
    assert($sanitized_general['signature_feed_token'] === 'secret123');
    assert($sanitized_general['ip_feed_url'] === 'https://feeds.example/ips.txt');
    assert($sanitized_general['wizard_completed_at'] === '2026-11-23T00:00:00+00:00');

    // Verify _general_form enables verify_wporg_plugins, use_yara, and cve_auto_scan when checked.
    $sanitized_general_on = Settings::sanitize([
        '_general_form'          => '1',
        'waf_mode'               => 'block',
        'verify_wporg_plugins'   => '1',
        'use_yara'               => '1',
        'cve_auto_scan'          => '1',
        'scanner_mode'           => 'process',
        'daemon_autostart'       => '1',
        'daemon_allow_loopback'  => '1',
        'daemon_cpu_limit_pct'   => '99',
        'daemon_memory_limit_mb' => '10',
        'daemon_interval_sec'    => '5',
    ]);
    assert($sanitized_general_on['verify_wporg_plugins'] === 1);
    assert($sanitized_general_on['use_yara'] === 1);
    assert($sanitized_general_on['cve_auto_scan'] === 1);
    assert($sanitized_general_on['scanner_mode'] === 'process');
    assert($sanitized_general_on['daemon_autostart'] === 1);
    assert($sanitized_general_on['daemon_allow_loopback'] === 1);
    assert($sanitized_general_on['daemon_cpu_limit_pct'] === 80);
    assert($sanitized_general_on['daemon_memory_limit_mb'] === 32);
    assert($sanitized_general_on['daemon_interval_sec'] === 60);

    // Verify disabling daemon_autostart from 1 -> 0 writes STOP_FILE cleanly.
    $GLOBALS['juslintek_test_options'][Settings::OPTION]['daemon_autostart'] = 1;
    $stop_file = $tmp_storage . '/' . \Juslintek\Security\ScannerDaemon::STOP_FILE;
    if (file_exists($stop_file)) {
        unlink($stop_file); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Standalone CLI test fixture/stub.
    }
    $sanitized_disable_auto = Settings::sanitize([
        '_general_form' => '1',
        'scanner_mode'  => 'cron',
    ]);
    assert($sanitized_disable_auto['daemon_autostart'] === 0);
    assert(file_exists($stop_file), 'Disabling daemon_autostart should write daemon-stop signal file.');

    // Verify IntelOwl HTTPS enforcement and feed toggles in Settings::sanitize().
    $sanitized_intel_bad = Settings::sanitize([
        '_feeds_form'          => '1',
        'intelowl_url'         => 'http://intelowl.example',
        'sync_public_ip_feeds' => '0',
        'use_yara_forge'       => '0',
    ]);
    assert($sanitized_intel_bad['intelowl_url'] === '', 'Insecure http:// intelowl_url must be rejected.');
    assert($sanitized_intel_bad['sync_public_ip_feeds'] === 0);
    assert($sanitized_intel_bad['use_yara_forge'] === 0);

    $sanitized_intel_ok = Settings::sanitize([
        '_feeds_form'          => '1',
        'intelowl_url'         => 'https://intelowl.example/api',
        'sync_public_ip_feeds' => '1',
        'use_yara_forge'       => '1',
    ]);
    assert($sanitized_intel_ok['intelowl_url'] === 'https://intelowl.example/api');
    assert($sanitized_intel_ok['sync_public_ip_feeds'] === 1);
    assert($sanitized_intel_ok['use_yara_forge'] === 1);

    // Verify DashboardWidget registration and rendering with seeded news stream.
    DashboardWidget::register();
    assert(isset($GLOBALS['juslintek_test_widgets']['juslintek_security_dashboard_widget']), 'DashboardWidget::register() must register juslintek_security_dashboard_widget.');

    ob_start();
    DashboardWidget::render();
    $dw_html = (string) ob_get_clean();
    assert('' !== trim($dw_html), 'DashboardWidget::render() returned empty HTML.');
    assert(!str_contains($dw_html, 'innerHTML'), 'DashboardWidget::render() contains forbidden innerHTML.');
    assert(str_contains($dw_html, 'gs-dashboard-widget'));
    assert(str_contains($dw_html, 'gs-dw-news-item'));
    assert(str_contains($dw_html, $sample_wp_news_title));
    assert(str_contains($dw_html, $sample_cisa_news_title));

    // Verify Settings::sanitize() AI endpoint validation rules.
    $sanitized_ai_bad = Settings::sanitize([
        '_general_form' => '1',
        'ai_provider'   => 'openai',
        'ai_endpoint'   => 'http://insecure.example/v1',
    ]);
    assert($sanitized_ai_bad['ai_provider'] === 'openai');
    assert($sanitized_ai_bad['ai_endpoint'] === '', 'Non-HTTPS OpenAI endpoint must be rejected.');

    $sanitized_ai_ollama = Settings::sanitize([
        '_general_form' => '1',
        'ai_provider'   => 'ollama',
        'ai_endpoint'   => 'http://localhost:11434',
        'ai_model'      => 'llama3.2',
    ]);
    assert($sanitized_ai_ollama['ai_provider'] === 'ollama');
    assert($sanitized_ai_ollama['ai_endpoint'] === 'http://localhost:11434');
    assert($sanitized_ai_ollama['ai_model'] === 'llama3.2');

    $sanitized_ai_openai = Settings::sanitize([
        '_general_form' => '1',
        'ai_provider'   => 'openai',
        'ai_endpoint'   => 'https://api.example/v1',
        'ai_model'      => 'gpt-4o-mini',
    ]);
    assert($sanitized_ai_openai['ai_provider'] === 'openai');
    assert($sanitized_ai_openai['ai_endpoint'] === 'https://api.example/v1');
    assert($sanitized_ai_openai['ai_model'] === 'gpt-4o-mini');

    echo "ALL CHECKS PASSED (admin render 8 tabs + pagination + Settings::sanitize)\n";
} finally {
    restore_error_handler();
    rm_rf($tmp_root);
}
