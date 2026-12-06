<?php
/**
 * Plugin Name: Juslintek Security
 * Plugin URI: https://github.com/juslintek/juslintek-security
 * Description: Web application firewall, login rate limiting, security headers, file-integrity monitoring, malware scanning, and TOTP 2FA.
 * Version: 2.0.0
 * Requires at least: 6.4
 * Requires PHP: 8.1
 * Author: Linas Jusys
 * Author URI: https://github.com/juslintek
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: juslintek-security
 *
 * @package Juslintek\Security
 */

defined('ABSPATH') || exit;

define('JUSLINTEK_SECURITY_VERSION', '2.0.0');
define('JUSLINTEK_SECURITY_FILE', __FILE__);
define('JUSLINTEK_SECURITY_DIR', plugin_dir_path(__FILE__));
define('JUSLINTEK_SECURITY_URL', plugin_dir_url(__FILE__));

require_once __DIR__ . '/autoload.php';

// Firewall runs as early as possible.
add_action('init', [\Juslintek\Security\WAF::class, 'check'], -9999);

// 404 probe and scanner flood detection.
add_action('template_redirect', [\Juslintek\Security\RequestGuard::class, 'track_404']);

// Security response headers on the front end.
add_action('send_headers', [\Juslintek\Security\Headers::class, 'send'], 100);

// Admin settings page under the Settings menu.
add_action('admin_menu', [\Juslintek\Security\Settings::class, 'register_menu']);
add_action('admin_init', [\Juslintek\Security\Settings::class, 'register_settings']);
add_action('admin_enqueue_scripts', [\Juslintek\Security\Settings::class, 'enqueue_admin_assets']);
add_action('wp_dashboard_setup', [\Juslintek\Security\Admin\DashboardWidget::class, 'register']);
add_action('init', [\Juslintek\Security\Settings::class, 'register_ajax']);
add_action('rest_api_init', [\Juslintek\Security\Settings::class, 'register_rest']);

// File Integrity Monitoring, Malware Scanning & Signature Feed cron schedules.
// phpcs:ignore WordPress.WP.CronInterval.CronSchedulesInterval -- Real-time FIM event log tailing runs every 5 minutes.
add_filter('cron_schedules', static function (array $schedules): array {
    $schedules['juslintek_security_five_minutes'] = [
        'interval' => 300,
        'display'  => did_action('init') ? __('Every 5 Minutes', 'juslintek-security') : 'Every 5 Minutes',
    ];
    return $schedules;
});

add_action(\Juslintek\Security\FileIntegrity::CRON_HOOK, [\Juslintek\Security\FileIntegrity::class, 'cron_scan']);
add_action(\Juslintek\Security\EventMonitor::CRON_HOOK, [\Juslintek\Security\EventMonitor::class, 'trail']);
add_action(\Juslintek\Security\MalwareScanner::CRON_HOOK, [\Juslintek\Security\MalwareScanner::class, 'cron_scan']);
add_action(\Juslintek\Security\SignatureFeed::CRON_HOOK, [\Juslintek\Security\SignatureFeed::class, 'update']);
add_action(\Juslintek\Security\SignatureFeed::CRON_HOOK, [\Juslintek\Security\ThreatIntel::class, 'refresh_all'], 20);
add_action(\Juslintek\Security\ScannerDaemon::CRON_HOOK, [\Juslintek\Security\ScannerDaemon::class, 'cron_watchdog']);

add_action('init', static function (): void {
    if (
        \Juslintek\Security\Settings::get_bool('integrity_enabled', true)
        && !wp_next_scheduled(\Juslintek\Security\EventMonitor::CRON_HOOK)
    ) {
        wp_schedule_event(time() + 300, 'juslintek_security_five_minutes', \Juslintek\Security\EventMonitor::CRON_HOOK);
    }

    if (
        \Juslintek\Security\Settings::get_bool('malware_auto_scan', true)
        && !wp_next_scheduled(\Juslintek\Security\MalwareScanner::CRON_HOOK)
    ) {
        wp_schedule_event(time() + 600, 'daily', \Juslintek\Security\MalwareScanner::CRON_HOOK);
    }

    if (
        \Juslintek\Security\Settings::get_bool('signature_auto_update', true)
        && !wp_next_scheduled(\Juslintek\Security\SignatureFeed::CRON_HOOK)
    ) {
        wp_schedule_event(time() + 180, 'daily', \Juslintek\Security\SignatureFeed::CRON_HOOK);
    }

    if (\Juslintek\Security\Settings::get_bool('daemon_autostart', false)) {
        if (!wp_next_scheduled(\Juslintek\Security\ScannerDaemon::CRON_HOOK)) {
            wp_schedule_event(time() + 60, 'juslintek_security_five_minutes', \Juslintek\Security\ScannerDaemon::CRON_HOOK);
        }
    } elseif (wp_next_scheduled(\Juslintek\Security\ScannerDaemon::CRON_HOOK)) {
        wp_clear_scheduled_hook(\Juslintek\Security\ScannerDaemon::CRON_HOOK);
    }
});

add_action('admin_init', static function (): void {
    if (is_admin() && \Juslintek\Security\Settings::get_bool('daemon_autostart', false)) {
        if (false === get_transient('juslintek_daemon_ping_lock')) {
            set_transient('juslintek_daemon_ping_lock', 1, 60);
            \Juslintek\Security\ScannerDaemon::ensure_running();
        }
    }
});

add_action('plugins_loaded', function () {
    \Juslintek\Security\LoginProtection::init();
    \Juslintek\Security\TwoFactor::init();

    if (defined('WP_CLI') && WP_CLI) {
        \WP_CLI::add_command('juslintek-security', \Juslintek\Security\CLI\SecurityCommand::class);
    }
});
