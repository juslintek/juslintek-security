<?php
/**
 * Uninstall juslintek-security.
 *
 * Removes all plugin data: options, transients, user meta, and scheduled events.
 *
 * @package Juslintek\Security
 */

defined('ABSPATH') || exit;
defined('WP_UNINSTALL_PLUGIN') || exit;

( static function () {
    global $wpdb;

    $like_prefixes = [
        'juslintek_security_',
        'gratis_security_',
        '_transient_juslintek_fim_alert',
        '_transient_timeout_juslintek_fim_alert',
        '_transient_gratis_fim_alert',
        '_transient_timeout_gratis_fim_alert',
        '_transient_juslintek_daemon_ping_lock',
        '_transient_timeout_juslintek_daemon_ping_lock',
        '_transient_gratis_daemon_ping_lock',
        '_transient_timeout_gratis_daemon_ping_lock',
        '_transient_juslintek_sec_login_',
        '_transient_timeout_juslintek_sec_login_',
        '_transient_gratis_sec_login_',
        '_transient_timeout_gratis_sec_login_',
        '_transient_juslintek_2fa_login_',
        '_transient_timeout_juslintek_2fa_login_',
        '_transient_gratis_2fa_login_',
        '_transient_timeout_gratis_2fa_login_',
    ];

    foreach ($like_prefixes as $prefix) {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query(
            $wpdb->prepare(
                "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s ESCAPE '!'",
                str_replace(['!', '%', '_'], ['!!', '!%', '!_'], $prefix) . '%'
            )
        );
    }

    $user_meta_keys = [
        '_juslintek_2fa_secret',
        '_juslintek_2fa_pending_secret',
        '_gratis_2fa_secret',
        '_gratis_2fa_pending_secret',
    ];

    foreach ($user_meta_keys as $meta_key) {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.SlowDBQuery.slow_db_query_meta_key
        $wpdb->delete($wpdb->usermeta, ['meta_key' => $meta_key], ['%s']);
    }

    $cron_hooks = [
        'juslintek_security_fim_cron_scan',
        'juslintek_security_fim_trail_cron',
        'juslintek_security_malware_cron_scan',
        'juslintek_security_signature_update_cron',
        'juslintek_security_daemon_watchdog',
        'gratis_security_fim_cron_scan',
        'gratis_security_fim_trail_cron',
        'gratis_security_malware_cron_scan',
        'gratis_security_signature_update_cron',
        'gratis_security_daemon_watchdog',
    ];

    foreach ($cron_hooks as $hook) {
        wp_clear_scheduled_hook($hook);
    }
} )();
