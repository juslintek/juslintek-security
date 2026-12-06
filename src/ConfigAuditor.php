<?php declare(strict_types=1);

namespace Juslintek\Security;

defined('ABSPATH') || exit;

/**
 * Pure-PHP php.ini, WordPress configuration, and webroot exposure auditor
 * with personalized remediation guidance and secret-free AI prompt context.
 */
final class ConfigAuditor {

    /**
     * Sensitive files that must never be exposed in a public webroot.
     *
     * @var list<string>
     */
    private const EXPOSED_FILENAMES = [
        '.env',
        '.git/HEAD',
        'phpinfo.php',
        'info.php',
        'wp-config.php.bak',
        'wp-config.bak',
        'wp-config.php~',
        'dump.sql',
        'backup.sql',
    ];

    /**
     * Run all configuration and exposure checks and return a personalized report.
     *
     * @return array<string,mixed>
     */
    public static function run(?string $project_root = null, ?string $storage_dir = null): array {
        $explicit_root = (null !== $project_root && '' !== $project_root);
        $root          = self::resolve_project_root($project_root);
        $storage       = self::resolve_storage_dir($storage_dir);

        $malware_report = MalwareScanner::get_last_report($storage);
        $cve_report     = VulnerabilityScanner::get_last_report($storage);
        $daemon_status  = ScannerDaemon::get_status($storage);
        $intel_status   = ThreatIntel::get_status($storage);

        $checks = [
            // php_ini checks (10).
            self::check_php_version(),
            self::check_expose_php(),
            self::check_display_errors(),
            self::check_log_errors(),
            self::check_allow_url_include(),
            self::check_allow_url_fopen(),
            self::check_disable_functions($daemon_status),
            self::check_session_cookies(),
            self::check_open_basedir(),
            self::check_opcache_and_limits(),
            // wordpress_config checks (5).
            self::check_file_editor(),
            self::check_force_ssl(),
            self::check_wp_debug_exposure(),
            self::check_wp_auto_updates(),
            self::check_wp_config_permissions($root),
            // server_exposure checks (5).
            self::check_exposed_debug_log($root, $explicit_root),
            self::check_exposed_dotfiles_backups($root, $explicit_root),
            self::check_uploads_php_hardening($root, $explicit_root),
            self::check_process_privilege(),
            self::check_tls_proxy_headers(),
        ];

        $good              = [];
        $needs_improvement = [];
        $warn_count        = 0;
        $fail_count        = 0;

        foreach ($checks as $check) {
            if ('good' === $check['status']) {
                $good[] = [
                    'id'       => $check['id'],
                    'category' => $check['category'],
                    'label'    => $check['label'],
                    'current'  => $check['current'],
                    'detail'   => $check['detail'],
                ];
                continue;
            }

            $severity = 'fail' === $check['status'] ? 'fail' : 'warn';
            if ('fail' === $severity) {
                ++$fail_count;
            } else {
                ++$warn_count;
            }

            $needs_improvement[] = [
                'id'             => $check['id'],
                'category'       => $check['category'],
                'severity'       => $severity,
                'label'          => $check['label'],
                'current'        => $check['current'],
                'detail'         => $check['detail'],
                'recommendation' => $check['recommendation'],
                'snippet'        => $check['snippet'],
            ];
        }

        usort(
            $needs_improvement,
            static function (array $a, array $b): int {
                $rank_a = 'fail' === $a['severity'] ? 0 : 1;
                $rank_b = 'fail' === $b['severity'] ? 0 : 1;
                return $rank_a <=> $rank_b;
            }
        );

        $counts = [
            'good'  => count($good),
            'warn'  => $warn_count,
            'fail'  => $fail_count,
            'total' => count($good) + $warn_count + $fail_count,
        ];

        $site_status = self::summarize_site_status($malware_report, $cve_report, $daemon_status, $intel_status);
        $assessment  = self::build_assessment($counts, $needs_improvement, $site_status);

        return [
            'verdict'           => $assessment['verdict'],
            'headline'          => $assessment['headline'],
            'summary'           => $assessment['summary'],
            'good'              => $good,
            'needs_improvement' => $needs_improvement,
            'counts'            => $counts,
            'server_meta'       => self::collect_server_meta(),
            'site_status'       => $site_status,
            'checked_at'        => gmdate('c'),
        ];
    }

    /**
     * Build a compact, secret-free prompt context for an optional local/BYO AI advisor.
     *
     * @param array<string,mixed> $audit_report Output from ConfigAuditor::run().
     */
    public static function build_safe_ai_prompt_context(array $audit_report): string {
        $counts      = is_array($audit_report['counts'] ?? null) ? $audit_report['counts'] : [];
        $server_meta = is_array($audit_report['server_meta'] ?? null) ? $audit_report['server_meta'] : [];
        $site_status = is_array($audit_report['site_status'] ?? null) ? $audit_report['site_status'] : [];
        $malware     = is_array($site_status['malware'] ?? null) ? $site_status['malware'] : [];
        $cve         = is_array($site_status['cve'] ?? null) ? $site_status['cve'] : [];

        $items = [];
        foreach ((array) ($audit_report['needs_improvement'] ?? []) as $item) {
            if (!is_array($item)) {
                continue;
            }
            $items[] = [
                'id'             => (string) ($item['id'] ?? ''),
                'category'       => (string) ($item['category'] ?? ''),
                'severity'       => (string) ($item['severity'] ?? ''),
                'label'          => (string) ($item['label'] ?? ''),
                'recommendation' => (string) ($item['recommendation'] ?? ''),
            ];
        }

        $safe_payload = [
            'verdict'           => (string) ($audit_report['verdict'] ?? 'unknown'),
            'counts'            => [
                'good'  => (int) ($counts['good'] ?? 0),
                'warn'  => (int) ($counts['warn'] ?? 0),
                'fail'  => (int) ($counts['fail'] ?? 0),
                'total' => (int) ($counts['total'] ?? 0),
            ],
            'server_meta'       => [
                'php_version'         => (string) ($server_meta['php_version'] ?? PHP_VERSION),
                'sapi'                => (string) ($server_meta['sapi'] ?? PHP_SAPI),
                'os'                  => (string) ($server_meta['os'] ?? PHP_OS_FAMILY),
                'memory_limit'        => (string) ($server_meta['memory_limit'] ?? ''),
                'max_execution_time'  => (string) ($server_meta['max_execution_time'] ?? ''),
                'upload_max_filesize' => (string) ($server_meta['upload_max_filesize'] ?? ''),
                'post_max_size'       => (string) ($server_meta['post_max_size'] ?? ''),
                'opcache_enabled'     => (bool) ($server_meta['opcache_enabled'] ?? false),
            ],
            'active_cves'       => [
                'total'       => (int) ($cve['total'] ?? 0),
                'critical'    => (int) ($cve['critical'] ?? 0),
                'high'        => (int) ($cve['high'] ?? 0),
                'kev_matches' => (int) ($cve['kev_matches'] ?? 0),
            ],
            'malware_findings'  => [
                'total'    => (int) ($malware['total'] ?? 0),
                'critical' => (int) ($malware['critical'] ?? 0),
                'high'     => (int) ($malware['high'] ?? 0),
            ],
            'risky_ports_count' => (int) ($site_status['risky_ports_count'] ?? 0),
            'darknet_hits'      => (int) ($site_status['darknet_hits_count'] ?? 0),
            'needs_improvement' => $items,
        ];

        $flags = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES;
        $json  = function_exists('wp_json_encode')
            ? (string) wp_json_encode($safe_payload, $flags)
            : (string) json_encode($safe_payload, $flags); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- Standalone CLI fallback when wp_json_encode is unavailable.

        return implode(
            "\n",
            [
                sprintf(
                    'Juslintek Security Config Audit (verdict=%s, good=%d, warn=%d, fail=%d, active_cves=%d, malware_findings=%d):',
                    $safe_payload['verdict'],
                    $safe_payload['counts']['good'],
                    $safe_payload['counts']['warn'],
                    $safe_payload['counts']['fail'],
                    $safe_payload['active_cves']['total'],
                    $safe_payload['malware_findings']['total']
                ),
                $json,
            ]
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_php_version(): array {
        $ver = PHP_VERSION;
        if (version_compare($ver, '8.2.0', '>=')) {
            return self::check_result(
                'php_version',
                'php_ini',
                'good',
                'PHP Runtime Version',
                $ver,
                "PHP {$ver} is actively supported."
            );
        }

        if (version_compare($ver, '8.1.0', '>=')) {
            return self::check_result(
                'php_version',
                'php_ini',
                'warn',
                'PHP Runtime Version',
                $ver,
                "PHP {$ver} is on security-only support; upgrading to PHP 8.2+ is recommended.",
                'Upgrade the PHP runtime to 8.2 or newer via your hosting control panel or package manager.'
            );
        }

        return self::check_result(
            'php_version',
            'php_ini',
            'fail',
            'PHP Runtime Version',
            $ver,
            "PHP {$ver} has reached end-of-life and no longer receives security patches.",
            'Upgrade PHP to 8.2 or newer immediately.'
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_expose_php(): array {
        $exposed = self::ini_bool('expose_php');
        if (!$exposed) {
            return self::check_result(
                'expose_php',
                'php_ini',
                'good',
                'PHP Version Header Hidden (expose_php)',
                'Off',
                'expose_php is disabled so PHP does not advertise its version in X-Powered-By.'
            );
        }

        return self::check_result(
            'expose_php',
            'php_ini',
            'warn',
            'PHP Version Header Hidden (expose_php)',
            'On',
            'expose_php is enabled, emitting the PHP version in the X-Powered-By response header.',
            'Disable expose_php in php.ini to avoid broadcasting the exact PHP version.',
            'expose_php = Off'
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_display_errors(): array {
        $on = self::ini_bool('display_errors');
        if (!$on) {
            return self::check_result(
                'display_errors',
                'php_ini',
                'good',
                'PHP Error Display Disabled (display_errors)',
                'Off',
                'display_errors is Off so runtime errors are not printed to visitors.'
            );
        }

        $is_local = self::is_local_environment();
        return self::check_result(
            'display_errors',
            'php_ini',
            $is_local ? 'warn' : 'fail',
            'PHP Error Display Disabled (display_errors)',
            'On',
            'display_errors is On, which can leak filesystem paths, SQL fragments, and stack traces.',
            'Turn display_errors Off in php.ini and send errors to a private log instead.',
            'display_errors = Off'
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_log_errors(): array {
        $on = self::ini_bool('log_errors');
        if ($on) {
            return self::check_result(
                'log_errors',
                'php_ini',
                'good',
                'PHP Error Logging Enabled (log_errors)',
                'On',
                'log_errors is On so PHP errors are recorded server-side instead of lost or exposed.'
            );
        }

        return self::check_result(
            'log_errors',
            'php_ini',
            'warn',
            'PHP Error Logging Enabled (log_errors)',
            'Off',
            'log_errors is Off; server-side PHP errors and attack probes will not be logged.',
            'Enable log_errors and point error_log to a private log file outside the webroot.',
            "log_errors = On\nerror_log = /var/log/php/error.log"
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_allow_url_include(): array {
        $on = self::ini_bool('allow_url_include');
        if (!$on) {
            return self::check_result(
                'allow_url_include',
                'php_ini',
                'good',
                'Remote File Inclusion Disabled (allow_url_include)',
                'Off',
                'allow_url_include is Off, preventing include()/require() from loading remote URLs.'
            );
        }

        return self::check_result(
            'allow_url_include',
            'php_ini',
            'fail',
            'Remote File Inclusion Disabled (allow_url_include)',
            'On',
            'allow_url_include is On, creating a critical Remote File Inclusion (RFI) attack vector.',
            'Disable allow_url_include in php.ini immediately.',
            'allow_url_include = Off'
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_allow_url_fopen(): array {
        $on = self::ini_bool('allow_url_fopen');
        if (!$on) {
            return self::check_result(
                'allow_url_fopen',
                'php_ini',
                'good',
                'URL Stream Wrappers Restricted (allow_url_fopen)',
                'Off',
                'allow_url_fopen is Off, reducing SSRF and remote file-fetch exposure.'
            );
        }

        return self::check_result(
            'allow_url_fopen',
            'php_ini',
            'warn',
            'URL Stream Wrappers Restricted (allow_url_fopen)',
            'On',
            'allow_url_fopen is On. WordPress HTTP API uses cURL/streams, so disabling allow_url_fopen reduces SSRF/RFI risk unless a plugin explicitly requires URL wrappers.',
            'Set allow_url_fopen = Off in php.ini if no plugin depends on fopen() against remote URLs.',
            'allow_url_fopen = Off'
        );
    }

    /**
     * @param array<string,mixed> $daemon_status
     * @return array<string,mixed>
     */
    private static function check_disable_functions(array $daemon_status): array {
        $raw      = (string) ini_get('disable_functions');
        $disabled = array_filter(
            array_map(static fn(string $func_name): string => strtolower(trim($func_name)), explode(',', $raw)),
            static fn(string $func_name): bool => '' !== $func_name
        );
        $dangerous = ['exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen'];
        $open      = array_values(array_diff($dangerous, $disabled));

        $sapi_note = 'cli' === PHP_SAPI ? ' (evaluated under CLI SAPI; verify web FPM php.ini)' : '';

        if ([] === $open) {
            return self::check_result(
                'disable_functions',
                'php_ini',
                'good',
                'Dangerous Execution Functions Restricted',
                'all 6 blocked',
                'Strict shared isolation: exec, shell_exec, system, passthru, proc_open, and popen are disabled.' . $sapi_note
            );
        }

        if (['proc_open'] === $open) {
            $daemon_note = !empty($daemon_status['running'])
                ? 'Active background scanner is running; keeping only proc_open enabled is narrower than exposing all shell helpers.'
                : 'Only proc_open is enabled; shell helpers exec, shell_exec, system, passthru, and popen are blocked.';
            return self::check_result(
                'disable_functions',
                'php_ini',
                'good',
                'Dangerous Execution Functions Restricted',
                'only proc_open enabled',
                $daemon_note . $sapi_note
            );
        }

        return self::check_result(
            'disable_functions',
            'php_ini',
            'warn',
            'Dangerous Execution Functions Restricted',
            'open: ' . implode(', ', $open),
            'Shell execution functions are enabled (' . implode(', ', $open) . ').' . $sapi_note,
            'Disable exec, shell_exec, system, passthru, proc_open, and popen in FPM php.ini.',
            'disable_functions = exec,shell_exec,system,passthru,popen'
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_session_cookies(): array {
        $httponly    = self::ini_bool('session.cookie_httponly');
        $strict_mode = self::ini_bool('session.use_strict_mode');
        $ssl         = self::is_https_request();
        $secure      = self::ini_bool('session.cookie_secure');

        $missing = [];
        if (!$httponly) {
            $missing[] = 'session.cookie_httponly = 1';
        }
        if (!$strict_mode) {
            $missing[] = 'session.use_strict_mode = 1';
        }
        if ($ssl && !$secure) {
            $missing[] = 'session.cookie_secure = 1';
        }

        $current = sprintf(
            'httponly=%s, strict_mode=%s, secure=%s',
            $httponly ? '1' : '0',
            $strict_mode ? '1' : '0',
            $secure ? '1' : '0'
        );

        if ([] === $missing) {
            return self::check_result(
                'session_cookies',
                'php_ini',
                'good',
                'PHP Session Cookie Hardening',
                $current,
                'PHP session cookies enforce HttpOnly and strict mode' . ($ssl ? ' with Secure flag over HTTPS.' : '.')
            );
        }

        return self::check_result(
            'session_cookies',
            'php_ini',
            'warn',
            'PHP Session Cookie Hardening',
            $current,
            'Session cookie hardening flags are incomplete (' . implode(', ', $missing) . ').',
            'Enable HttpOnly, strict session ID mode, and Secure cookies on HTTPS sites.',
            implode("\n", $missing)
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_open_basedir(): array {
        $val = trim((string) ini_get('open_basedir'));
        if ('' !== $val) {
            return self::check_result(
                'open_basedir',
                'php_ini',
                'good',
                'Filesystem Isolation (open_basedir)',
                'configured',
                'open_basedir restricts PHP file operations to configured directory boundaries.'
            );
        }

        return self::check_result(
            'open_basedir',
            'php_ini',
            'warn',
            'Filesystem Isolation (open_basedir)',
            'unrestricted',
            'open_basedir is empty; PHP is not constrained by open_basedir (acceptable on dedicated containers/SELinux, risky on shared multi-tenant hosts).',
            'Configure open_basedir in your PHP-FPM pool on shared hosts to confine PHP to the site root and temp directory.',
            'php_admin_value[open_basedir] = /var/www/site:/tmp'
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_opcache_and_limits(): array {
        $upload_raw = trim((string) ini_get('upload_max_filesize'));
        $post_raw   = trim((string) ini_get('post_max_size'));
        $memory_raw = trim((string) ini_get('memory_limit'));
        $exec_time  = trim((string) ini_get('max_execution_time'));
        $opcache    = self::ini_bool('opcache.enable');

        $upload_bytes = self::parse_ini_bytes($upload_raw);
        $post_bytes   = self::parse_ini_bytes($post_raw);
        $warn_limit   = 512 * 1024 * 1024;
        $good_limit   = 256 * 1024 * 1024;

        $issues = [];
        if (!$opcache) {
            $issues[] = 'OPcache is disabled';
        }
        if ($upload_bytes >= $warn_limit || ($upload_bytes > $good_limit && $upload_bytes > 0)) {
            $issues[] = "upload_max_filesize ({$upload_raw}) is high (> 256M)";
        }
        if ($post_bytes >= $warn_limit || ($post_bytes > $good_limit && $post_bytes > 0)) {
            $issues[] = "post_max_size ({$post_raw}) is high (> 256M)";
        }

        $current = sprintf(
            'opcache=%s, upload=%s, post=%s, memory=%s, max_exec=%ss',
            $opcache ? 'on' : 'off',
            '' !== $upload_raw ? $upload_raw : 'default',
            '' !== $post_raw ? $post_raw : 'default',
            '' !== $memory_raw ? $memory_raw : 'default',
            '' !== $exec_time ? $exec_time : 'default'
        );

        if ([] === $issues) {
            return self::check_result(
                'opcache_and_limits',
                'php_ini',
                'good',
                'OPcache & Request Resource Limits',
                $current,
                'OPcache is active and upload/post limits are within safe bounds (<= 256M).'
            );
        }

        return self::check_result(
            'opcache_and_limits',
            'php_ini',
            'warn',
            'OPcache & Request Resource Limits',
            $current,
            implode('; ', $issues) . '.',
            'Enable OPcache and cap upload_max_filesize/post_max_size to 64M-256M unless large uploads are required.',
            "opcache.enable = 1\nupload_max_filesize = 64M\npost_max_size = 64M"
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_file_editor(): array {
        $mods = defined('DISALLOW_FILE_MODS') && (bool) DISALLOW_FILE_MODS;
        $edit = defined('DISALLOW_FILE_EDIT') && (bool) DISALLOW_FILE_EDIT;

        if ($mods || $edit) {
            $which = $mods ? 'DISALLOW_FILE_MODS' : 'DISALLOW_FILE_EDIT';
            return self::check_result(
                'file_editor',
                'wordpress_config',
                'good',
                'WordPress Theme/Plugin File Editor Disabled',
                $which . '=true',
                "{$which} is enabled, blocking in-dashboard PHP file editing."
            );
        }

        return self::check_result(
            'file_editor',
            'wordpress_config',
            'warn',
            'WordPress Theme/Plugin File Editor Disabled',
            'allowed',
            'The built-in WordPress theme and plugin editor is enabled, allowing PHP edits from wp-admin if an admin session is compromised.',
            "Add define('DISALLOW_FILE_EDIT', true); to wp-config.php.",
            "define('DISALLOW_FILE_EDIT', true);"
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_force_ssl(): array {
        $force_ssl = defined('FORCE_SSL_ADMIN') && (bool) FORCE_SSL_ADMIN;
        $https     = self::is_https_request();
        $is_cli    = 'cli' === PHP_SAPI;

        if ($force_ssl && ($https || $is_cli)) {
            return self::check_result(
                'force_ssl',
                'wordpress_config',
                'good',
                'HTTPS Enforced for WordPress Admin (FORCE_SSL_ADMIN)',
                'enforced',
                'FORCE_SSL_ADMIN is enabled so admin logins and sessions require HTTPS.'
            );
        }

        if ($https) {
            return self::check_result(
                'force_ssl',
                'wordpress_config',
                'warn',
                'HTTPS Enforced for WordPress Admin (FORCE_SSL_ADMIN)',
                'HTTPS active, constant missing',
                'This request uses HTTPS, but FORCE_SSL_ADMIN is not explicitly enabled in wp-config.php.',
                "Define define('FORCE_SSL_ADMIN', true); in wp-config.php to prevent HTTP admin downgrades.",
                "define('FORCE_SSL_ADMIN', true);"
            );
        }

        $severity = $is_cli ? 'warn' : 'fail';
        return self::check_result(
            'force_ssl',
            'wordpress_config',
            $severity,
            'HTTPS Enforced for WordPress Admin (FORCE_SSL_ADMIN)',
            $is_cli ? 'not configured (CLI)' : 'HTTP without FORCE_SSL_ADMIN',
            $is_cli
                ? 'FORCE_SSL_ADMIN is not defined in wp-config.php.'
                : 'Admin traffic is not protected by HTTPS or FORCE_SSL_ADMIN, risking credential interception.',
            "Enable HTTPS and define define('FORCE_SSL_ADMIN', true); in wp-config.php.",
            "define('FORCE_SSL_ADMIN', true);"
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_wp_debug_exposure(): array {
        $wp_debug         = defined('WP_DEBUG') && (bool) WP_DEBUG;
        $wp_debug_display = defined('WP_DEBUG_DISPLAY') ? (bool) WP_DEBUG_DISPLAY : $wp_debug;
        $script_debug     = defined('SCRIPT_DEBUG') && (bool) SCRIPT_DEBUG;

        if (!$wp_debug_display && !$script_debug) {
            return self::check_result(
                'wp_debug_exposure',
                'wordpress_config',
                'good',
                'WordPress Debug Output Suppressed',
                'WP_DEBUG_DISPLAY=false, SCRIPT_DEBUG=false',
                'WP_DEBUG_DISPLAY and SCRIPT_DEBUG are off.'
            );
        }

        $is_local = self::is_local_environment();
        $severity = ($wp_debug_display && !$is_local) ? 'fail' : 'warn';
        $current  = sprintf(
            'WP_DEBUG_DISPLAY=%s, SCRIPT_DEBUG=%s',
            $wp_debug_display ? 'true' : 'false',
            $script_debug ? 'true' : 'false'
        );

        return self::check_result(
            'wp_debug_exposure',
            'wordpress_config',
            $severity,
            'WordPress Debug Output Suppressed',
            $current,
            'WordPress debug output or unminified script debugging is enabled (' . $current . ').',
            'Disable WP_DEBUG_DISPLAY and SCRIPT_DEBUG in production wp-config.php.',
            "define('WP_DEBUG_DISPLAY', false);\ndefine('SCRIPT_DEBUG', false);"
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_wp_auto_updates(): array {
        $updater_disabled = defined('AUTOMATIC_UPDATER_DISABLED') && (bool) AUTOMATIC_UPDATER_DISABLED;
        $core_setting     = defined('WP_AUTO_UPDATE_CORE') ? WP_AUTO_UPDATE_CORE : 'minor (default)';

        if ($updater_disabled) {
            return self::check_result(
                'wp_auto_updates',
                'wordpress_config',
                'warn',
                'WordPress Automatic Security Updates',
                'AUTOMATIC_UPDATER_DISABLED=true',
                'Automatic background updates are completely disabled via AUTOMATIC_UPDATER_DISABLED.',
                'Remove AUTOMATIC_UPDATER_DISABLED or rely on minor security auto-updates unless managed by CI/CD.',
                "define('AUTOMATIC_UPDATER_DISABLED', false);\ndefine('WP_AUTO_UPDATE_CORE', 'minor');"
            );
        }

        if (false === $core_setting) {
            return self::check_result(
                'wp_auto_updates',
                'wordpress_config',
                'warn',
                'WordPress Automatic Security Updates',
                'WP_AUTO_UPDATE_CORE=false',
                'WordPress core automatic updates are disabled (WP_AUTO_UPDATE_CORE = false).',
                "Set WP_AUTO_UPDATE_CORE to 'minor' or true unless core updates are deployed automatically via Composer/CI.",
                "define('WP_AUTO_UPDATE_CORE', 'minor');"
            );
        }

        $current = is_bool($core_setting)
            ? ($core_setting ? 'true' : 'false')
            : (string) $core_setting;

        return self::check_result(
            'wp_auto_updates',
            'wordpress_config',
            'good',
            'WordPress Automatic Security Updates',
            'WP_AUTO_UPDATE_CORE=' . $current,
            'WordPress automatic security updates are enabled.'
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_wp_config_permissions(string $root): array {
        $abspath    = self::norm_abspath();
        $candidates = array_values(
            array_unique(
                [
                    $root . '/wp-config.php',
                    $root . '/web/wp-config.php',
                    dirname($abspath) . '/wp-config.php',
                    $abspath . '/wp-config.php',
                ]
            )
        );

        $found = '';
        foreach ($candidates as $cand) {
            if (@is_file($cand)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                $found = $cand;
                break;
            }
        }

        if ('' === $found) {
            return self::check_result(
                'wp_config_permissions',
                'wordpress_config',
                'good',
                'wp-config.php File Permissions',
                'not in standard paths',
                'wp-config.php was not found in standard webroot locations (likely externalized).'
            );
        }

        $perms = @fileperms($found); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        if (false === $perms) {
            return self::check_result(
                'wp_config_permissions',
                'wordpress_config',
                'warn',
                'wp-config.php File Permissions',
                'unreadable',
                'Could not read POSIX file permissions on wp-config.php.',
                'Ensure wp-config.php uses 0600 or 0640 permissions.',
                'chmod 0600 wp-config.php'
            );
        }

        $mode = $perms & 0777;
        $oct  = sprintf('%04o', $mode);

        if ($mode <= 0640 && 0 === ($mode & 0007)) {
            return self::check_result(
                'wp_config_permissions',
                'wordpress_config',
                'good',
                'wp-config.php File Permissions',
                $oct,
                "wp-config.php permissions ({$oct}) prevent world read/write access."
            );
        }

        return self::check_result(
            'wp_config_permissions',
            'wordpress_config',
            'fail',
            'wp-config.php File Permissions',
            $oct,
            "wp-config.php has overly permissive mode ({$oct}) and may be readable or writable by other system users.",
            'Restrict wp-config.php to owner-only read/write (0600) or owner+group read (0640).',
            'chmod 0600 ' . basename($found)
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_exposed_debug_log(string $root, bool $explicit_root = false): array {
        $wp_content = self::resolve_wp_content_dir($root, $explicit_root);
        $debug_log  = $wp_content . '/debug.log';

        if (!@is_file($debug_log)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return self::check_result(
                'exposed_debug_log',
                'server_exposure',
                'good',
                'Public debug.log Exposure',
                'not present',
                'No debug.log file exists inside wp-content.'
            );
        }

        $size = (int) @filesize($debug_log); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        return self::check_result(
            'exposed_debug_log',
            'server_exposure',
            'fail',
            'Public debug.log Exposure',
            self::format_bytes($size),
            sprintf('debug.log exists in wp-content (%s) and can expose paths, queries, or notices if served publicly.', self::format_bytes($size)),
            'Delete debug.log, disable WP_DEBUG_LOG (or point it outside the webroot), and block *.log access in your web server.',
            "define('WP_DEBUG_LOG', false);"
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_exposed_dotfiles_backups(string $root, bool $explicit_root = false): array {
        $wp_content = self::resolve_wp_content_dir($root, $explicit_root);
        $webroots   = array_values(
            array_unique(
                $explicit_root
                    ? [$root, dirname($wp_content)]
                    : [self::norm_abspath(), dirname($wp_content)]
            )
        );

        $found = [];
        foreach ($webroots as $dir) {
            if ('' === $dir || !@is_dir($dir)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                continue;
            }
            foreach (self::EXPOSED_FILENAMES as $rel) {
                $target = $dir . '/' . $rel;
                if (@is_file($target)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    $found[] = $rel;
                }
            }
        }
        $found = array_values(array_unique($found));

        if ([] === $found) {
            return self::check_result(
                'exposed_dotfiles_backups',
                'server_exposure',
                'good',
                'Sensitive Dotfiles & Backup Files',
                'none found',
                'No exposed .env, .git/HEAD, phpinfo, backup config, or SQL dump files were found in the public webroot.'
            );
        }

        $list = implode(', ', $found);
        return self::check_result(
            'exposed_dotfiles_backups',
            'server_exposure',
            'fail',
            'Sensitive Dotfiles & Backup Files',
            count($found) . ' exposed: ' . $list,
            'Dangerous sensitive or backup files found in the public webroot: ' . $list . '.',
            'Delete these files from the public webroot immediately or deny HTTP access at the web server layer: ' . $list . '.',
            'rm -f ' . implode(' ', array_map('escapeshellarg', $found))
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_uploads_php_hardening(string $root, bool $explicit_root = false): array {
        $uploads_dir = self::resolve_uploads_dir($root, $explicit_root);
        $htaccess    = $uploads_dir . '/.htaccess';
        $has_ht      = @is_file($htaccess); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.

        $waf_active = false;
        $fim_active = false;
        if (function_exists('get_option')) {
            $waf_mode   = strtolower(Settings::get_string('waf_mode', ''));
            $waf_active = 'block' === $waf_mode || 'monitor' === $waf_mode || ('' === $waf_mode && Settings::get_bool('waf_enabled', false));
            $fim_active = Settings::get_bool('integrity_enabled', true);
        }

        if ($has_ht) {
            $content    = (string) @file_get_contents($htaccess); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
            $denies_php = str_contains($content, 'php') && (str_contains($content, 'denied') || str_contains($content, 'Deny from all') || str_contains($content, 'php_flag engine off'));
            if ($denies_php) {
                return self::check_result(
                    'uploads_php_hardening',
                    'server_exposure',
                    'good',
                    'Uploads Directory PHP Execution Hardening',
                    '.htaccess present',
                    'wp-content/uploads/.htaccess blocks direct PHP script execution.'
                );
            }
        }

        $server_sw   = strtolower(self::server_var('SERVER_SOFTWARE'));
        $is_non_ht   = str_contains($server_sw, 'nginx') || str_contains($server_sw, 'caddy') || str_contains($server_sw, 'frankenphp');

        if ($is_non_ht && ($waf_active || $fim_active)) {
            return self::check_result(
                'uploads_php_hardening',
                'server_exposure',
                'good',
                'Uploads Directory PHP Execution Hardening',
                'Nginx/FrankenPHP + Juslintek active',
                'Non-.htaccess web server detected with Juslintek WAF/FIM active; ensure server config also blocks PHP execution inside uploads.'
            );
        }

        if ($waf_active && $fim_active && !$has_ht) {
            return self::check_result(
                'uploads_php_hardening',
                'server_exposure',
                'warn',
                'Uploads Directory PHP Execution Hardening',
                'WAF/FIM active, no .htaccess',
                'Juslintek WAF and FIM are active, but uploads/.htaccess is missing (if using Nginx/FrankenPHP, verify uploads PHP execution is blocked in server config).',
                'Add a PHP-denying .htaccess in uploads (Apache/LiteSpeed) or deny /uploads/*.php in Nginx/FrankenPHP.',
                "<FilesMatch \"\\.(?:php|phtml|php\\d)$\">\n    Require all denied\n</FilesMatch>"
            );
        }

        return self::check_result(
            'uploads_php_hardening',
            'server_exposure',
            'warn',
            'Uploads Directory PHP Execution Hardening',
            'unprotected',
            'No PHP execution restriction detected in the uploads directory.',
            'Block PHP execution in uploads via .htaccess (Apache/LiteSpeed) or server block rules (Nginx/FrankenPHP) and enable Juslintek WAF/FIM.',
            "<FilesMatch \"\\.(?:php|phtml|php\\d)$\">\n    Require all denied\n</FilesMatch>"
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_process_privilege(): array {
        if (!function_exists('posix_geteuid')) {
            return self::check_result(
                'process_privilege',
                'server_exposure',
                'good',
                'PHP Process Privilege Separation',
                'posix unavailable',
                'POSIX UID inspection is unavailable on this platform; verify the PHP worker runs as an unprivileged user.'
            );
        }

        $euid = posix_geteuid();
        if (0 !== $euid) {
            return self::check_result(
                'process_privilege',
                'server_exposure',
                'good',
                'PHP Process Privilege Separation',
                'uid ' . $euid,
                "PHP process runs as unprivileged UID {$euid}."
            );
        }

        if ('cli' === PHP_SAPI) {
            return self::check_result(
                'process_privilege',
                'server_exposure',
                'warn',
                'PHP Process Privilege Separation',
                'uid 0 (CLI)',
                'Current CLI process is running as UID 0 (root); avoid running WP-CLI as root and ensure PHP-FPM runs unprivileged.',
                'Run WordPress CLI and PHP-FPM worker pools under a dedicated non-root user.'
            );
        }

        return self::check_result(
            'process_privilege',
            'server_exposure',
            'fail',
            'PHP Process Privilege Separation',
            'uid 0 (root)',
            'PHP web worker is running as UID 0 (root), turning any PHP vulnerability into full host compromise.',
            'Configure your PHP-FPM pool / web worker to run under an unprivileged user such as www-data or nginx.',
            "user = www-data\ngroup = www-data"
        );
    }

    /**
     * @return array<string,mixed>
     */
    private static function check_tls_proxy_headers(): array {
        $headers_enabled = !function_exists('get_option') || Settings::get_bool('headers_enabled', true);
        $https           = self::is_https_request();
        $fwd_proto       = strtolower(self::server_var('HTTP_X_FORWARDED_PROTO'));
        $is_cli          = 'cli' === PHP_SAPI;

        if (!$headers_enabled) {
            return self::check_result(
                'tls_proxy_headers',
                'server_exposure',
                'fail',
                'TLS Termination & Security Headers',
                'security headers disabled',
                'Juslintek HTTP security headers (X-Frame-Options, nosniff, Referrer-Policy, HSTS) are disabled.',
                'Enable headers_enabled in Juslintek Security settings.'
            );
        }

        if ($is_cli) {
            return self::check_result(
                'tls_proxy_headers',
                'server_exposure',
                'good',
                'TLS Termination & Security Headers',
                'headers enabled (CLI)',
                'Juslintek HTTP security headers are enabled; proxy/HTTPS headers are evaluated per live HTTP request.'
            );
        }

        if ($https || 'https' === $fwd_proto) {
            $via = 'https' === $fwd_proto ? 'reverse-proxy X-Forwarded-Proto=https' : 'direct HTTPS';
            return self::check_result(
                'tls_proxy_headers',
                'server_exposure',
                'good',
                'TLS Termination & Security Headers',
                $via . ', headers on',
                "Traffic uses HTTPS ({$via}) and Juslintek security headers are active."
            );
        }

        return self::check_result(
            'tls_proxy_headers',
            'server_exposure',
            'warn',
            'TLS Termination & Security Headers',
            'HTTP request, headers on',
            'Security headers are enabled, but this request arrived over plain HTTP without HTTPS or X-Forwarded-Proto: https.',
            'Serve the site strictly over HTTPS and ensure your reverse proxy forwards X-Forwarded-Proto: https.'
        );
    }

    /**
     * @param array<string,mixed>|null $malware_report
     * @param array<string,mixed>|null $cve_report
     * @param array<string,mixed>      $daemon_status
     * @param array<string,mixed>      $intel_status
     * @return array<string,mixed>
     */
    private static function summarize_site_status(
        ?array $malware_report,
        ?array $cve_report,
        array $daemon_status,
        array $intel_status
    ): array {
        $malware_counts = is_array($malware_report['counts'] ?? null) ? $malware_report['counts'] : [];
        $malware_crit   = (int) ($malware_counts['critical'] ?? 0);
        $malware_high   = (int) ($malware_counts['high'] ?? 0);
        $malware_med    = (int) ($malware_counts['medium'] ?? 0);
        $malware_low    = (int) ($malware_counts['low'] ?? 0);
        $malware_total  = (int) ($malware_counts['total'] ?? ($malware_crit + $malware_high + $malware_med + $malware_low));

        $cve_counts  = is_array($cve_report['counts'] ?? null) ? $cve_report['counts'] : [];
        $cve_crit    = (int) ($cve_counts['critical'] ?? 0);
        $cve_high    = (int) ($cve_counts['high'] ?? 0);
        $cve_kev     = (int) ($cve_report['kev_matches'] ?? $cve_counts['kev_matches'] ?? 0);
        $cve_total   = (int) ($cve_counts['total'] ?? 0);

        $risky_ports  = is_array($intel_status['shodan_server']['risky_ports'] ?? null) ? $intel_status['shodan_server']['risky_ports'] : [];
        $darknet_hits = is_array($intel_status['darknet']['domain_hits'] ?? null) ? $intel_status['darknet']['domain_hits'] : [];

        return [
            'malware'            => [
                'scanned'    => null !== $malware_report,
                'scanned_at' => (string) ($malware_report['scanned_at'] ?? ''),
                'total'      => $malware_total,
                'critical'   => $malware_crit,
                'high'       => $malware_high,
            ],
            'cve'                => [
                'scanned'     => null !== $cve_report,
                'scanned_at'  => (string) ($cve_report['scanned_at'] ?? ''),
                'total'       => $cve_total,
                'critical'    => $cve_crit,
                'high'        => $cve_high,
                'kev_matches' => $cve_kev,
            ],
            'daemon'             => [
                'running' => !empty($daemon_status['running']),
                'state'   => (string) ($daemon_status['state'] ?? 'stopped'),
                'tier'    => (string) ($daemon_status['tier'] ?? ''),
            ],
            'risky_ports_count'  => count($risky_ports),
            'risky_ports'        => array_keys($risky_ports),
            'darknet_hits_count' => count($darknet_hits),
        ];
    }

    /**
     * @param array<string,int>        $counts
     * @param list<array<string,mixed>> $needs_improvement
     * @param array<string,mixed>      $site_status
     * @return array{verdict:string,headline:string,summary:string}
     */
    private static function build_assessment(array $counts, array $needs_improvement, array $site_status): array {
        $malware          = $site_status['malware'];
        $cve              = $site_status['cve'];
        $risky_port_count = (int) $site_status['risky_ports_count'];
        $darknet_count    = (int) $site_status['darknet_hits_count'];

        $urgent_reasons = [];
        if ($counts['fail'] > 0) {
            $urgent_reasons[] = sprintf('%d failed configuration check(s)', $counts['fail']);
        }
        if ($malware['critical'] > 0 || $malware['high'] > 0) {
            $urgent_reasons[] = sprintf('%d critical/high malware finding(s)', $malware['critical'] + $malware['high']);
        }
        if ($cve['kev_matches'] > 0) {
            $urgent_reasons[] = sprintf('%d CISA KEV actively exploited CVE(s)', $cve['kev_matches']);
        } elseif ($cve['critical'] > 0 || $cve['high'] > 0) {
            $urgent_reasons[] = sprintf('%d critical/high CVE(s)', $cve['critical'] + $cve['high']);
        }
        if ($risky_port_count > 0) {
            $urgent_reasons[] = sprintf('%d risky open port(s) seen by Shodan', $risky_port_count);
        }
        if ($darknet_count > 0) {
            $urgent_reasons[] = sprintf('%d darknet domain hit(s)', $darknet_count);
        }

        if ([] !== $urgent_reasons) {
            $first_fix = '';
            if (!empty($needs_improvement)) {
                $first_fix = ' Start with "' . (string) $needs_improvement[0]['label'] . '": ' . (string) $needs_improvement[0]['recommendation'];
            }
            return [
                'verdict'  => 'action_required',
                'headline' => 'Action required — urgent security issues need attention.',
                'summary'  => 'Priority risks detected: ' . implode(', ', $urgent_reasons) . '.' . $first_fix,
            ];
        }

        if ($counts['warn'] > 0 || $malware['total'] > 0 || $cve['total'] > 0) {
            $minor_parts = [];
            if ($counts['warn'] > 0) {
                $minor_parts[] = sprintf('%d configuration warning(s)', $counts['warn']);
            }
            if ($cve['total'] > 0) {
                $minor_parts[] = sprintf('%d medium/low CVE(s)', $cve['total']);
            }
            if ($malware['total'] > 0) {
                $minor_parts[] = sprintf('%d medium/low malware notice(s)', $malware['total']);
            }
            $first_hint = !empty($needs_improvement)
                ? ' Next recommended improvement: "' . (string) $needs_improvement[0]['label'] . '" — ' . (string) $needs_improvement[0]['recommendation']
                : '';

            return [
                'verdict'  => 'minor_improvements',
                'headline' => 'Baseline security is solid — minor hardening improvements recommended.',
                'summary'  => 'No critical failures found, with ' . implode(', ', $minor_parts) . '.' . $first_hint,
            ];
        }

        return [
            'verdict'  => 'secure',
            'headline' => 'Your website is already secure — no action needed right now.',
            'summary'  => sprintf(
                'All %d configuration and exposure checks passed, with zero unresolved malware findings, CVEs, risky Shodan ports, or darknet hits.',
                $counts['total']
            ),
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private static function collect_server_meta(): array {
        return [
            'php_version'         => PHP_VERSION,
            'sapi'                => PHP_SAPI,
            'os'                  => PHP_OS_FAMILY,
            'server_software'     => self::server_var('SERVER_SOFTWARE'),
            'memory_limit'        => (string) ini_get('memory_limit'),
            'max_execution_time'  => (string) ini_get('max_execution_time'),
            'upload_max_filesize' => (string) ini_get('upload_max_filesize'),
            'post_max_size'       => (string) ini_get('post_max_size'),
            'opcache_enabled'     => self::ini_bool('opcache.enable'),
        ];
    }

    /**
     * @return array<string,string>
     */
    private static function check_result(
        string $id,
        string $category,
        string $status,
        string $label,
        string $current,
        string $detail,
        string $recommendation = '',
        string $snippet = ''
    ): array {
        return [
            'id'             => $id,
            'category'       => $category,
            'status'         => $status,
            'label'          => $label,
            'current'        => $current,
            'detail'         => $detail,
            'recommendation' => $recommendation,
            'snippet'        => $snippet,
        ];
    }

    private static function resolve_project_root(?string $project_root): string {
        $raw = (null !== $project_root && '' !== $project_root)
            ? $project_root
            : FileIntegrity::get_project_root();
        return rtrim(str_replace('\\', '/', $raw), '/');
    }

    private static function resolve_storage_dir(?string $storage_dir): string {
        $raw = (null !== $storage_dir && '' !== $storage_dir)
            ? $storage_dir
            : FileIntegrity::get_storage_dir();
        return rtrim(str_replace('\\', '/', $raw), '/');
    }

    private static function norm_abspath(): string {
        return rtrim(str_replace('\\', '/', ABSPATH), '/');
    }

    private static function resolve_wp_content_dir(string $root, bool $explicit_root = false): string {
        if ($explicit_root) {
            if (@is_dir($root . '/web/app')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                return $root . '/web/app';
            }
            if (@is_dir($root . '/wp-content')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                return $root . '/wp-content';
            }
            return $root . '/wp-content';
        }
        if (defined('WP_CONTENT_DIR')) {
            return rtrim(str_replace('\\', '/', WP_CONTENT_DIR), '/');
        }
        if (@is_dir($root . '/web/app')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return $root . '/web/app';
        }
        if (@is_dir($root . '/wp-content')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return $root . '/wp-content';
        }
        return self::norm_abspath() . '/wp-content';
    }

    private static function resolve_uploads_dir(string $root, bool $explicit_root = false): string {
        if (!$explicit_root && function_exists('wp_upload_dir')) {
            $upload = wp_upload_dir();
            if (!empty($upload['basedir'])) {
                return rtrim(str_replace('\\', '/', (string) $upload['basedir']), '/');
            }
        }
        return self::resolve_wp_content_dir($root, $explicit_root) . '/uploads';
    }

    private static function ini_bool(string $directive): bool {
        $raw = strtolower(trim((string) ini_get($directive)));
        return !in_array($raw, ['', '0', 'off', 'false', 'no'], true);
    }

    private static function parse_ini_bytes(string $val): int {
        $clean = strtolower(trim($val));
        if ('' === $clean || '-1' === $clean) {
            return -1;
        }
        $num  = (int) $clean;
        $unit = substr($clean, -1);
        return match ($unit) {
            'g'     => $num * 1024 * 1024 * 1024,
            'm'     => $num * 1024 * 1024,
            'k'     => $num * 1024,
            default => $num,
        };
    }

    private static function format_bytes(int $bytes): string {
        if ($bytes >= 1048576) {
            return round($bytes / 1048576, 2) . ' MB';
        }
        if ($bytes >= 1024) {
            return round($bytes / 1024, 1) . ' KB';
        }
        return $bytes . ' B';
    }

    private static function is_local_environment(): bool {
        if (!function_exists('wp_get_environment_type')) {
            return false;
        }
        return in_array(wp_get_environment_type(), ['local', 'development'], true);
    }

    private static function is_https_request(): bool {
        if (function_exists('is_ssl') && is_ssl()) {
            return true;
        }
        $https = strtolower(self::server_var('HTTPS'));
        if ('on' === $https || '1' === $https) {
            return true;
        }
        return 'https' === strtolower(self::server_var('HTTP_X_FORWARDED_PROTO'));
    }

    private static function server_var(string $key): string {
        if (!isset($_SERVER[$key])) {
            return '';
        }
        $raw = function_exists('wp_unslash')
            ? (string) wp_unslash($_SERVER[$key]) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized immediately below.
            : stripslashes((string) $_SERVER[$key]); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Standalone CLI fallback; sanitized below.

        if (function_exists('sanitize_text_field')) {
            return sanitize_text_field($raw);
        }
        return trim((string) preg_replace('/[\x00-\x1F\x7F]/', '', $raw));
    }
}
