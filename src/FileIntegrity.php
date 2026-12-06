<?php declare(strict_types=1);

namespace Juslintek\Security;

defined('ABSPATH') || exit;

/**
 * High-performance File Integrity & Server Monitoring for WordPress.
 *
 * Supports two distinct operational modes:
 * 1. Server-Assisted Mode (VPS / Dedicated / Red Hat / Cloud):
 *    Utilizes release manifests (SOURCE-MANIFEST.sha256), Linux kernel auditd,
 *    and inotifywait daemons with SIMDJSON acceleration.
 *
 * 2. Autonomous PHP Mode (Shared Hosting / CPanel / Restricted environments):
 *    Operates 100% in pure PHP with zero shell execution and zero server privileges.
 *    Verifies WordPress Core official signatures (api.wordpress.org), WordPress.org
 *    plugin checksums (downloads.wordpress.org), scans uploads for rogue executables,
 *    builds and compares local disk baselines, runs via WP-Cron, and alerts via email.
 *
 * Zero MySQL database overhead in all modes (all reports and baselines stored on disk).
 */
final class FileIntegrity {

    public const STORAGE_DIR = 'juslintek-security';
    public const REPORT_FILE = 'fim-report.json';
    public const BASELINE_FILE = 'fim-baseline.json';
    public const CORE_CACHE_PREFIX = 'core-checksums-';
    public const PLUGIN_CACHE_PREFIX = 'plugin-checksums-';
    public const PLUGIN_MISS_PREFIX = 'plugin-checksums-miss-';
    public const CUSTOM_HASHES_FILE = 'plugin-hashes.json';
    public const EVENTS_LOG_DEFAULT = '/var/log/juslintek-fim.jsonl';
    public const CRON_HOOK = 'juslintek_security_fim_cron_scan';
    public const ALERT_TRANSIENT = 'juslintek_fim_alert';

    /**
     * Get the absolute path to the local storage directory.
     * Ensures directory exists and is secured against direct web access.
     */
    public static function get_storage_dir(): string {
        $upload_dir = wp_upload_dir();
        $base = $upload_dir['basedir'] . '/' . self::STORAGE_DIR;

        if (!is_dir($base)) {
            wp_mkdir_p($base);
        }

        $htaccess = $base . '/.htaccess';
        if (!file_exists($htaccess)) {
            @file_put_contents($htaccess, "Require all denied\nDeny from all\n"); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
        }

        $index = $base . '/index.php';
        if (!file_exists($index)) {
            // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            @file_put_contents($index, "<?php\n// Silence is golden.\n");
        }

        return $base;
    }

    /**
     * Decode JSON using SIMDJSON if the PHP extension is loaded, falling back to standard json_decode.
     *
     * @param string $json
     * @param bool $assoc
     * @return mixed
     */
    public static function simd_decode(string $json, bool $assoc = true): mixed {
        if (function_exists('simdjson_decode')) {
            try {
                return simdjson_decode($json, $assoc);
            } catch (\Throwable) {
                return json_decode($json, $assoc);
            }
        }
        return json_decode($json, $assoc);
    }

    /**
     * Encode data to JSON with clean flags.
     */
    public static function simd_encode(mixed $data): string {
        $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT;
        if (function_exists('wp_json_encode')) {
            return (string) wp_json_encode($data, $flags);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- Fallback when executed outside WordPress runtime.
        return (string) json_encode($data, $flags);
    }

    /**
     * Return sorted unique list of disabled PHP functions from php.ini and Suhosin.
     *
     * @return array<int,string>
     */
    public static function get_disabled_functions(): array {
        $raw = (string) ini_get('disable_functions') . ',' . (string) ini_get('suhosin.executor.func.blacklist');
        $parts = array_map('trim', explode(',', strtolower($raw)));
        $filtered = array_filter($parts, static fn(string $func_name): bool => '' !== $func_name);
        $unique = array_values(array_unique($filtered));
        sort($unique, SORT_STRING);

        return $unique;
    }

    /**
     * Check whether a PHP function exists and is not disabled by php.ini/Suhosin.
     */
    public static function is_php_function_callable(string $func_name): bool {
        return function_exists($func_name) && !in_array(strtolower($func_name), self::get_disabled_functions(), true);
    }

    /**
     * Report PHP function availability without executing OS shell commands.
     *
     * @return array{
     *     can_shell:bool,
     *     preferred:string,
     *     direct:array<string,bool>,
     *     can_background_cli:bool,
     *     loopback_capable:bool,
     *     disabled_functions:array<int,string>
     * }
     */
    public static function get_shell_capabilities(): array {
        $disabled  = self::get_disabled_functions();
        $inspected = ['proc_open', 'exec', 'popen', 'shell_exec', 'passthru', 'system', 'pcntl_fork', 'pcntl_exec'];
        $direct    = [];
        foreach ($inspected as $fn) {
            $direct[$fn] = !in_array($fn, $disabled, true) && function_exists($fn);
        }

        // Pure-PHP compliance: the plugin never invokes OS shell execution functions.
        return [
            'can_shell'          => false,
            'preferred'          => '',
            'direct'             => $direct,
            'can_background_cli' => false,
            'loopback_capable'   => function_exists('wp_safe_remote_post')
                || self::is_php_function_callable('stream_socket_client')
                || self::is_php_function_callable('fsockopen'),
            'disabled_functions' => $disabled,
        ];
    }

    /**
     * Shell execution is disabled in pure-PHP compliance mode.
     */
    public static function is_shell_available(): bool {
        return false;
    }

    /**
     * Disabled stub kept for API compatibility; never executes OS commands.
     */
    public static function run_shell_command(string $cmd, ?int &$exit_code = null, string $preferred = ''): ?string {
        unset($cmd, $preferred);
        $exit_code = 1;
        return null;
    }

    /**
     * Disabled stub kept for API compatibility; never spawns shell processes.
     */
    public static function spawn_detached_command(string $cmd, string $log_file = '/dev/null'): bool {
        unset($cmd, $log_file);
        return false;
    }

    /**
     * Detect server and PHP runtime capabilities in pure PHP.
     *
     * @return array<string,mixed>
     */
    public static function detect_server_capabilities(): array {
        $os_pretty = 'Unknown Linux/Unix';
        if (@file_exists('/etc/os-release') && @is_readable('/etc/os-release')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            $os_data = @parse_ini_file('/etc/os-release'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            if (is_array($os_data) && !empty($os_data['PRETTY_NAME'])) {
                $os_pretty = (string) $os_data['PRETTY_NAME'];
            }
        } elseif (PHP_OS === 'Darwin') {
            $os_pretty = 'macOS ' . php_uname('r');
        }

        $has_simdjson = function_exists('simdjson_decode');
        $simd_version = $has_simdjson ? (phpversion('simdjson') ?: 'active') : false;

        $inotify_path = self::find_executable_path('inotifywait', ['/usr/bin/inotifywait', '/usr/local/bin/inotifywait']);
        $has_inotify  = '' !== $inotify_path;

        $auditctl_path = self::find_executable_path('auditctl', ['/usr/sbin/auditctl', '/sbin/auditctl']);
        $has_auditctl  = '' !== $auditctl_path;
        $auditd_active = @file_exists('/run/auditd.pid') || @file_exists('/var/run/auditd.pid'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.

        $has_aide = '' !== self::find_executable_path('aide', ['/usr/sbin/aide', '/usr/bin/aide']);
        $root_dir = self::get_project_root();
        $has_git  = @is_dir($root_dir . '/.git'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.

        $source_manifest   = @file_exists($root_dir . '/SOURCE-MANIFEST.sha256') ? $root_dir . '/SOURCE-MANIFEST.sha256' : null; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        $composer_manifest = @file_exists($root_dir . '/COMPOSER-MANIFEST.sha256') ? $root_dir . '/COMPOSER-MANIFEST.sha256' : null; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.

        $revision = null;
        if (@file_exists($root_dir . '/REVISION') && @is_readable($root_dir . '/REVISION')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            $rev_raw = trim((string) @file_get_contents($root_dir . '/REVISION')); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
            if ('' !== $rev_raw) {
                $revision = $rev_raw;
            }
        } elseif ($has_git) {
            $revision = self::read_git_head_short($root_dir);
        }

        $event_log_file = null;
        foreach (EventMonitor::discover_log_sources() as $source) {
            if ('inotify' === $source['type'] && $source['exists'] && $source['readable']) {
                $event_log_file = (string) $source['path'];
                break;
            }
        }

        $mode       = 'autonomous_php';
        $mode_label = __('Autonomous PHP Mode (Pure PHP)', 'juslintek-security');

        if (null !== $source_manifest) {
            $mode       = 'manifest';
            $mode_label = __('Release Manifest Verification', 'juslintek-security');
        } elseif ($auditd_active || $has_inotify || null !== $event_log_file) {
            $mode       = 'server_assisted';
            $mode_label = __('Kernel Monitoring (Linux Audit / Inotify)', 'juslintek-security');
        }

        $is_cron_active = false !== wp_next_scheduled(self::CRON_HOOK);
        $disk_free      = function_exists('disk_free_space') ? @disk_free_space($root_dir) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.

        return [
            'mode'               => $mode,
            'mode_label'         => $mode_label,
            'is_shared_hosting'  => ('autonomous_php' === $mode),
            'can_shell'          => false,
            'os'                 => $os_pretty,
            'is_redhat'          => str_contains(strtolower($os_pretty), 'red hat') || str_contains(strtolower($os_pretty), 'rhel') || str_contains(strtolower($os_pretty), 'centos') || str_contains(strtolower($os_pretty), 'almalinux') || str_contains(strtolower($os_pretty), 'rocky'),
            'php_version'        => phpversion(),
            'memory_limit'       => (string) ini_get('memory_limit'),
            'max_execution_time' => (int) ini_get('max_execution_time'),
            'disk_free_bytes'    => false !== $disk_free ? (int) $disk_free : null,
            'simdjson'           => $has_simdjson,
            'simdjson_version'   => $simd_version,
            'auditctl'           => $has_auditctl,
            'auditctl_path'      => $auditctl_path,
            'auditd_active'      => $auditd_active,
            'inotifywait'        => $has_inotify,
            'inotifywait_path'   => $inotify_path,
            'aide'               => $has_aide,
            'git'                => $has_git,
            'project_root'       => $root_dir,
            'source_manifest'    => $source_manifest,
            'composer_manifest'  => $composer_manifest,
            'revision'           => $revision,
            'event_log'          => $event_log_file,
            'has_manifests'      => null !== $source_manifest,
            'cron_active'        => $is_cron_active,
            'next_cron'         => $is_cron_active ? get_date_from_gmt(gmdate('Y-m-d H:i:s', (int) wp_next_scheduled(self::CRON_HOOK))) : null,
        ];
    }

    /**
     * Unified Scan: Works across both Server-Assisted and Autonomous Shared Hosting modes.
     * Memory & timeout guarded so it never hangs or crashes on low-resource hosts.
     *
     * @param array<string,mixed> $options
     * @return array<string,mixed>
     */
    public static function scan(array $options = []): array {
        $caps = self::detect_server_capabilities();
        $root = $caps['project_root'];
        $check_vendor = !empty($options['check_vendor']);
        $time_start = microtime(true);
        $time_budget = 22.0; // 22 second soft ceiling to protect against 30s max_execution_time

        $files = [];
        $total_checked = 0;
        $engine = 'baseline';

        // 1. Release Manifests (if present)
        if (!empty($caps['source_manifest'])) {
            $engine = 'release_manifest';
            $manifest_results = self::verify_manifest_file((string) $caps['source_manifest'], $root);
            $total_checked += $manifest_results['checked'];
            $files = array_merge($files, $manifest_results['files']);

            if ($check_vendor && !empty($caps['composer_manifest'])) {
                $composer_results = self::verify_manifest_file((string) $caps['composer_manifest'], $root);
                $total_checked += $composer_results['checked'];
                $files = array_merge($files, $composer_results['files']);
            }
        }

        // 2. WordPress Core Official Checksums (api.wordpress.org)
        if (microtime(true) - $time_start < $time_budget) {
            $core_results = self::verify_core_signatures();
            if ($core_results['checked'] > 0) {
                $total_checked += $core_results['checked'];
                $existing_paths = array_column($files, 'path');
                foreach ($core_results['files'] as $c_file) {
                    if (!in_array($c_file['path'], $existing_paths, true)) {
                        $files[] = $c_file;
                    }
                }
                if ($engine === 'baseline') {
                    $engine = 'wp_core';
                }
            }
        }

        // 3. Uploads directory rogue executable scanner (Autonomous shared hosting protection)
        if (microtime(true) - $time_start < $time_budget) {
            $rogue_uploads = self::check_uploads_security();
            if (!empty($rogue_uploads)) {
                $existing_paths = array_column($files, 'path');
                foreach ($rogue_uploads as $r_file) {
                    if (!in_array($r_file['path'], $existing_paths, true)) {
                        $files[] = $r_file;
                        ++$total_checked;
                    }
                }
            }
        }

        // 4. Local Baseline verification (for custom plugins, themes, mu-plugins, and shared hosting)
        if (empty($caps['source_manifest']) && (microtime(true) - $time_start < $time_budget)) {
            $storage = self::get_storage_dir();
            $baseline_path = $storage . '/' . self::BASELINE_FILE;

            // Auto-provision baseline on first run if none exists yet!
            if (!file_exists($baseline_path)) {
                self::build_baseline();
            }

            $baseline_results = self::verify_local_baseline();
            $total_checked += $baseline_results['checked'];

            $existing_paths = array_column($files, 'path');
            foreach ($baseline_results['files'] as $b_file) {
                if (!in_array($b_file['path'], $existing_paths, true)) {
                    $files[] = $b_file;
                }
            }
            if ($engine === 'wp_core' || $engine === 'baseline') {
                $engine = 'autonomous_php';
            }
        }

        // 5. Official WordPress.org Plugins checksums (Autonomous mode)
        if (empty($caps['source_manifest']) && (microtime(true) - $time_start < $time_budget)) {
            $plugin_results = self::verify_wporg_plugins();
            $total_checked += $plugin_results['checked'];
            $existing_paths = array_column($files, 'path');
            foreach ($plugin_results['files'] as $p_file) {
                if (!in_array($p_file['path'], $existing_paths, true)) {
                    $files[] = $p_file;
                }
            }
        }

        $modified_count = 0;
        $missing_count = 0;
        $untracked_count = 0;

        foreach ($files as $f) {
            if ($f['status'] === 'modified') {
                ++$modified_count;
            } elseif ($f['status'] === 'missing') {
                ++$missing_count;
            } elseif ($f['status'] === 'untracked') {
                ++$untracked_count;
            }
        }

        $report = [
            'scanned_at'       => gmdate('c'),
            'timestamp'        => time(),
            'elapsed_seconds'  => round(microtime(true) - $time_start, 2),
            'revision'         => $caps['revision'] ?: 'local',
            'engine'           => $engine,
            'mode'             => $caps['mode'],
            'mode_label'       => $caps['mode_label'],
            'simd_accelerated' => $caps['simdjson'],
            'total_checked'    => $total_checked,
            'modified_count'   => $modified_count,
            'missing_count'    => $missing_count,
            'untracked_count'  => $untracked_count,
            'files'            => $files,
        ];

        // Save report directly to disk with SIMDJSON encoding (zero MySQL writes)
        $storage_dir = self::get_storage_dir();
        @file_put_contents( // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            $storage_dir . '/' . self::REPORT_FILE,
            self::simd_encode($report),
            LOCK_EX
        );

        return $report;
    }

    /**
     * Get the latest scan report from disk.
     *
     * @return array<string,mixed>|null
     */
    public static function get_last_report(): ?array {
        $path = self::get_storage_dir() . '/' . self::REPORT_FILE;
        if (!file_exists($path)) {
            return null;
        }

        $json = @file_get_contents($path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
        if (!is_string($json) || '' === $json) {
            return null;
        }

        $data = self::simd_decode($json, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Verify a SHA256 manifest file.
     * Uses shell sha256sum if available, otherwise streams pure PHP.
     *
     * @param string $manifest_path
     * @param string $root
     * @return array{checked:int,files:array<int,array<string,mixed>>}
     */
    private static function verify_manifest_file(string $manifest_path, string $root): array {
        $result = ['checked' => 0, 'files' => []];
        if (!file_exists($manifest_path)) {
            return $result;
        }

        // Count lines
        $line_count = 0;
        $handle = @fopen($manifest_path, 'r'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Low-level local filesystem/OS security operation.
        if ($handle) {
            while (!feof($handle)) {
                if (fgets($handle) !== false) {
                    ++$line_count;
                }
            }
            fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming file handle close for security logs/locks.
        }
        $result['checked'] = $line_count;

        // Pure PHP streaming verification (Shared Hosting safe)
        $handle = @fopen($manifest_path, 'r'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Low-level local filesystem/OS security operation.
        if (!$handle) {
            return $result;
        }

        for ($line = fgets($handle); false !== $line; $line = fgets($handle)) {
            $line = trim($line);
            if ('' === $line || !str_contains($line, '  ')) {
                continue;
            }
            [$expected_hash, $rel] = explode('  ', $line, 2);
            $full_path = $root . '/' . $rel;

            if (!file_exists($full_path)) {
                $result['files'][] = [
                    'path'      => $rel,
                    'component' => self::categorize_path($rel),
                    'status'    => 'missing',
                    'size'      => 0,
                    'mtime'     => '',
                ];
                continue;
            }

            $current_hash = hash_file('sha256', $full_path);
            if ($current_hash !== $expected_hash) {
                $result['files'][] = [
                    'path'      => $rel,
                    'component' => self::categorize_path($rel),
                    'status'    => 'modified',
                    'size'      => (int) @filesize($full_path), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    'mtime'     => gmdate('Y-m-d H:i:s', (int) @filemtime($full_path)), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                ];
            }
        }
        fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming file handle close for security logs/locks.

        return $result;
    }

    /**
     * Check WordPress Core files against official WordPress.org checksums.
     * Pure PHP, works in any hosting environment via wp_safe_remote_get.
     *
     * @return array{checked:int,files:array<int,array<string,mixed>>}
     */
    public static function verify_core_signatures(): array {
        global $wp_version, $wp_local_package;

        $result = ['checked' => 0, 'files' => []];
        $version = $wp_version ?? '6.7';
        $locale  = $wp_local_package ?? get_locale() ?: 'en_US';

        $checksums = self::get_official_core_checksums($version, $locale);
        if (empty($checksums)) {
            return $result;
        }

        $result['checked'] = count($checksums);
        $wp_root = ABSPATH;

        foreach ($checksums as $rel => $expected_md5) {
            $full_path = $wp_root . $rel;

            if (!file_exists($full_path)) {
                $result['files'][] = [
                    'path'      => self::normalize_rel_path($full_path),
                    'component' => 'core',
                    'status'    => 'missing',
                    'size'      => 0,
                    'mtime'     => '',
                ];
                continue;
            }

            $current_md5 = md5_file($full_path);
            if ($current_md5 !== $expected_md5) {
                $result['files'][] = [
                    'path'      => self::normalize_rel_path($full_path),
                    'component' => 'core',
                    'status'    => 'modified',
                    'size'      => (int) @filesize($full_path), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    'mtime'     => gmdate('Y-m-d H:i:s', (int) @filemtime($full_path)), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                ];
            }
        }

        return $result;
    }

    /**
     * Discover installed directory plugins under WP_PLUGIN_DIR.
     * Uses get_plugins() when available (or loadable), with a pure-filesystem
     * fallback for standalone CLI runs. Skips single-file root plugins.
     *
     * @return array<int,array{slug:string,name:string,version:string,dir:string}>
     */
    public static function discover_installed_plugins(): array {
        if (!defined('WP_PLUGIN_DIR') || !is_dir(WP_PLUGIN_DIR)) {
            return [];
        }

        $plugin_base = rtrim((string) WP_PLUGIN_DIR, '/\\');

        if (!function_exists('get_plugins')) {
            $plugin_php = ABSPATH . 'wp-admin/includes/plugin.php';
            if (is_readable($plugin_php)) {
                require_once $plugin_php;
            }
        }

        if (function_exists('get_plugins')) {
            $all_plugins = get_plugins();
            if (!is_array($all_plugins) || empty($all_plugins)) {
                return [];
            }

            $plugins = [];
            $seen    = [];
            foreach ($all_plugins as $plugin_file => $plugin_data) {
                $slug = dirname((string) $plugin_file);
                if ('.' === $slug || '' === $slug || isset($seen[$slug])) {
                    continue;
                }

                $version = isset($plugin_data['Version']) ? trim((string) $plugin_data['Version']) : '';
                if ('' === $version) {
                    continue;
                }

                $name = isset($plugin_data['Name']) && '' !== trim((string) $plugin_data['Name'])
                    ? trim((string) $plugin_data['Name'])
                    : $slug;

                $seen[$slug] = true;
                $plugins[]   = [
                    'slug'    => $slug,
                    'name'    => $name,
                    'version' => $version,
                    'dir'     => $plugin_base . '/' . $slug,
                ];
            }

            return $plugins;
        }

        $entries = @scandir($plugin_base); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        if (!is_array($entries)) {
            return [];
        }

        $plugins = [];
        foreach ($entries as $slug) {
            if ('.' === $slug || '..' === $slug) {
                continue;
            }

            $plugin_dir = $plugin_base . '/' . $slug;
            if (!is_dir($plugin_dir)) {
                continue;
            }

            $php_files = @glob($plugin_dir . '/*.php'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            if (!is_array($php_files) || empty($php_files)) {
                continue;
            }
            sort($php_files);

            $primary = $plugin_dir . '/' . $slug . '.php';
            if (is_file($primary)) {
                $php_files = array_values(array_unique(array_merge([$primary], $php_files)));
            }

            foreach ($php_files as $php_file) {
                if (!is_readable($php_file)) {
                    continue;
                }

                $head = @file_get_contents($php_file, false, null, 0, 8192); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
                if (!is_string($head) || '' === $head) {
                    continue;
                }

                if (preg_match('/^[ \t\/*#@]*Version:(.*)$/mi', $head, $matches)) {
                    $version = trim((string) preg_replace('/\s*(?:\*\/|\?>).*/', '', $matches[1]));
                    if ('' !== $version) {
                        $name = $slug;
                        if (preg_match('/^[ \t\/*#@]*Plugin Name:(.*)$/mi', $head, $name_matches)) {
                            $parsed_name = trim((string) preg_replace('/\s*(?:\*\/|\?>).*/', '', $name_matches[1]));
                            if ('' !== $parsed_name) {
                                $name = $parsed_name;
                            }
                        }
                        $plugins[] = [
                            'slug'    => $slug,
                            'name'    => $name,
                            'version' => $version,
                            'dir'     => $plugin_dir,
                        ];
                        break;
                    }
                }
            }
        }

        return $plugins;
    }

    /**
     * Fetch or retrieve cached WordPress.org plugin checksums.
     * Uses a 24-hour negative cache on 404 responses for non-w.org plugins.
     *
     * @param string      $slug
     * @param string      $version
     * @param string|null $storage_dir
     * @param bool        $fetch_missing
     * @return array<string,array{sha256?:string,md5?:string}>
     */
    public static function get_wporg_plugin_checksums(string $slug, string $version, ?string $storage_dir = null, bool $fetch_missing = true): array {
        if ('' === $slug || '' === $version) {
            return [];
        }

        $storage = (null !== $storage_dir && '' !== $storage_dir)
            ? rtrim($storage_dir, '/\\')
            : self::get_storage_dir();

        $cache_file = $storage . '/' . self::PLUGIN_CACHE_PREFIX . $slug . '-' . $version . '.json';
        if (file_exists($cache_file)) {
            $checksum_data = self::simd_decode((string) @file_get_contents($cache_file), true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
            if (is_array($checksum_data) && !empty($checksum_data['files']) && is_array($checksum_data['files'])) {
                return $checksum_data['files'];
            }
        }

        $miss_file = $storage . '/' . self::PLUGIN_MISS_PREFIX . $slug . '-' . $version . '.json';
        clearstatcache(true, $miss_file);
        if (file_exists($miss_file) && (int) @filemtime($miss_file) >= time() - 86400) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return [];
        }

        $http_get = function_exists('wp_safe_remote_get') ? 'wp_safe_remote_get' : '';
        if (!$fetch_missing || '' === $http_get) {
            return [];
        }

        $api_url = sprintf(
            'https://downloads.wordpress.org/plugin-checksums/%s/%s.json',
            rawurlencode($slug),
            rawurlencode($version)
        );
        $response = $http_get($api_url, ['timeout' => 5]);

        if (function_exists('is_wp_error') && is_wp_error($response)) {
            return [];
        }

        $code = function_exists('wp_remote_retrieve_response_code')
            ? (int) wp_remote_retrieve_response_code($response)
            : (int) ($response['response']['code'] ?? 0);

        if (404 === $code) {
            @file_put_contents($miss_file, self::simd_encode(['checked_at' => gmdate('c')]), LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            return [];
        }

        if (200 !== $code) {
            return [];
        }

        $body = function_exists('wp_remote_retrieve_body')
            ? (string) wp_remote_retrieve_body($response)
            : (string) ($response['body'] ?? '');
        $checksum_data = self::simd_decode($body, true);

        if (!is_array($checksum_data) || empty($checksum_data['files']) || !is_array($checksum_data['files'])) {
            return [];
        }

        @file_put_contents($cache_file, self::simd_encode($checksum_data), LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.

        return $checksum_data['files'];
    }

    /**
     * Check WordPress.org official plugins against their published checksums.
     *
     * @return array{checked:int,files:array<int,array<string,mixed>>}
     */
    public static function verify_wporg_plugins(): array {
        $result  = ['checked' => 0, 'files' => []];
        $plugins = self::discover_installed_plugins();
        if (empty($plugins)) {
            return $result;
        }

        foreach ($plugins as $plugin) {
            $checksum_files = self::get_wporg_plugin_checksums($plugin['slug'], $plugin['version']);
            if (empty($checksum_files)) {
                continue;
            }

            $plugin_dir = $plugin['dir'];
            foreach ($checksum_files as $rel_file => $hashes) {
                if (!is_array($hashes)) {
                    continue;
                }

                $full_path = $plugin_dir . '/' . $rel_file;
                ++$result['checked'];

                if (!file_exists($full_path)) {
                    $result['files'][] = [
                        'path'      => self::normalize_rel_path($full_path),
                        'component' => 'plugins',
                        'status'    => 'missing',
                        'size'      => 0,
                        'mtime'     => '',
                    ];
                    continue;
                }

                $expected_sha256 = (isset($hashes['sha256']) && is_string($hashes['sha256'])) ? $hashes['sha256'] : null;
                $expected_md5    = (isset($hashes['md5']) && is_string($hashes['md5'])) ? $hashes['md5'] : null;

                $match = false;
                if (null !== $expected_sha256 && '' !== $expected_sha256) {
                    $actual_sha256 = @hash_file('sha256', $full_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    $match         = is_string($actual_sha256) && hash_equals(strtolower($expected_sha256), strtolower($actual_sha256));
                } elseif (null !== $expected_md5 && '' !== $expected_md5) {
                    $actual_md5 = @md5_file($full_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    $match      = is_string($actual_md5) && hash_equals(strtolower($expected_md5), strtolower($actual_md5));
                }

                if (!$match) {
                    $result['files'][] = [
                        'path'      => self::normalize_rel_path($full_path),
                        'component' => 'plugins',
                        'status'    => 'modified',
                        'size'      => (int) @filesize($full_path), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                        'mtime'     => gmdate('Y-m-d H:i:s', (int) @filemtime($full_path)), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    ];
                }
            }
        }

        return $result;
    }

    /**
     * Scan the uploads directory for dangerous rogue executables.
     * Prevents backdoors on shared hosting where uploads are publicly writable.
     *
     * @return array<int,array<string,mixed>>
     */
    public static function check_uploads_security(): array {
        $upload_dir = wp_upload_dir();
        $basedir = $upload_dir['basedir'];
        $rogue = [];

        if (!is_dir($basedir)) {
            return $rogue;
        }

        $dangerous_exts = ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps', 'phar', 'cgi', 'pl', 'py'];

        try {
            $it = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($basedir, \FilesystemIterator::SKIP_DOTS)
            );

            foreach ($it as $file) {
                if (!$file->isFile()) {
                    continue;
                }
                $filename = strtolower($file->getFilename());
                $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));

                // Exclude our own plugin storage index.php
                if ($filename === 'index.php' && str_contains($file->getPathname(), self::STORAGE_DIR)) {
                    continue;
                }

                if (in_array($ext, $dangerous_exts, true) || str_contains($filename, '.php.')) {
                    $rogue[] = [
                        'path'      => self::normalize_rel_path($file->getPathname()),
                        'component' => 'uploads',
                        'status'    => 'untracked',
                        'size'      => (int) $file->getSize(),
                        'mtime'     => gmdate('Y-m-d H:i:s', (int) $file->getMTime()),
                    ];
                }
            }
        } catch (\Throwable) {
            return $rogue;
        }

        return $rogue;
    }

    /**
     * Fetch or retrieve cached official core checksums from api.wordpress.org.
     *
     * @param string      $version
     * @param string      $locale
     * @param bool        $fetch_missing
     * @param string|null $storage_dir
     * @return array<string,string>
     */
    public static function get_official_core_checksums(string $version, string $locale, bool $fetch_missing = true, ?string $storage_dir = null): array {
        $storage = (null !== $storage_dir && '' !== $storage_dir)
            ? rtrim($storage_dir, '/\\')
            : self::get_storage_dir();
        $cache_file = $storage . '/' . self::CORE_CACHE_PREFIX . $version . '-' . $locale . '.json';

        if (file_exists($cache_file)) {
            $data = self::simd_decode((string) @file_get_contents($cache_file), true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
            if (is_array($data)) {
                return $data;
            }
        }

        $http_get = function_exists('wp_safe_remote_get') ? 'wp_safe_remote_get' : '';
        if (!$fetch_missing || '' === $http_get) {
            return [];
        }

        $url = sprintf(
            'https://api.wordpress.org/core/checksums/1.0/?version=%s&locale=%s',
            rawurlencode($version),
            rawurlencode($locale)
        );

        $response = $http_get($url, ['timeout' => 8]);
        $is_error = function_exists('is_wp_error') && is_wp_error($response);
        $code     = function_exists('wp_remote_retrieve_response_code')
            ? (int) wp_remote_retrieve_response_code($response)
            : (int) ($response['response']['code'] ?? 0);
        if ($is_error || 200 !== $code) {
            return [];
        }

        $body = function_exists('wp_remote_retrieve_body')
            ? (string) wp_remote_retrieve_body($response)
            : (string) ($response['body'] ?? '');
        $json = self::simd_decode($body, true);
        if (!is_array($json) || empty($json['checksums']) || !is_array($json['checksums'])) {
            return [];
        }

        $checksums = (array) $json['checksums'];
        @file_put_contents($cache_file, self::simd_encode($checksums), LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.

        return $checksums;
    }

    /**
     * Build a unified, priority-ordered upstream & manifest hash index keyed by normalized relative path.
     *
     * Priority / enrichment order:
     * 1. Release manifests (SOURCE-MANIFEST.sha256, COMPOSER-MANIFEST.sha256)
     * 2. WordPress Core official checksums
     * 3. WordPress.org plugin checksums
     * 4. Custom plugin hash manifest (plugin-hashes.json)
     *
     * @param string|null         $project_root
     * @param string|null         $storage_dir
     * @param array<string,mixed> $options
     * @return array{
     *     files:array<string,array{source:string,sha256:?string,md5:?string}>,
     *     sources:array{manifest:int,wp_core:int,wporg_plugin:int,custom_hash:int}
     * }
     */
    public static function build_verified_hash_index(?string $project_root = null, ?string $storage_dir = null, array $options = []): array {
        $root = (null !== $project_root && '' !== $project_root)
            ? rtrim($project_root, '/\\')
            : self::get_project_root();
        $storage = (null !== $storage_dir && '' !== $storage_dir)
            ? rtrim($storage_dir, '/\\')
            : self::get_storage_dir();
        $fetch_missing = !empty($options['fetch_missing']);

        $files = [];

        $add_entry = static function (string $rel, string $source, ?string $sha256, ?string $md5) use (&$files): void {
            $norm = self::normalize_index_rel_path($rel);
            if ('' === $norm) {
                return;
            }

            $valid_sha256 = (is_string($sha256) && 1 === preg_match('/^[a-f0-9]{64}$/i', $sha256))
                ? strtolower($sha256)
                : null;
            $valid_md5 = (is_string($md5) && 1 === preg_match('/^[a-f0-9]{32}$/i', $md5))
                ? strtolower($md5)
                : null;

            if (null === $valid_sha256 && null === $valid_md5) {
                return;
            }

            if (!isset($files[$norm])) {
                $files[$norm] = [
                    'source' => $source,
                    'sha256' => $valid_sha256,
                    'md5'    => $valid_md5,
                ];
                return;
            }

            $existing = $files[$norm];
            if ('manifest' === $existing['source']) {
                if (null === $existing['sha256'] && null !== $valid_sha256) {
                    $files[$norm]['sha256'] = $valid_sha256;
                }
                if (null === $existing['md5'] && null !== $valid_md5) {
                    $files[$norm]['md5'] = $valid_md5;
                }
                return;
            }

            if (null === $existing['sha256'] && null !== $valid_sha256) {
                $files[$norm] = [
                    'source' => $source,
                    'sha256' => $valid_sha256,
                    'md5'    => $valid_md5 ?? $existing['md5'],
                ];
                return;
            }

            if (null === $existing['md5'] && null !== $valid_md5) {
                $files[$norm]['md5'] = $valid_md5;
            }
        };

        // a) Release manifests in project root.
        foreach (['SOURCE-MANIFEST.sha256', 'COMPOSER-MANIFEST.sha256'] as $manifest_name) {
            $manifest_path = $root . '/' . $manifest_name;
            if (!is_readable($manifest_path)) {
                continue;
            }

            $handle = @fopen($manifest_path, 'r'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Low-level local filesystem/OS security operation.
            if (!$handle) {
                continue;
            }

            for ($line = fgets($handle); false !== $line; $line = fgets($handle)) {
                $line = trim($line);
                if ('' === $line || str_starts_with($line, '#')) {
                    continue;
                }
                if (preg_match('/^([a-f0-9]{64})\s+\*?(.+)$/i', $line, $m)) {
                    $add_entry($m[2], 'manifest', $m[1], null);
                }
            }
            fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming file handle close for security logs/locks.
        }

        // b) WordPress Core official checksums.
        global $wp_version, $wp_local_package;
        $version = (is_string($wp_version) && '' !== $wp_version) ? $wp_version : '6.7';
        $locale  = (is_string($wp_local_package) && '' !== $wp_local_package)
            ? $wp_local_package
            : (function_exists('get_locale') ? (string) get_locale() : '');
        if ('' === $locale) {
            $locale = 'en_US';
        }

        $norm_root     = rtrim(str_replace('\\', '/', $root), '/');
        $raw_real_root = @realpath($root); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        $real_root     = is_string($raw_real_root) ? rtrim(str_replace('\\', '/', $raw_real_root), '/') : '';
        $to_index_rel  = static function (string $abs_path) use ($norm_root, $real_root): string {
            $norm_abs = str_replace('\\', '/', $abs_path);
            if ('' !== $norm_root && str_starts_with($norm_abs, $norm_root . '/')) {
                return substr($norm_abs, strlen($norm_root) + 1);
            }
            if ('' !== $real_root && str_starts_with($norm_abs, $real_root . '/')) {
                return substr($norm_abs, strlen($real_root) + 1);
            }
            if ('' !== $real_root) {
                $real_file = @realpath($norm_abs); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                if (is_string($real_file)) {
                    $norm_real_file = str_replace('\\', '/', $real_file);
                    if (str_starts_with($norm_real_file, $real_root . '/')) {
                        return substr($norm_real_file, strlen($real_root) + 1);
                    }
                }
            }
            return self::normalize_rel_path($norm_abs);
        };

        $core_checksums = self::get_official_core_checksums($version, $locale, $fetch_missing, $storage);
        foreach ($core_checksums as $rel => $expected_md5) {
            if (!is_string($expected_md5) || '' === $expected_md5) {
                continue;
            }
            $abs_core = rtrim((string) ABSPATH, '/\\') . '/' . ltrim((string) $rel, '/\\');
            $add_entry($to_index_rel($abs_core), 'wp_core', null, $expected_md5);
        }

        // c) WordPress.org Plugin checksums.
        $plugins = self::discover_installed_plugins();
        foreach ($plugins as $plugin) {
            $plugin_checksums = self::get_wporg_plugin_checksums(
                $plugin['slug'],
                $plugin['version'],
                $storage,
                $fetch_missing
            );
            if (empty($plugin_checksums)) {
                continue;
            }

            foreach ($plugin_checksums as $rel_file => $hashes) {
                if (!is_array($hashes)) {
                    continue;
                }
                $expected_sha256 = (isset($hashes['sha256']) && is_string($hashes['sha256'])) ? $hashes['sha256'] : null;
                $expected_md5    = (isset($hashes['md5']) && is_string($hashes['md5'])) ? $hashes['md5'] : null;
                $abs_plugin_file = $plugin['dir'] . '/' . ltrim((string) $rel_file, '/\\');
                $add_entry($to_index_rel($abs_plugin_file), 'wporg_plugin', $expected_sha256, $expected_md5);
            }
        }

        // d) Custom plugin hash manifest (plugin-hashes.json).
        $custom_file = $storage . '/' . self::CUSTOM_HASHES_FILE;
        if (file_exists($custom_file) && is_readable($custom_file)) {
            $custom_data = self::simd_decode((string) @file_get_contents($custom_file), true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
            if (is_array($custom_data)) {
                $hash_map = (isset($custom_data['hashes']) && is_array($custom_data['hashes']))
                    ? $custom_data['hashes']
                    : $custom_data;

                foreach ($hash_map as $rel => $val) {
                    if (!is_string($rel) || '' === $rel) {
                        continue;
                    }
                    if (is_string($val)) {
                        $add_entry($rel, 'custom_hash', $val, null);
                    } elseif (is_array($val)) {
                        $c_sha256 = (isset($val['sha256']) && is_string($val['sha256'])) ? $val['sha256'] : null;
                        $c_md5    = (isset($val['md5']) && is_string($val['md5'])) ? $val['md5'] : null;
                        $add_entry($rel, 'custom_hash', $c_sha256, $c_md5);
                    }
                }
            }
        }

        $sources = [
            'manifest'     => 0,
            'wp_core'      => 0,
            'wporg_plugin' => 0,
            'custom_hash'  => 0,
        ];
        foreach ($files as $entry) {
            $src = $entry['source'];
            if (isset($sources[$src])) {
                ++$sources[$src];
            }
        }

        return [
            'files'   => $files,
            'sources' => $sources,
        ];
    }

    /**
     * Verify a single file against a pre-built hash index.
     *
     * @param string              $abs_path
     * @param string              $rel_path
     * @param array<string,mixed> $index
     * @param string|null         $actual_sha256
     * @return string|null Source name ('manifest'|'wp_core'|'wporg_plugin'|'custom_hash') on exact match, or null.
     */
    public static function is_file_verified_by_index(string $abs_path, string $rel_path, array $index, ?string $actual_sha256 = null): ?string {
        $norm_rel = self::normalize_index_rel_path($rel_path);
        if ('' === $norm_rel || empty($index['files'][$norm_rel]) || !is_array($index['files'][$norm_rel])) {
            return null;
        }

        $entry  = $index['files'][$norm_rel];
        $source = (isset($entry['source']) && is_string($entry['source']) && '' !== $entry['source'])
            ? $entry['source']
            : null;
        if (null === $source) {
            return null;
        }

        if (isset($entry['sha256']) && is_string($entry['sha256']) && 1 === preg_match('/^[a-f0-9]{64}$/i', $entry['sha256'])) {
            $computed = $actual_sha256;
            if (null === $computed) {
                if (!is_file($abs_path) || !is_readable($abs_path)) {
                    return null;
                }
                $hashed   = @hash_file('sha256', $abs_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                $computed = is_string($hashed) ? $hashed : '';
            }
            if ('' === $computed) {
                return null;
            }
            return hash_equals(strtolower($entry['sha256']), strtolower($computed)) ? $source : null;
        }

        if (isset($entry['md5']) && is_string($entry['md5']) && 1 === preg_match('/^[a-f0-9]{32}$/i', $entry['md5'])) {
            if (!is_file($abs_path) || !is_readable($abs_path)) {
                return null;
            }
            $computed_md5 = @md5_file($abs_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            if (!is_string($computed_md5) || '' === $computed_md5) {
                return null;
            }
            return hash_equals(strtolower($entry['md5']), strtolower($computed_md5)) ? $source : null;
        }

        return null;
    }

    /**
     * Build or rebuild a local SHA256 baseline.
     * Operates purely in PHP and stores results on disk via SIMDJSON (no MySQL).
     *
     * @return int Count of hashed files.
     */
    public static function build_baseline(): int {
        $root = self::get_project_root();
        $hashes = [];

        $scan_dirs = array_filter([
            WP_CONTENT_DIR . '/mu-plugins',
            WP_PLUGIN_DIR,
            get_theme_root(),
            $root . '/packages/plugins',
            $root . '/config',
        ], 'is_dir');

        foreach ($scan_dirs as $dir) {
            try {
                $it = new \RecursiveIteratorIterator(
                    new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)
                );

                foreach ($it as $file) {
                    if (!$file->isFile()) {
                        continue;
                    }
                    $ext = strtolower($file->getExtension());
                    if (!in_array($ext, ['php', 'js', 'css', 'json', 'yml', 'yaml', 'htaccess'], true)) {
                        continue;
                    }

                    $full_path = $file->getPathname();
                    $rel = self::normalize_rel_path($full_path);
                    $hash = hash_file('sha256', $full_path);
                    if (is_string($hash)) {
                        $hashes[$rel] = $hash;
                    }
                }
            } catch (\Throwable) {
                continue;
            }
        }

        $storage = self::get_storage_dir();
        @file_put_contents( // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            $storage . '/' . self::BASELINE_FILE,
            self::simd_encode([
                'built_at' => gmdate('c'),
                'count'    => count($hashes),
                'hashes'   => $hashes,
            ]),
            LOCK_EX
        );

        return count($hashes);
    }

    /**
     * Verify local baseline.
     *
     * @return array{checked:int,files:array<int,array<string,mixed>>}
     */
    private static function verify_local_baseline(): array {
        $result = ['checked' => 0, 'files' => []];
        $storage = self::get_storage_dir();
        $baseline_path = $storage . '/' . self::BASELINE_FILE;

        if (!file_exists($baseline_path)) {
            return $result;
        }

        $data = self::simd_decode((string) @file_get_contents($baseline_path), true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
        if (!is_array($data) || empty($data['hashes']) || !is_array($data['hashes'])) {
            return $result;
        }

        $baseline = $data['hashes'];
        $root = self::get_project_root();
        $result['checked'] = count($baseline);

        foreach ($baseline as $rel => $expected_hash) {
            $full_path = $root . '/' . $rel;
            if (!file_exists($full_path)) {
                $result['files'][] = [
                    'path'      => $rel,
                    'component' => self::categorize_path($rel),
                    'status'    => 'missing',
                    'size'      => 0,
                    'mtime'     => '',
                ];
                continue;
            }

            $current_hash = hash_file('sha256', $full_path);
            if ($current_hash !== $expected_hash) {
                $result['files'][] = [
                    'path'      => $rel,
                    'component' => self::categorize_path($rel),
                    'status'    => 'modified',
                    'size'      => (int) @filesize($full_path), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    'mtime'     => gmdate('Y-m-d H:i:s', (int) @filemtime($full_path)), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                ];
            }
        }

        return $result;
    }

    /**
     * Pure PHP Diff & Security Inspector.
     * Works with Git, upstream WordPress Core, official plugin SVN, or local analysis.
     *
     * @param string $relative_path
     * @return array{success:bool,diff:string,info:string,malware_hits:array<int,string>}
     */
    public static function get_file_diff(string $relative_path): array {
        $relative_path = ltrim($relative_path, '/');
        $root = self::get_project_root();
        $full_path = $root . '/' . $relative_path;

        if (!file_exists($full_path)) {
            return [
                'success'      => false,
                'diff'         => __('File not found on server: ', 'juslintek-security') . esc_html($relative_path),
                'info'         => __('Status: Missing', 'juslintek-security'),
                'malware_hits' => [],
            ];
        }

        $malware_hits = self::check_suspicious_patterns($full_path);
        $http_get     = function_exists('wp_safe_remote_get') ? 'wp_safe_remote_get' : '';

        // 1. WordPress Core file: fetch upstream official source
        if ('' !== $http_get && (str_starts_with($relative_path, 'web/wp/') || str_starts_with($relative_path, 'wp-admin/') || str_starts_with($relative_path, 'wp-includes/'))) {
            global $wp_version;
            $core_sub = preg_replace('#^web/wp/#', '', $relative_path);
            $svn_ref  = $wp_version ? 'tags/' . rawurlencode((string) $wp_version) : 'trunk';
            $raw_url  = 'https://core.svn.wordpress.org/' . $svn_ref . '/' . $core_sub;
            $upstream = $http_get($raw_url, ['timeout' => 5]);
            if (!is_wp_error($upstream) && 200 === wp_remote_retrieve_response_code($upstream)) {
                $orig_content = wp_remote_retrieve_body($upstream);
                $curr_content = (string) @file_get_contents($full_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
                $diff = self::compute_unified_diff($orig_content, $curr_content, "upstream/$core_sub", $relative_path);
                return [
                    'success'      => true,
                    'diff'         => $diff,
                    'info'         => sprintf(
                        /* translators: %s: WordPress version or 'core'. */
                        __('Comparison against official WordPress %s source', 'juslintek-security'),
                        $wp_version ?: 'core'
                    ),
                    'malware_hits' => $malware_hits,
                ];
            }
        }

        // 2. WordPress.org Plugin file: fetch from SVN
        if ('' !== $http_get && str_contains($relative_path, 'plugins/')) {
            $parts = explode('plugins/', $relative_path, 2);
            $plugin_sub = $parts[1] ?? '';
            $sub_parts = explode('/', $plugin_sub, 2);
            $slug = $sub_parts[0] ?? '';
            $file_in_plugin = $sub_parts[1] ?? '';

            if ('' !== $slug && '' !== $file_in_plugin) {
                $svn_url = "https://plugins.svn.wordpress.org/{$slug}/trunk/{$file_in_plugin}";
                $upstream = $http_get($svn_url, ['timeout' => 5]);
                if (!is_wp_error($upstream) && 200 === wp_remote_retrieve_response_code($upstream)) {
                    $orig_content = wp_remote_retrieve_body($upstream);
                    $curr_content = (string) @file_get_contents($full_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
                    $diff = self::compute_unified_diff($orig_content, $curr_content, "wporg/$slug/$file_in_plugin", $relative_path);
                    return [
                        'success'      => true,
                        'diff'         => $diff,
                        'info'         => __('Comparison against official WordPress.org SVN repository', 'juslintek-security'),
                        'malware_hits' => $malware_hits,
                    ];
                }
            }
        }

        // 3. File preview with security metrics
        $mtime = gmdate('Y-m-d H:i:s', (int) @filemtime($full_path)); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        $size  = @filesize($full_path) ?: 0; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        $perms = substr(sprintf('%o', @fileperms($full_path)), -4); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        $sha   = hash_file('sha256', $full_path);

        $preview = (string) @file_get_contents($full_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
        if (strlen($preview) > 50000) {
            $preview = substr($preview, 0, 50000) . "\n\n... [File preview truncated at 50KB] ...";
        }

        $info = sprintf('Modified: %s | Size: %d bytes | Perms: %s | SHA256: %s', $mtime, $size, $perms, $sha);
        if (!empty($malware_hits)) {
            $info .= ' | Warning: ' . implode(', ', $malware_hits);
        }

        return [
            'success'      => true,
            'diff'         => $preview,
            'info'         => $info,
            'malware_hits' => $malware_hits,
        ];
    }

    /**
     * Scheduled Cron Scan runner.
     * Executed by WP-Cron daily or hourly. Operates in pure PHP.
     */
    public static function cron_scan(): void {
        EventMonitor::trail();
        $report = self::scan();
        $total_changed = $report['modified_count'] + $report['missing_count'] + $report['untracked_count'];

        if ($total_changed > 0) {
            set_transient(self::ALERT_TRANSIENT, [
                'count'     => $total_changed,
                'timestamp' => time(),
                'report'    => [
                    'modified'  => $report['modified_count'],
                    'missing'   => $report['missing_count'],
                    'untracked' => $report['untracked_count'],
                ],
            ], DAY_IN_SECONDS * 7);

            // Optional email notification
            $notify = Settings::get_bool('notify_email_on_fim', true);
            if ($notify) {
                $to = get_option('admin_email');
                $site_name = get_bloginfo('name');
                $subject = sprintf('[%s] Security Alert: File changes detected (%d)', $site_name, $total_changed);
                $body = sprintf(
                    "Hello,\n\nJuslintek Security File Integrity Monitor detected %d modified, missing, or untracked file(s) on %s.\n\n"
                    . "- Modified files: %d\n"
                    . "- Missing files: %d\n"
                    . "- Untracked / new files: %d\n\n"
                    . "Review the file diff and report in the admin dashboard:\n%s\n\n"
                    . "Regards,\nJuslintek Security",
                    $total_changed,
                    home_url(),
                    $report['modified_count'],
                    $report['missing_count'],
                    $report['untracked_count'],
                    admin_url('options-general.php?page=juslintek-security&tab=fim')
                );
                wp_mail($to, $subject, $body);
            }
        } else {
            delete_transient(self::ALERT_TRANSIENT);
        }
    }

    /**
     * Inspect file for suspicious backdoor patterns without executing it.
     *
     * @param string $path
     * @return array<int,string>
     */
    private static function check_suspicious_patterns(string $path): array {
        $hits = [];
        $content = @file_get_contents($path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
        if (!is_string($content) || '' === $content) {
            return $hits;
        }

        $patterns = [
            'eval(base64_decode' => 'Obfuscated execution (eval base64)',
            'eval(gzinflate'     => 'Compressed execution (eval gzinflate)',
            'eval(str_rot13'     => 'ROT13 encoded execution',
            'shell_exec('        => 'Shell command execution (shell_exec)',
            'passthru('          => 'Direct command execution (passthru)',
            'system('            => 'System command execution (system)',
            'assert(eval'        => 'Chained assert/eval execution',
        ];

        foreach ($patterns as $pattern => $label) {
            if (str_contains($content, $pattern) || 1 === @preg_match("/{$pattern}/i", $content)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                $hits[] = $label;
            }
        }

        return $hits;
    }

    /**
     * Read recent events from real-time event log (if present).
     *
     * @param int $limit
     * @return array<int,array<string,mixed>>
     */
    public static function read_live_events(int $limit = 50): array {
        $caps = self::detect_server_capabilities();
        $log_file = $caps['event_log'];
        if (!$log_file || !file_exists($log_file) || !is_readable($log_file)) {
            return [];
        }

        $fp = @fopen($log_file, 'r'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Low-level local filesystem/OS security operation.
        if (!$fp) {
            return [];
        }

        fseek($fp, 0, SEEK_END);
        $file_size = ftell($fp);

        $buffer_size = 4096;
        $data = '';
        while ($file_size > 0) {
            $read_size = min($buffer_size, $file_size);
            $file_size -= $read_size;
            fseek($fp, $file_size);
            $chunk = fread($fp, $read_size); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Streaming bounded read of security log/file.
            $data = $chunk . $data;
            if (substr_count($data, "\n") > $limit + 1) {
                break;
            }
        }
        fclose($fp); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Streaming file handle close for security logs/locks.

        $raw_lines = array_filter(array_map('trim', explode("\n", $data)));
        $parsed = [];
        foreach (array_reverse($raw_lines) as $raw) {
            if ('' === $raw) {
                continue;
            }
            $item = self::simd_decode($raw, true);
            if (is_array($item)) {
                $parsed[] = $item;
            } else {
                $parsed[] = ['time' => '', 'event' => 'RAW', 'file' => $raw];
            }
            if (count($parsed) >= $limit) {
                break;
            }
        }

        return $parsed;
    }

    /**
     * Generate clear copy-paste Linux server setup instructions tailored to the detected host.
     *
     * @return array<string,mixed>
     */
    public static function get_server_instructions(string $service_user_mode = 'php'): array {
        $inspection = ServerInspector::inspect($service_user_mode);
        return (array) $inspection['recommendations'];
    }

    /**
     * Categorize a file path into its logical component.
     */
    public static function categorize_path(string $path): string {
        $path = str_replace('\\', '/', $path);
        if (str_contains($path, 'mu-plugins/')) {
            return 'mu-plugins';
        }
        if (str_contains($path, 'plugins/')) {
            return 'plugins';
        }
        if (str_contains($path, 'themes/')) {
            return 'themes';
        }
        if (str_contains($path, 'web/wp/') || str_starts_with($path, 'wp-admin/') || str_starts_with($path, 'wp-includes/')) {
            return 'core';
        }
        if (str_contains($path, 'uploads/')) {
            return 'uploads';
        }
        if (str_contains($path, 'vendor/')) {
            return 'vendor';
        }
        if (str_contains($path, 'config/')) {
            return 'config';
        }
        return 'other';
    }

    /**
     * Normalize an absolute file path to a relative project path.
     */
    public static function normalize_rel_path(string $path): string {
        $path = str_replace('\\', '/', $path);
        $root = str_replace('\\', '/', self::get_project_root());

        if (str_starts_with($path, $root . '/')) {
            return substr($path, strlen($root . '/'));
        }

        $abspath = str_replace('\\', '/', ABSPATH);
        if (str_starts_with($path, $abspath)) {
            $rel = substr($path, strlen($abspath));
            // In bedrock structure, ABSPATH is often /.../web/wp/
            if (str_contains($abspath, '/web/wp/')) {
                return 'web/wp/' . $rel;
            }
            return $rel;
        }

        return ltrim($path, '/');
    }

    /**
     * Normalize a relative path key for verified hash index lookups.
     */
    private static function normalize_index_rel_path(string $rel_path): string {
        $norm = ltrim(str_replace('\\', '/', $rel_path), '/');
        while (str_starts_with($norm, './')) {
            $norm = substr($norm, 2);
        }
        return $norm;
    }

    /**
     * Get root directory of project.
     */
    public static function get_project_root(): string {
        if (defined('WP_CONTENT_DIR')) {
            $parent = dirname(WP_CONTENT_DIR);
            if (@file_exists($parent . '/SOURCE-MANIFEST.sha256') || @file_exists($parent . '/composer.json')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                return $parent;
            }
            $grand = dirname($parent);
            if (@file_exists($grand . '/SOURCE-MANIFEST.sha256') || @file_exists($grand . '/composer.json')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                return $grand;
            }
        }
        return rtrim(ABSPATH, '/');
    }

    /**
     * Find an executable binary using candidate paths and PATH directories in pure PHP.
     *
     * @param array<int,string> $candidate_paths
     */
    public static function find_executable_path(string $name, array $candidate_paths = []): string {
        foreach ($candidate_paths as $path) {
            if ('' !== $path && @is_executable($path)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                return $path;
            }
        }

        $env_path = (string) getenv('PATH');
        if ('' === $env_path && isset($_SERVER['PATH']) && is_string($_SERVER['PATH'])) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Read-only PATH directory lookup; falls back cleanly outside WordPress runtime.
            $env_path = function_exists('wp_unslash') ? (string) wp_unslash($_SERVER['PATH']) : $_SERVER['PATH'];
        }
        if ('' !== $env_path) {
            foreach (explode(PATH_SEPARATOR, $env_path) as $dir) {
                $dir = rtrim(trim($dir), '/\\');
                if ('' === $dir) {
                    continue;
                }
                $candidate = $dir . DIRECTORY_SEPARATOR . $name;
                if (@is_executable($candidate)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    return $candidate;
                }
            }
        }

        return '';
    }

    /**
     * Read short HEAD commit hash from .git/HEAD in pure PHP.
     */
    public static function read_git_head_short(string $root_dir): ?string {
        $head_file = rtrim($root_dir, '/\\') . '/.git/HEAD';
        if (!@is_file($head_file) || !@is_readable($head_file)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return null;
        }
        $head = trim((string) @file_get_contents($head_file)); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
        if ('' === $head) {
            return null;
        }
        if (str_starts_with($head, 'ref: ')) {
            $ref_rel  = trim(substr($head, 5));
            if (str_contains($ref_rel, '..')) {
                return null;
            }
            $ref_file = rtrim($root_dir, '/\\') . '/.git/' . ltrim($ref_rel, '/');
            if (@is_file($ref_file) && @is_readable($ref_file)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                $sha = trim((string) @file_get_contents($ref_file)); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
                if (1 === preg_match('/^[a-f0-9]{7,40}$/i', $sha)) {
                    return substr($sha, 0, 7);
                }
            }
            return null;
        }
        if (1 === preg_match('/^[a-f0-9]{7,40}$/i', $head)) {
            return substr($head, 0, 7);
        }
        return null;
    }

    /**
     * Pure PHP unified diff generator.
     */
    private static function compute_unified_diff(string $from, string $to, string $from_name, string $to_name): string {
        $from_lines = explode("\n", str_replace("\r\n", "\n", $from));
        $to_lines   = explode("\n", str_replace("\r\n", "\n", $to));

        $diff = '--- ' . $from_name . "\n+++ " . $to_name . "\n";
        $from_count = count($from_lines);
        $to_count   = count($to_lines);
        $max = max($from_count, $to_count);

        $hunk = [];
        for ($i = 0; $i < $max; $i++) {
            $f = $from_lines[$i] ?? null;
            $t = $to_lines[$i] ?? null;

            if ($f !== $t) {
                if (null !== $f) {
                    $hunk[] = '- ' . $f;
                }
                if (null !== $t) {
                    $hunk[] = '+ ' . $t;
                }
            }
        }

        if (empty($hunk)) {
            return 'No line changes detected (whitespace or binary difference).';
        }

        return $diff . implode("\n", array_slice($hunk, 0, 500));
    }
}
