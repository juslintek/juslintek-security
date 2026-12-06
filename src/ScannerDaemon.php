<?php declare(strict_types=1);

namespace Juslintek\Security;

defined('ABSPATH') || exit;

/**
 * Self-monitoring, low-priority, 3-tier background malware scanner daemon.
 *
 * Tier 1 (`cli_daemon`): Detached low-priority PHP CLI worker (`nice -n 19`, `ionice -c3`)
 *   with flock mutex, Unix domain socket IPC, CPU/memory throttling, and 12h TTL recycling.
 * Tier 2 (`loopback_worker`): Non-blocking HMAC-signed HTTP loopback tick when CLI spawning is unavailable.
 * Tier 3 (`cron_slice`): Bounded WP-Cron scan slices when both CLI and loopback are unavailable.
 */
final class ScannerDaemon {

    public const CRON_HOOK   = 'juslintek_security_daemon_watchdog';
    public const LOCK_FILE   = 'daemon.lock';
    public const STATUS_FILE = 'daemon-status.json';
    public const STOP_FILE   = 'daemon-stop';
    public const SECRET_FILE = 'daemon-secret.key';
    public const SOCKET_FILE = 'scanner.sock';

    private const MAX_TTL_SECONDS         = 43200;
    private const HEARTBEAT_STALE_SECONDS = 90;

    /**
     * Return live daemon status reconciled against lock files, PIDs, and capabilities.
     *
     * @return array<string,mixed>
     */
    public static function get_status(?string $storage_dir = null): array {
        $storage        = self::resolve_storage_dir($storage_dir);
        $data           = self::read_status_file($storage);
        $locked         = self::is_locked($storage);
        $stop_requested = @file_exists($storage . '/' . self::STOP_FILE); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        $caps           = FileIntegrity::get_shell_capabilities();
        $php_cli        = self::get_php_cli_binary();
        $settings       = self::read_settings();

        if (!empty($caps['can_background_cli']) && '' !== $php_cli) {
            $recommended_tier = 'cli_daemon';
        } elseif ($settings['allow_loopback'] && !empty($caps['loopback_capable'])) {
            $recommended_tier = 'loopback_worker';
        } else {
            $recommended_tier = 'cron_slice';
        }

        $pid          = isset($data['pid']) ? (int) $data['pid'] : 0;
        $state        = isset($data['state']) && is_string($data['state']) && '' !== $data['state'] ? $data['state'] : 'stopped';
        $tier         = isset($data['tier']) && is_string($data['tier']) && '' !== $data['tier'] ? $data['tier'] : $recommended_tier;
        $heartbeat_at = isset($data['heartbeat_at']) && is_string($data['heartbeat_at']) ? $data['heartbeat_at'] : '';
        $hb_ts        = '' !== $heartbeat_at ? strtotime($heartbeat_at) : false;
        $hb_age       = false !== $hb_ts ? max(0, time() - $hb_ts) : null;

        $running = false;
        if ($locked) {
            $running = true;
            if ('stopped' === $state) {
                $state = 'running';
            }
        } elseif (
            'loopback_worker' === $tier
            && !$stop_requested
            && in_array($state, ['running', 'sleeping', 'scanning'], true)
            && null !== $hb_age
            && $hb_age <= self::HEARTBEAT_STALE_SECONDS
        ) {
            $running = true;
        } elseif (in_array($state, ['running', 'sleeping', 'scanning'], true)) {
            $pid_alive = $pid > 0 && self::is_pid_running($pid);
            $hb_dead   = null === $hb_age || $hb_age > (self::HEARTBEAT_STALE_SECONDS * 2);
            if ('cli_daemon' === $tier || !$pid_alive || $hb_dead) {
                $state   = 'stopped';
                $running = false;
            }
        }

        return array_merge(
            $data,
            $settings,
            [
                'running'          => $running,
                'state'            => $state,
                'tier'             => $tier,
                'recommended_tier' => $recommended_tier,
                'locked'           => $locked,
                'stop_requested'   => $stop_requested,
                'socket_available' => @file_exists($storage . '/' . self::SOCKET_FILE), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                'capabilities'     => $caps,
                'php_cli'          => $php_cli,
                'pid'              => $pid,
                'heartbeat_at'     => $heartbeat_at,
                'heartbeat_age'    => $hb_age,
                'storage_dir'      => $storage,
            ]
        );
    }

    /**
     * Start the background scanner daemon using the highest available execution tier.
     *
     * @return array<string,mixed>
     */
    public static function start(?string $storage_dir = null, ?bool $enable_autostart = null, ?string $project_root = null): array {
        $storage = self::resolve_storage_dir($storage_dir);
        $root    = self::resolve_project_root($project_root);
        self::ensure_hardened_dir($storage);

        $stop_file = $storage . '/' . self::STOP_FILE;
        if (@file_exists($stop_file)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            @unlink($stop_file); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
        }

        if (null !== $enable_autostart && function_exists('get_option') && function_exists('update_option')) {
            $stored = get_option(Settings::OPTION, []);
            $stored = is_array($stored) ? $stored : [];

            $stored['daemon_autostart'] = $enable_autostart ? 1 : 0;
            $stored['scanner_mode']     = $enable_autostart ? 'process' : (string) ($stored['scanner_mode'] ?? 'cron');
            update_option(Settings::OPTION, $stored);

            if ($enable_autostart && function_exists('wp_schedule_event') && function_exists('wp_next_scheduled') && !wp_next_scheduled(self::CRON_HOOK)) {
                wp_schedule_event(time() + 300, 'juslintek_security_five_minutes', self::CRON_HOOK);
            }
        }

        if (self::is_locked($storage)) {
            return [
                'success'         => true,
                'already_running' => true,
                'status'          => self::get_status($storage),
            ];
        }

        $caps      = FileIntegrity::get_shell_capabilities();
        $php_cli   = self::get_php_cli_binary();
        $settings  = self::read_settings();
        $cli_error = '';

        // Tier 1: Detached low-priority PHP CLI daemon.
        if (!empty($caps['can_background_cli']) && '' !== $php_cli) {
            $worker = dirname(__DIR__) . '/bin/daemon-worker.php';
            if (@is_file($worker)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                $cmd_parts = [];
                if ('/' === DIRECTORY_SEPARATOR) {
                    if (self::command_exists('nice')) {
                        $cmd_parts[] = 'nice -n 19';
                    }
                    if (self::command_exists('ionice')) {
                        $cmd_parts[] = 'ionice -c3';
                    }
                }
                $cmd_parts[] = escapeshellarg($php_cli);
                $cmd_parts[] = escapeshellarg($worker);
                $cmd_parts[] = '--root=' . escapeshellarg($root);
                $cmd_parts[] = '--storage=' . escapeshellarg($storage);

                $spawned = FileIntegrity::spawn_detached_command(implode(' ', $cmd_parts), $storage . '/daemon.log');
                if ($spawned) {
                    $started = false;
                    for ($i = 0; $i < 6; ++$i) {
                        usleep(100000);
                        if (self::is_locked($storage)) {
                            $started = true;
                            break;
                        }
                        $st  = self::read_status_file($storage);
                        $pid = isset($st['pid']) ? (int) $st['pid'] : 0;
                        if ($pid > 0 && self::is_pid_running($pid)) {
                            $started = true;
                            break;
                        }
                    }

                    if ($started) {
                        return [
                            'success' => true,
                            'tier'    => 'cli_daemon',
                            'status'  => self::get_status($storage),
                        ];
                    }
                    $cli_error = 'CLI daemon exited before confirming lock.';
                } else {
                    $cli_error = 'Failed to spawn background CLI daemon.';
                }
            } else {
                $cli_error = 'Daemon worker script not found.';
            }
        }

        // Tier 2: HMAC-signed HTTP loopback worker.
        if ($settings['allow_loopback'] && !empty($caps['loopback_capable'])) {
            self::ensure_secret($storage);
            if (self::dispatch_loopback_tick($storage, $root, ['mode' => 'cycle'])) {
                self::write_status_file(
                    $storage,
                    [
                        'state'          => 'running',
                        'running'        => true,
                        'tier'           => 'loopback_worker',
                        'executor'       => 'http_loopback',
                        'started_at'     => gmdate('c'),
                        'heartbeat_at'   => gmdate('c'),
                        'stop_requested' => false,
                        'last_error'     => $cli_error,
                    ]
                );

                return [
                    'success' => true,
                    'tier'    => 'loopback_worker',
                    'status'  => self::get_status($storage),
                ];
            }
        }

        // Tier 3: Bounded WP-Cron slice fallback.
        $now = gmdate('c');
        self::write_status_file(
            $storage,
            [
                'tier'           => 'cron_slice',
                'executor'       => 'wp_cron',
                'state'          => 'sleeping',
                'running'        => false,
                'heartbeat_at'   => $now,
                'stop_requested' => false,
                'last_error'     => $cli_error,
            ]
        );

        $report = MalwareScanner::scan(
            null,
            [
                'time_budget'  => 8.0,
                'project_root' => $root,
                'storage_dir'  => $storage,
                'stop_file'    => $stop_file,
            ]
        );

        self::write_status_file(
            $storage,
            [
                'tier'              => 'cron_slice',
                'executor'          => 'wp_cron',
                'state'             => !empty($report['aborted']) ? 'stopped' : 'sleeping',
                'running'           => false,
                'heartbeat_at'      => gmdate('c'),
                'last_completed_at' => gmdate('c'),
                'current_file'      => '',
                'current_phase'     => 'idle',
                'scanned_total'     => (int) ($report['scanned'] ?? 0),
                'findings_count'    => (int) ($report['counts']['total'] ?? count((array) ($report['findings'] ?? []))),
                'live_findings'     => array_slice((array) ($report['findings'] ?? []), 0, 25),
            ]
        );

        if (function_exists('wp_schedule_single_event')) {
            wp_schedule_single_event(time() + 1, self::CRON_HOOK);
        }

        return [
            'success' => true,
            'tier'    => 'cron_slice',
            'report'  => $report,
            'status'  => self::get_status($storage),
        ];
    }

    /**
     * Request graceful shutdown of the daemon and optionally disable autostart.
     *
     * @return array<string,mixed>
     */
    public static function stop(?string $storage_dir = null, bool $disable_autostart = false): array {
        $storage = self::resolve_storage_dir($storage_dir);
        self::ensure_hardened_dir($storage);

        self::atomic_write($storage . '/' . self::STOP_FILE, gmdate('c'));

        if ($disable_autostart && function_exists('update_option') && function_exists('get_option')) {
            $opt = get_option(Settings::OPTION, []);
            $opt = is_array($opt) ? $opt : [];

            $opt['daemon_autostart'] = 0;
            if ('process' === ($opt['scanner_mode'] ?? '')) {
                $opt['scanner_mode'] = 'cron';
            }
            update_option(Settings::OPTION, $opt);

            if (function_exists('wp_clear_scheduled_hook')) {
                wp_clear_scheduled_hook(self::CRON_HOOK);
            }
        }

        $sock_path = $storage . '/' . self::SOCKET_FILE;
        if (@file_exists($sock_path)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            self::send_socket_command('stop', $storage, 0.5);
        }

        $status_data = self::read_status_file($storage);
        $pid         = isset($status_data['pid']) ? (int) $status_data['pid'] : 0;
        if ($pid > 0 && self::is_pid_running($pid) && FileIntegrity::is_php_function_callable('posix_kill')) {
            @posix_kill($pid, 15); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level POSIX signal delivery.
        }

        if (!self::is_locked($storage) && @file_exists($sock_path)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            @unlink($sock_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
        }

        $autostart = $disable_autostart
            ? false
            : (function_exists('get_option') ? Settings::get_bool('daemon_autostart', false) : (bool) ($status_data['autostart'] ?? false));

        self::write_status_file(
            $storage,
            [
                'state'          => 'stopped',
                'running'        => false,
                'stop_requested' => true,
                'autostart'      => $autostart,
                'stopped_at'     => gmdate('c'),
            ]
        );

        return [
            'success' => true,
            'status'  => self::get_status($storage),
        ];
    }

    /**
     * Watchdog guard that restarts the daemon when autostart is enabled and no worker is active.
     *
     * @return array<string,mixed>
     */
    public static function ensure_running(?string $storage_dir = null, ?string $project_root = null): array {
        $storage   = self::resolve_storage_dir($storage_dir);
        $autostart = function_exists('get_option') ? Settings::get_bool('daemon_autostart', false) : false;

        if (!$autostart || @file_exists($storage . '/' . self::STOP_FILE)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return [
                'started' => false,
                'reason'  => 'disabled_or_stopped',
            ];
        }

        if (self::is_locked($storage)) {
            return [
                'started' => false,
                'reason'  => 'already_running',
            ];
        }

        $st = self::read_status_file($storage);
        if ('loopback_worker' === ($st['tier'] ?? '')) {
            $hb_ts = isset($st['heartbeat_at']) ? strtotime((string) $st['heartbeat_at']) : false;
            if (false !== $hb_ts && (time() - $hb_ts) <= self::HEARTBEAT_STALE_SECONDS) {
                return [
                    'started' => false,
                    'reason'  => 'already_running',
                ];
            }
        }

        $res = self::start($storage, null, $project_root);

        return [
            'started' => !empty($res['success']),
            'result'  => $res,
        ];
    }

    /**
     * Run the long-lived CLI daemon loop with lock, nice priority, signals, IPC socket, and CPU/RAM caps.
     *
     * @param array<string,mixed> $options
     */
    public static function run_cli_loop(array $options = []): void {
        $storage = self::resolve_storage_dir(isset($options['storage_dir']) ? (string) $options['storage_dir'] : null);
        $root    = self::resolve_project_root(isset($options['project_root']) ? (string) $options['project_root'] : null);
        self::ensure_hardened_dir($storage);

        $lock_fp = self::acquire_lock($storage);
        if (null === $lock_fp) {
            return;
        }

        $settings      = self::read_settings();
        $cpu_limit_pct = isset($options['cpu_limit_pct'])
            ? max(10, min(80, (int) $options['cpu_limit_pct']))
            : $settings['cpu_limit_pct'];
        $mem_limit_mb  = isset($options['memory_limit_mb'])
            ? max(32, min(512, (int) $options['memory_limit_mb']))
            : $settings['memory_limit_mb'];
        $interval_sec  = isset($options['interval_sec'])
            ? max(0, (int) $options['interval_sec'])
            : $settings['interval_sec'];
        $max_cycles    = isset($options['max_cycles']) ? max(0, (int) $options['max_cycles']) : 0;
        $idle_sleep_ms = isset($options['idle_sleep_ms']) ? max(10, (int) $options['idle_sleep_ms']) : 500;

        $pid       = (int) getmypid();
        $stop_file = $storage . '/' . self::STOP_FILE;
        $sock_path = $storage . '/' . self::SOCKET_FILE;

        if (FileIntegrity::is_php_function_callable('proc_nice')) {
            @proc_nice(19); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level process priority adjustment.
        }

        $should_stop = false;
        if (FileIntegrity::is_php_function_callable('pcntl_signal')) {
            if (FileIntegrity::is_php_function_callable('pcntl_async_signals')) {
                pcntl_async_signals(true);
            }
            $sig_handler = static function () use (&$should_stop): void {
                $should_stop = true;
            };
            @pcntl_signal(defined('SIGTERM') ? SIGTERM : 15, $sig_handler); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level POSIX signal registration.
            @pcntl_signal(defined('SIGINT') ? SIGINT : 2, $sig_handler); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level POSIX signal registration.
        }

        self::write_status_file(
            $storage,
            [
                'pid'            => $pid,
                'tier'           => 'cli_daemon',
                'executor'       => 'php_cli',
                'state'          => 'running',
                'running'        => true,
                'stop_requested' => false,
                'started_at'     => gmdate('c'),
                'heartbeat_at'   => gmdate('c'),
                'cycles'         => 0,
            ]
        );

        $server_sock = null;
        if (FileIntegrity::is_php_function_callable('stream_socket_server')) {
            if (@file_exists($sock_path)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                @unlink($sock_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
            }
            $errno  = 0;
            $errstr = '';
            $sock   = @stream_socket_server('unix://' . $sock_path, $errno, $errstr); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Local Unix IPC socket setup.
            if (is_resource($sock)) {
                $server_sock = $sock;
                @stream_set_blocking($server_sock, false); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Non-blocking socket IPC.
                @chmod($sock_path, 0600); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Low-level local filesystem/OS security operation.
            }
        }

        $started_ts     = time();
        $next_scan_at   = 0;
        $cycles         = 0;
        $immediate_scan = false;
        $last_hb_ts     = time();
        $recycling      = false;

        $service_socket = static function () use ($server_sock, $storage, $pid, &$immediate_scan, &$should_stop): void {
            self::poll_socket($server_sock, $storage, $pid, $immediate_scan, $should_stop);
        };

        try {
            while (true) {
                if (FileIntegrity::is_php_function_callable('pcntl_signal_dispatch') && !FileIntegrity::is_php_function_callable('pcntl_async_signals')) {
                    pcntl_signal_dispatch();
                }

                if ($should_stop || @file_exists($stop_file)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    break;
                }

                if ((time() - $started_ts) >= self::MAX_TTL_SECONDS || (memory_get_usage(true) / 1048576) > $mem_limit_mb) {
                    $recycling = true;
                    break;
                }

                if ($immediate_scan || time() >= $next_scan_at) {
                    $immediate_scan = false;
                    $rusage_prev    = function_exists('getrusage') ? @getrusage() : null; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level CPU accounting.
                    $wall_prev      = microtime(true);

                    self::write_status_file(
                        $storage,
                        [
                            'state'         => 'scanning',
                            'running'       => true,
                            'heartbeat_at'  => gmdate('c'),
                            'current_phase' => 'inspecting',
                            'current_file'  => '',
                            'live_scanned'  => 0,
                            'live_skipped'  => 0,
                        ]
                    );

                    $report = MalwareScanner::scan(
                        null,
                        [
                            'project_root'      => $root,
                            'storage_dir'       => $storage,
                            'deep'              => false,
                            'time_budget'       => 30.0,
                            'stop_file'         => $stop_file,
                            'progress_callback' => static function (array $prog) use ($storage, $service_socket): void {
                                self::write_scan_progress($storage, $prog);
                                $service_socket();
                            },
                        ]
                    );

                    self::throttle_cpu_usage(is_array($rusage_prev) ? $rusage_prev : null, $wall_prev, $cpu_limit_pct);

                    ++$cycles;
                    $next_scan_at     = time() + $interval_sec;
                    $last_hb_ts       = time();
                    $stopped_mid_scan = $should_stop || !empty($report['aborted']) || @file_exists($stop_file); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                    $completed_stop   = $stopped_mid_scan || ($max_cycles > 0 && $cycles >= $max_cycles);

                    self::write_status_file(
                        $storage,
                        [
                            'state'             => $completed_stop ? 'stopped' : 'sleeping',
                            'running'           => !$completed_stop,
                            'cycles'            => $cycles,
                            'last_completed_at' => gmdate('c'),
                            'heartbeat_at'      => gmdate('c'),
                            'current_file'      => '',
                            'current_phase'     => 'idle',
                            'scanned_total'     => (int) ($report['scanned'] ?? 0),
                            'findings_count'    => (int) ($report['counts']['total'] ?? count((array) ($report['findings'] ?? []))),
                            'live_findings'     => array_slice((array) ($report['findings'] ?? []), 0, 25),
                            'next_scan_at'      => gmdate('c', $next_scan_at),
                        ]
                    );

                    if ($completed_stop) {
                        break;
                    }
                }

                if (is_resource($server_sock)) {
                    $read   = [$server_sock];
                    $write  = null;
                    $except = null;
                    $sec    = intdiv($idle_sleep_ms, 1000);
                    $usec   = ($idle_sleep_ms % 1000) * 1000;
                    $ready  = @stream_select($read, $write, $except, $sec, $usec); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Non-blocking socket poll.
                    if (false !== $ready && $ready > 0) {
                        $service_socket();
                    }
                } else {
                    usleep($idle_sleep_ms * 1000);
                }

                if ((time() - $last_hb_ts) >= 5) {
                    $last_hb_ts = time();
                    self::write_status_file(
                        $storage,
                        [
                            'state'        => 'sleeping',
                            'running'      => true,
                            'heartbeat_at' => gmdate('c'),
                        ]
                    );
                }
            }
        } finally {
            if (is_resource($server_sock)) {
                @fclose($server_sock); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Local Unix IPC socket close.
            }
            if (@file_exists($sock_path)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                @unlink($sock_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
            }

            $stopped     = $should_stop || @file_exists($stop_file); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            $final_state = ($recycling && !$stopped) ? 'recycling' : 'stopped';

            self::write_status_file(
                $storage,
                [
                    'state'         => $final_state,
                    'running'       => false,
                    'current_file'  => '',
                    'current_phase' => 'idle',
                    'heartbeat_at'  => gmdate('c'),
                ]
            );

            self::release_lock($lock_fp);
        }
    }

    /**
     * Sign loopback tick parameters using the per-site HMAC secret.
     */
    public static function sign_loopback_params(int $ts, string $nonce, string $storage_dir): string {
        $storage = self::resolve_storage_dir($storage_dir);
        $secret  = self::ensure_secret($storage);

        return hash_hmac('sha256', $ts . '|' . $nonce, $secret);
    }

    /**
     * Verify HMAC signature and 120s timestamp window for an incoming loopback tick.
     */
    public static function verify_loopback_params(int $ts, string $nonce, string $sig, ?string $storage_dir = null): bool {
        if ($ts <= 0 || '' === $nonce || '' === $sig) {
            return false;
        }
        if (abs(time() - $ts) > 120) {
            return false;
        }

        $storage = self::resolve_storage_dir($storage_dir);
        $secret  = self::read_secret($storage);
        if ('' === $secret) {
            return false;
        }

        $expected = hash_hmac('sha256', $ts . '|' . $nonce, $secret);

        return hash_equals($expected, $sig);
    }

    /**
     * Handle an authenticated loopback worker tick (Tier 2).
     *
     * @param array<string,mixed> $params
     * @return array<string,mixed>
     */
    public static function handle_loopback_tick(array $params = []): array {
        $storage = self::resolve_storage_dir(isset($params['storage_dir']) ? (string) $params['storage_dir'] : null);
        $root    = self::resolve_project_root(isset($params['project_root']) ? (string) $params['project_root'] : null);
        $ts      = isset($params['ts']) ? (int) $params['ts'] : 0;
        $nonce   = isset($params['nonce']) ? (string) $params['nonce'] : '';
        $sig     = isset($params['sig']) ? (string) $params['sig'] : '';

        if (!self::verify_loopback_params($ts, $nonce, $sig, $storage)) {
            return [
                'success' => false,
                'error'   => 'Invalid daemon tick signature.',
                'code'    => 403,
            ];
        }

        if (@file_exists($storage . '/' . self::STOP_FILE)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return [
                'success' => true,
                'stopped' => true,
            ];
        }

        if ('cli' !== PHP_SAPI && empty($params['skip_http_flush'])) {
            @ignore_user_abort(true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Continue background tick after client disconnect.
            if (FileIntegrity::is_php_function_callable('set_time_limit')) {
                @set_time_limit(30); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,Squiz.PHP.DiscouragedFunctions.Discouraged -- Bounded loopback tick execution limit.
            }
            if (function_exists('fastcgi_finish_request')) {
                echo self::encode_line_json(['success' => true, 'accepted' => true]); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON loopback acknowledgement before fastcgi_finish_request.
                @fastcgi_finish_request(); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Flush response before scanning.
            }
        }

        $lock_fp = self::acquire_lock($storage);
        if (null === $lock_fp) {
            return [
                'success'         => true,
                'already_running' => true,
                'status'          => self::get_status($storage),
            ];
        }

        try {
            $settings    = self::read_settings();
            $prev_status = self::read_status_file($storage);
            $rusage_prev = function_exists('getrusage') ? @getrusage() : null; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level CPU accounting.
            $wall_prev   = microtime(true);

            $stop_file   = $storage . '/' . self::STOP_FILE;

            self::write_status_file(
                $storage,
                [
                    'tier'          => 'loopback_worker',
                    'executor'      => 'http_loopback',
                    'state'         => 'scanning',
                    'running'       => true,
                    'heartbeat_at'  => gmdate('c'),
                    'current_phase' => 'inspecting',
                    'current_file'  => '',
                    'live_scanned'  => 0,
                    'live_skipped'  => 0,
                ]
            );

            $report = MalwareScanner::scan(
                null,
                [
                    'project_root'      => $root,
                    'storage_dir'       => $storage,
                    'time_budget'       => 10.0,
                    'stop_file'         => $stop_file,
                    'progress_callback' => static function (array $prog) use ($storage): void {
                        self::write_scan_progress(
                            $storage,
                            $prog,
                            [
                                'tier'     => 'loopback_worker',
                                'executor' => 'http_loopback',
                            ]
                        );
                    },
                ]
            );

            self::throttle_cpu_usage(is_array($rusage_prev) ? $rusage_prev : null, $wall_prev, $settings['cpu_limit_pct']);

            $now              = gmdate('c');
            $stopped_mid_scan = !empty($report['aborted']) || @file_exists($stop_file); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            self::write_status_file(
                $storage,
                [
                    'tier'              => 'loopback_worker',
                    'executor'          => 'http_loopback',
                    'state'             => $stopped_mid_scan ? 'stopped' : 'sleeping',
                    'running'           => !$stopped_mid_scan,
                    'heartbeat_at'      => $now,
                    'last_completed_at' => $now,
                    'current_file'      => '',
                    'current_phase'     => 'idle',
                    'scanned_total'     => (int) ($report['scanned'] ?? 0),
                    'findings_count'    => (int) ($report['counts']['total'] ?? count((array) ($report['findings'] ?? []))),
                    'live_findings'     => array_slice((array) ($report['findings'] ?? []), 0, 25),
                    'cycles'            => ((int) ($prev_status['cycles'] ?? 0)) + 1,
                ]
            );
        } finally {
            self::release_lock($lock_fp);
        }

        return [
            'success' => true,
            'report'  => $report,
            'status'  => self::get_status($storage),
        ];
    }

    /**
     * Send a JSON command to the daemon's Unix domain socket and decode its response.
     *
     * @return array<string,mixed>|null
     */
    public static function send_socket_command(string $cmd, ?string $storage_dir = null, float $timeout = 0.5): ?array {
        $storage   = self::resolve_storage_dir($storage_dir);
        $sock_path = $storage . '/' . self::SOCKET_FILE;

        if (!@file_exists($sock_path) || !FileIntegrity::is_php_function_callable('stream_socket_client')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return null;
        }

        $errno  = 0;
        $errstr = '';
        $client = @stream_socket_client('unix://' . $sock_path, $errno, $errstr, $timeout); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Local Unix IPC socket client.
        if (!is_resource($client)) {
            return null;
        }

        $sec  = (int) floor($timeout);
        $usec = (int) round(($timeout - $sec) * 1000000);
        @stream_set_timeout($client, $sec, $usec); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Socket timeout guard.
        @fwrite($client, self::encode_line_json(['cmd' => $cmd]) . "\n"); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Local Unix IPC socket write.
        $line = @fgets($client, 65536); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Local Unix IPC socket read.
        @fclose($client); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Local Unix IPC socket close.

        if (!is_string($line) || '' === trim($line)) {
            return null;
        }

        $decoded = FileIntegrity::simd_decode(trim($line), true);

        return is_array($decoded) ? $decoded : null;
    }

    /**
     * WP-Cron watchdog entrypoint.
     */
    public static function cron_watchdog(): void {
        self::ensure_running();
    }

    /**
     * Locate a usable PHP CLI binary when already executing under PHP CLI SAPI.
     */
    public static function get_php_cli_binary(): string {
        if ('cli' === PHP_SAPI && defined('PHP_BINARY') && '' !== PHP_BINARY && @is_executable(PHP_BINARY)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return PHP_BINARY;
        }

        return '';
    }

    /**
     * Read daemon settings cleanly with fallback defaults when WP options are unavailable.
     *
     * @return array{
     *     autostart:bool,
     *     scanner_mode:string,
     *     cpu_limit_pct:int,
     *     memory_limit_mb:int,
     *     interval_sec:int,
     *     allow_loopback:bool
     * }
     */
    private static function read_settings(): array {
        $has_options = function_exists('get_option');

        return [
            'autostart'       => $has_options ? Settings::get_bool('daemon_autostart', false) : false,
            'scanner_mode'    => $has_options ? Settings::get_string('scanner_mode', 'cron') : 'cron',
            'cpu_limit_pct'   => max(10, min(80, $has_options ? Settings::get_int('daemon_cpu_limit_pct', 20) : 20)),
            'memory_limit_mb' => max(32, min(512, $has_options ? Settings::get_int('daemon_memory_limit_mb', 64) : 64)),
            'interval_sec'    => max(60, min(86400, $has_options ? Settings::get_int('daemon_interval_sec', 300) : 300)),
            'allow_loopback'  => $has_options ? Settings::get_bool('daemon_allow_loopback', true) : true,
        ];
    }

    private static function resolve_storage_dir(?string $override): string {
        $dir = (null !== $override && '' !== $override) ? $override : FileIntegrity::get_storage_dir();

        return rtrim(str_replace('\\', '/', $dir), '/');
    }

    private static function resolve_project_root(?string $override): string {
        $root = (null !== $override && '' !== $override) ? $override : FileIntegrity::get_project_root();
        $real = @realpath($root); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.

        return rtrim(str_replace('\\', '/', false !== $real ? $real : $root), '/');
    }

    private static function ensure_hardened_dir(string $dir): void {
        if (!@is_dir($dir)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($dir);
            } else {
                @mkdir($dir, 0755, true); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- Low-level local filesystem/OS security operation.
            }
        }

        $htaccess = $dir . '/.htaccess';
        if (!@file_exists($htaccess)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            @file_put_contents($htaccess, "Require all denied\nDeny from all\n", LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
        }

        $index = $dir . '/index.php';
        if (!@file_exists($index)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            @file_put_contents($index, "<?php\n// Silence is golden.\n", LOCK_EX);
        }
    }

    private static function atomic_write(string $target, string $content, int $mode = 0640): void {
        $dir = dirname($target);
        self::ensure_hardened_dir($dir);
        $tmp = @tempnam($dir, 'gs_dm_'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        if (false === $tmp) {
            @file_put_contents($target, $content, LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            @chmod($target, $mode); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Low-level local filesystem/OS security operation.
            return;
        }

        if (false !== @file_put_contents($tmp, $content, LOCK_EX)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            @chmod($tmp, $mode); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Low-level local filesystem/OS security operation.
            if (!@rename($tmp, $target)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.rename_rename -- Low-level local filesystem/OS security operation.
                @unlink($tmp); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
                @file_put_contents($target, $content, LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            }
        } else {
            @unlink($tmp); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
        }
    }

    /**
     * @return array<string,mixed>
     */
    private static function read_status_file(string $storage): array {
        $file = $storage . '/' . self::STATUS_FILE;
        if (!@is_file($file) || !@is_readable($file)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return [];
        }

        $raw = (string) @file_get_contents($file); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.
        if ('' === $raw) {
            return [];
        }

        $decoded = FileIntegrity::simd_decode($raw, true);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string,mixed> $patch
     * @return array<string,mixed>
     */
    private static function write_status_file(string $storage, array $patch): array {
        $merged = array_merge(self::read_status_file($storage), $patch);
        self::atomic_write($storage . '/' . self::STATUS_FILE, FileIntegrity::simd_encode($merged));

        return $merged;
    }

    private static function is_locked(string $storage): bool {
        $lock_path = $storage . '/' . self::LOCK_FILE;
        if (!@file_exists($lock_path)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return false;
        }

        $fp = @fopen($lock_path, 'c+'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Low-level local filesystem/OS security operation.
        if (!is_resource($fp)) {
            return false;
        }

        if (@flock($fp, LOCK_EX | LOCK_NB)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Non-blocking mutex probe.
            @flock($fp, LOCK_UN); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Release mutex probe immediately.
            @fclose($fp); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close lock probe handle.
            return false;
        }

        @fclose($fp); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close lock probe handle.

        return true;
    }

    /**
     * Acquire non-blocking exclusive daemon lock.
     *
     * @return resource|null
     */
    private static function acquire_lock(string $storage) {
        self::ensure_hardened_dir($storage);
        $fp = @fopen($storage . '/' . self::LOCK_FILE, 'c+'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Low-level local filesystem/OS security operation.
        if (!is_resource($fp)) {
            return null;
        }

        if (!@flock($fp, LOCK_EX | LOCK_NB)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Non-blocking exclusive lock acquisition.
            @fclose($fp); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close unacquired lock handle.
            return null;
        }

        return $fp;
    }

    /**
     * @param resource $fp
     */
    private static function release_lock($fp): void {
        if (!is_resource($fp)) {
            return;
        }
        @flock($fp, LOCK_UN); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Release daemon lock.
        @fclose($fp); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close daemon lock handle.
    }

    private static function is_pid_running(int $pid): bool {
        if ($pid <= 0) {
            return false;
        }

        if (FileIntegrity::is_php_function_callable('posix_kill')) {
            if (@posix_kill($pid, 0)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Process liveness probe.
                return true;
            }
            return function_exists('posix_get_last_error') && 1 === posix_get_last_error();
        }

        if ('/' === DIRECTORY_SEPARATOR && @is_dir('/proc')) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return @file_exists('/proc/' . $pid); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        }

        return false;
    }

    private static function ensure_secret(string $storage): string {
        $existing = self::read_secret($storage);
        if ('' !== $existing) {
            return $existing;
        }

        $secret = bin2hex(random_bytes(32));
        self::atomic_write($storage . '/' . self::SECRET_FILE, $secret, 0600);

        return $secret;
    }

    private static function read_secret(string $storage): string {
        $file = $storage . '/' . self::SECRET_FILE;
        if (!@is_file($file) || !@is_readable($file)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return '';
        }

        $secret = trim((string) @file_get_contents($file)); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Low-level local filesystem/OS security operation.

        return 1 === preg_match('/^[a-f0-9]{64}$/i', $secret) ? $secret : '';
    }

    /**
     * @param array<string,mixed> $extra
     */
    private static function dispatch_loopback_tick(string $storage, string $root, array $extra = []): bool {
        if (!function_exists('admin_url')) {
            return false;
        }

        $ts    = time();
        $nonce = bin2hex(random_bytes(16));
        $sig   = self::sign_loopback_params($ts, $nonce, $storage);
        $url   = admin_url('admin-ajax.php');
        $body  = [
            'action'       => 'juslintek_security_daemon_tick',
            'ts'           => (string) $ts,
            'nonce'        => $nonce,
            'sig'          => $sig,
            'mode'         => (string) ($extra['mode'] ?? 'cycle'),
            'project_root' => $root,
        ];

        $http_post = function_exists('wp_safe_remote_post') ? 'wp_safe_remote_post' : '';
        if ('' !== $http_post) {
            $sslverify = function_exists('apply_filters')
                // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core WordPress filter.
                ? (bool) apply_filters('https_local_ssl_verify', true)
                : true;

            $site_host    = strtolower((string) parse_url($url, PHP_URL_HOST)); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Host comparison for same-site loopback allowlist.
            $allow_filter = null;
            if ('' !== $site_host && function_exists('add_filter') && function_exists('remove_filter')) {
                $allow_filter = static fn(bool $external, string $host): bool => $external || (0 === strcasecmp($host, $site_host));
                add_filter('http_request_host_is_external', $allow_filter, 10, 2);
            }

            try {
                $resp = $http_post(
                    $url,
                    [
                        'timeout'   => 0.5,
                        'blocking'  => false,
                        'sslverify' => $sslverify,
                        'body'      => $body,
                    ]
                );
            } finally {
                if (null !== $allow_filter && function_exists('remove_filter')) {
                    remove_filter('http_request_host_is_external', $allow_filter, 10);
                }
            }

            return !(function_exists('is_wp_error') && is_wp_error($resp));
        }

        return false;
    }

    /**
     * Sleep proportionally to CPU time consumed so process stays under target CPU share.
     *
     * @param array<string,int>|null $rusage_prev
     */
    private static function throttle_cpu_usage(?array $rusage_prev, float $wall_prev, int $cpu_limit_pct): void {
        if (null === $rusage_prev || !function_exists('getrusage')) {
            return;
        }

        $rusage_now = @getrusage(); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level CPU accounting.
        if (!is_array($rusage_now)) {
            return;
        }

        $user_sec = (($rusage_now['ru_utime.tv_sec'] ?? 0) - ($rusage_prev['ru_utime.tv_sec'] ?? 0))
            + ((($rusage_now['ru_utime.tv_usec'] ?? 0) - ($rusage_prev['ru_utime.tv_usec'] ?? 0)) / 1000000.0);
        $sys_sec  = (($rusage_now['ru_stime.tv_sec'] ?? 0) - ($rusage_prev['ru_stime.tv_sec'] ?? 0))
            + ((($rusage_now['ru_stime.tv_usec'] ?? 0) - ($rusage_prev['ru_stime.tv_usec'] ?? 0)) / 1000000.0);
        $cpu_sec  = max(0.0, $user_sec + $sys_sec);
        $wall_sec = max(0.001, microtime(true) - $wall_prev);
        $ratio    = max(0.10, min(0.80, $cpu_limit_pct / 100.0));

        if ($cpu_sec <= 0.0) {
            return;
        }

        $needed_sleep = ($cpu_sec / $ratio) - $wall_sec;
        if ($needed_sleep > 0.01) {
            usleep((int) min(5000000, round($needed_sleep * 1000000)));
        }
    }

    /**
     * Persist live mid-scan progress telemetry to daemon-status.json.
     *
     * @param array<string,mixed> $prog
     * @param array<string,mixed> $extra
     */
    private static function write_scan_progress(string $storage, array $prog, array $extra = []): void {
        self::write_status_file(
            $storage,
            array_merge(
                $extra,
                [
                    'state'          => 'scanning',
                    'running'        => true,
                    'heartbeat_at'   => gmdate('c'),
                    'current_phase'  => (string) ($prog['phase'] ?? 'inspecting'),
                    'current_file'   => (string) ($prog['current_file'] ?? ''),
                    'live_scanned'   => (int) ($prog['scanned'] ?? 0),
                    'live_skipped'   => (int) ($prog['skipped_verified'] ?? 0),
                    'findings_count' => (int) ($prog['findings_count'] ?? 0),
                    'live_findings'  => (array) ($prog['live_findings'] ?? []),
                ]
            )
        );
    }

    /**
     * Accept and service all pending non-blocking Unix socket IPC connections.
     *
     * @param resource|null $server_sock
     */
    private static function poll_socket($server_sock, string $storage, int $pid, bool &$immediate_scan, bool &$should_stop): void {
        if (!is_resource($server_sock)) {
            return;
        }
        while (true) {
            $client = @stream_socket_accept($server_sock, 0); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Non-blocking socket accept.
            if (!is_resource($client)) {
                break;
            }
            self::handle_socket_client($client, $storage, $pid, $immediate_scan, $should_stop);
        }
    }

    /**
     * Handle one IPC client connection on the Unix domain socket.
     *
     * @param resource $client
     */
    private static function handle_socket_client($client, string $storage, int $pid, bool &$immediate_scan, bool &$should_stop): void {
        @stream_set_timeout($client, 1); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Socket read timeout.
        $raw = @fgets($client, 4096); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Local Unix IPC socket read.
        $msg = is_string($raw) ? FileIntegrity::simd_decode(trim($raw), true) : null;
        $cmd = is_array($msg) ? strtolower((string) ($msg['cmd'] ?? '')) : '';

        switch ($cmd) {
            case 'ping':
                $reply = ['ok' => true, 'pong' => true, 'pid' => $pid];
                break;

            case 'status':
                $reply = array_merge(['ok' => true], self::get_status($storage));
                break;

            case 'scan':
                $immediate_scan = true;
                $reply          = ['ok' => true, 'queued' => true];
                break;

            case 'stop':
                self::atomic_write($storage . '/' . self::STOP_FILE, gmdate('c'));
                $should_stop = true;
                $reply       = ['ok' => true, 'stopping' => true];
                break;

            default:
                $reply = ['ok' => false, 'error' => 'Unknown command.'];
                break;
        }

        @fwrite($client, self::encode_line_json($reply) . "\n"); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Local Unix IPC socket write.
        @fclose($client); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Local Unix IPC socket close.
    }

    private static function encode_line_json(mixed $data): string {
        $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
        if (function_exists('wp_json_encode')) {
            return (string) wp_json_encode($data, $flags);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- Fallback when executed outside WordPress runtime.
        return (string) json_encode($data, $flags);
    }

    private static function command_exists(string $cmd): bool {
        return '' !== FileIntegrity::find_executable_path($cmd);
    }
}
