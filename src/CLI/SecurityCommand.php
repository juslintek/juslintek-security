<?php declare(strict_types=1);
namespace Juslintek\Security\CLI;

defined('ABSPATH') || exit;

use Juslintek\Security\ConfigAuditor;
use Juslintek\Security\EventMonitor;
use Juslintek\Security\FileIntegrity;
use Juslintek\Security\MalwareScanner;
use Juslintek\Security\RequestGuard;
use Juslintek\Security\ScannerDaemon;
use Juslintek\Security\SecurityAudit;
use Juslintek\Security\ServerInspector;
use Juslintek\Security\Settings;
use Juslintek\Security\SetupWizard;
use Juslintek\Security\SignatureFeed;
use Juslintek\Security\ThreatIntel;
use Juslintek\Security\TwoFactor;
use Juslintek\Security\VulnerabilityScanner;

final class SecurityCommand {

    /**
     * Scan for malware.
     *
     * ## OPTIONS
     *
     * [--dir=<path>]
     * : Directory to scan (defaults to WP_CONTENT_DIR).
     *
     * [--deep]
     * : Scan all files without skipping manifest-verified core/plugin files.
     *
     * [--clamav]
     * : Also invoke local ClamAV (clamdscan/clamscan) if installed.
     *
     * [--no-yara]
     * : Disable the pure-PHP YARA signature matcher for this run.
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args (unused).
     * @param array<string,string> $assoc_args Associative args.
     */
    // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI command signature.
    public function scan($args, $assoc_args): void {
        $dir      = isset($assoc_args['dir']) && '' !== (string) $assoc_args['dir'] ? (string) $assoc_args['dir'] : null;
        $deep     = isset($assoc_args['deep']);
        $clamav   = isset($assoc_args['clamav']);
        $use_yara = !isset($assoc_args['no-yara']);
        $format   = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';

        if ('json' !== $format) {
            $label_dir = $dir ?? (defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : FileIntegrity::get_project_root());
            \WP_CLI::log("Scanning {$label_dir} for malware...");
        }

        $result = MalwareScanner::scan($dir, [
            'deep'       => $deep,
            'use_clamav' => $clamav,
            'use_yara'   => $use_yara,
        ]);

        if ('json' === $format) {
            \WP_CLI::line(self::encode_json($result));
            return;
        }

        $scanned   = (int) ($result['scanned'] ?? 0);
        $skipped   = (int) ($result['skipped_verified'] ?? 0);
        $engine    = (string) ($result['engine'] ?? 'juslintek-signatures');
        $breakdown = is_array($result['verified_breakdown'] ?? null) ? $result['verified_breakdown'] : [];
        \WP_CLI::log("Engine: {$engine}");
        \WP_CLI::log("Files scanned: {$scanned} (skipped verified: {$skipped})");
        \WP_CLI::log(sprintf(
            'Verified breakdown — WP.org plugins: %d, WP Core: %d, Manifest: %d, Custom: %d, Whitelist: %d',
            (int) ($breakdown['wporg_plugin'] ?? 0),
            (int) ($breakdown['wp_core'] ?? 0),
            (int) ($breakdown['manifest'] ?? 0),
            (int) ($breakdown['custom_hash'] ?? 0),
            (int) ($breakdown['whitelist'] ?? 0)
        ));

        $findings = (array) ($result['findings'] ?? $result['suspicious'] ?? []);
        if (empty($findings)) {
            \WP_CLI::success('No suspicious files found.');
            return;
        }

        \WP_CLI::warning(count($findings) . ' suspicious file(s):');
        $rows = array_map(static fn(array $f): array => [
            'Path'     => (string) ($f['file'] ?? ''),
            'Severity' => strtoupper((string) ($f['severity'] ?? '')),
            'Category' => (string) ($f['category'] ?? ''),
            'Label'    => (string) ($f['label'] ?? $f['reason'] ?? ''),
            'Line'     => (string) ($f['line'] ?? '-'),
        ], $findings);
        \WP_CLI\Utils\format_items('table', $rows, ['Path', 'Severity', 'Category', 'Label', 'Line']);
    }

    /**
     * Show WAF block log.
     *
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args (unused).
     * @param array<string,string> $assoc_args Associative args (unused).
     */
    // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI command signature.
    public function blocks($args, $assoc_args): void {
        $log = \Juslintek\Security\WAF::get_blocks(20);
        if (empty($log)) {
            \WP_CLI::log('No blocks recorded.');
            return;
        }
        $recent = array_reverse($log);
        $rows   = array_map(fn($e) => [
            'Time'   => $e['time'],
            'IP'     => $e['ip'],
            'Reason' => $e['reason'],
        ], $recent);
        \WP_CLI\Utils\format_items('table', $rows, ['Time', 'IP', 'Reason']);
    }

    /**
     * File Integrity & Monitoring commands.
     *
     * ## OPTIONS
     *
     * <subaction>
     * : One of: status, scan, diff, baseline, instructions, wizard, trail, detections, logs, purge-verified.
     *
     * [<file>]
     * : Relative file path for `diff`.
     *
     * [--check-vendor]
     * : Also verify COMPOSER-MANIFEST.sha256 during scan.
     *
     * [--user=<mode>]
     * : Service user mode for `wizard` (php or root).
     *
     * [--severity=<severity>]
     * : Filter `detections` by severity (critical, high, medium, all).
     *
     * [--status=<status>]
     * : Filter `detections` by status (open, acknowledged, resolved, all).
     *
     * [--component=<component>]
     * : Filter `detections` or `logs` by component.
     *
     * [--search=<term>]
     * : Filter `detections` or `logs` by substring.
     *
     * [--event=<event>]
     * : Filter `logs` by event name (CLOSE_WRITE, CREATE, DELETE, MOVED_TO, AUDIT_WRITE).
     *
     * [--source=<source>]
     * : Filter `logs` by source (inotify, auditd).
     *
     * [--since=<window>]
     * : Filter `logs` by time window (15m, 1h, 24h, 7d, all).
     *
     * [--suspicious]
     * : Only show suspicious events in `logs`.
     *
     * [--limit=<count>]
     * : Maximum rows for `detections` or `logs`.
     *
     * [--format=<format>]
     * : Output format (table or json).
     *
     * ## EXAMPLES
     *
     *     wp juslintek-security fim status
     *     wp juslintek-security fim scan
     *     wp juslintek-security fim scan --check-vendor
     *     wp juslintek-security fim diff web/app/mu-plugins/custom-mu-plugin.php
     *     wp juslintek-security fim baseline
     *     wp juslintek-security fim instructions
     *     wp juslintek-security fim wizard --user=php
     *     wp juslintek-security fim trail
     *     wp juslintek-security fim detections --status=open
     *     wp juslintek-security fim logs --since=1h --suspicious
     *     wp juslintek-security fim purge-verified
     *
     * @subcommand fim
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args: subaction, [file].
     * @param array<string,string> $assoc_args Associative args.
     */
    public function fim($args, $assoc_args): void {
        $action = isset($args[0]) ? strtolower((string) $args[0]) : 'status';

        switch ($action) {
            case 'status':
                $caps = FileIntegrity::detect_server_capabilities();
                \WP_CLI::log('=== Juslintek Security: Server & FIM Status ===');
                \WP_CLI::log("OS:                {$caps['os']}");
                \WP_CLI::log('SIMDJSON:          ' . ($caps['simdjson'] ? "Active (v{$caps['simdjson_version']})" : 'Not loaded'));
                \WP_CLI::log('Auditd:            ' . ($caps['auditd_active'] ? 'Active' : ($caps['auditctl'] ? 'Installed' : 'Missing')));
                \WP_CLI::log('Inotifywait:       ' . ($caps['inotifywait'] ? "Installed ({$caps['inotifywait_path']})" : 'Missing'));
                \WP_CLI::log('Release Manifest:  ' . ($caps['has_manifests'] ? "Found ({$caps['source_manifest']})" : 'Missing'));
                if (!empty($caps['revision'])) {
                    \WP_CLI::log("Release Revision:  {$caps['revision']}");
                }

                $report = FileIntegrity::get_last_report();
                if ($report) {
                    \WP_CLI::log('-------------------------------------------');
                    \WP_CLI::log("Last Scan:         {$report['scanned_at']}");
                    \WP_CLI::log("Engine:            {$report['engine']}");
                    \WP_CLI::log("Total Checked:     {$report['total_checked']}");
                    \WP_CLI::log("Modified Files:    {$report['modified_count']}");
                    \WP_CLI::log("Missing Files:     {$report['missing_count']}");
                    \WP_CLI::log("Untracked Files:   {$report['untracked_count']}");
                }
                break;

            case 'scan':
                $check_vendor = isset($assoc_args['check-vendor']);
                \WP_CLI::log('Running File Integrity Scan...');
                $start = microtime(true);
                $report = FileIntegrity::scan(['check_vendor' => $check_vendor]);
                $elapsed = round(microtime(true) - $start, 2);

                \WP_CLI::log("Checked {$report['total_checked']} files in {$elapsed}s using {$report['engine']} engine.");
                $total_changed = $report['modified_count'] + $report['missing_count'] + $report['untracked_count'];

                if (0 === $total_changed) {
                    \WP_CLI::success('All files match their versioned signatures perfectly!');
                    return;
                }

                \WP_CLI::warning("Found {$total_changed} changed file(s):");
                $rows = [];
                foreach ($report['files'] as $f) {
                    $rows[] = [
                        'Path'      => $f['path'],
                        'Component' => $f['component'],
                        'Status'    => strtoupper($f['status']),
                        'Size'      => isset($f['size']) && $f['size'] > 0 ? size_format((int) $f['size'], 1) : '-',
                        'Mtime'     => $f['mtime'] ?? '-',
                    ];
                }
                \WP_CLI\Utils\format_items('table', $rows, ['Path', 'Component', 'Status', 'Size', 'Mtime']);
                break;

            case 'diff':
                $file = isset($args[1]) ? (string) $args[1] : '';
                if ('' === $file) {
                    \WP_CLI::error('Please provide a relative file path: wp juslintek-security fim diff <path>');
                    return;
                }
                $diff = FileIntegrity::get_file_diff($file);
                if (!$diff['success']) {
                    \WP_CLI::error($diff['diff']);
                    return;
                }
                \WP_CLI::log("=== Diff for: {$file} ===");
                \WP_CLI::log($diff['info']);
                \WP_CLI::log('-------------------------------------------');
                \WP_CLI::log($diff['diff']);
                break;

            case 'baseline':
                \WP_CLI::log('Rebuilding local baseline on disk...');
                $count = FileIntegrity::build_baseline();
                \WP_CLI::success("Saved local baseline with {$count} files into juslintek-security storage (no MySQL).");
                break;

            case 'instructions':
                $instr = FileIntegrity::get_server_instructions();
                \WP_CLI::log("=== Red Hat / Linux Server Setup Instructions ===\n");
                \WP_CLI::log("1. Auditd (Kernel-level monitoring):\n" . $instr['auditd'] . "\n");
                \WP_CLI::log("2. Inotifywait (Real-time systemd service):\n" . $instr['inotify'] . "\n");
                break;

            case 'wizard':
                $mode   = (isset($assoc_args['user']) && 'root' === $assoc_args['user']) ? 'root' : 'php';
                $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';
                $info   = ServerInspector::inspect($mode);

                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($info));
                    break;
                }

                $os      = (array) ($info['os'] ?? []);
                $runtime = (array) ($info['runtime'] ?? []);
                $summary = (array) ($info['summary'] ?? []);
                $procs   = (array) ($info['processes'] ?? []);

                \WP_CLI::log('=== Juslintek Security: Server Diagnostic Wizard ===');
                \WP_CLI::log("OS:           {$os['pretty_name']} ({$os['machine']} / {$os['audit_arch']}, init: {$os['init_system']})");
                \WP_CLI::log("PHP Runtime:  {$runtime['user']}:{$runtime['group']} (SELinux: {$runtime['selinux']})");
                \WP_CLI::log("Summary:      {$summary['overall']} ({$summary['passed']}/{$summary['total']} checks passed)");
                \WP_CLI::log('Processes:    ' . (empty($procs) ? 'none' : count($procs) . ' inotifywait process(es) running'));

                if (!empty($procs)) {
                    $proc_rows = array_map(static fn(array $p): array => [
                        'PID'     => (string) ($p['pid'] ?? ''),
                        'User'    => (string) ($p['user'] ?? ''),
                        'Matches' => !empty($p['matches_web_dir']) ? 'yes' : 'no',
                        'Command' => (string) ($p['cmd'] ?? ''),
                    ], $procs);
                    \WP_CLI\Utils\format_items('table', $proc_rows, ['PID', 'User', 'Matches', 'Command']);
                }

                $check_rows = array_map(static fn(array $c): array => [
                    'ID'     => (string) ($c['id'] ?? ''),
                    'Check'  => (string) ($c['label'] ?? ''),
                    'Status' => strtoupper((string) ($c['status'] ?? '')),
                    'Detail' => (string) ($c['detail'] ?? ''),
                ], (array) ($info['checks'] ?? []));
                \WP_CLI\Utils\format_items('table', $check_rows, ['ID', 'Check', 'Status', 'Detail']);

                \WP_CLI::log("\n--- Wizard Steps (mode: {$mode}) ---");
                foreach ((array) ($info['recommendations']['steps'] ?? []) as $idx => $step) {
                    $st = strtoupper((string) ($step['status'] ?? ''));
                    \WP_CLI::log(($idx + 1) . ". [{$st}] {$step['title']} — {$step['reason']}");
                    if (!empty($step['command']) && 'done' !== ($step['status'] ?? '')) {
                        \WP_CLI::log($step['command'] . "\n");
                    }
                }
                break;

            case 'trail':
                $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';
                $res    = EventMonitor::trail();

                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    break;
                }

                \WP_CLI::log(sprintf(
                    'Trailed %d sources, %d lines, %d new detections',
                    (int) ($res['sources_checked'] ?? 0),
                    (int) ($res['lines_read'] ?? 0),
                    (int) ($res['new_detections'] ?? 0)
                ));

                if (!empty($res['detections'])) {
                    $rows = array_map(static fn(array $d): array => [
                        'ID'        => (string) ($d['id'] ?? ''),
                        'Time'      => (string) ($d['event_time'] ?? ''),
                        'Severity'  => strtoupper((string) ($d['severity'] ?? '')),
                        'Rule'      => (string) ($d['rule'] ?? ''),
                        'Path'      => (string) ($d['path'] ?? ''),
                        'Component' => (string) ($d['component'] ?? ''),
                    ], (array) $res['detections']);
                    \WP_CLI\Utils\format_items('table', $rows, ['ID', 'Time', 'Severity', 'Rule', 'Path', 'Component']);
                }
                break;

            case 'detections':
                $format  = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';
                $filters = [
                    'severity'  => (string) ($assoc_args['severity'] ?? ''),
                    'status'    => (string) ($assoc_args['status'] ?? ''),
                    'component' => (string) ($assoc_args['component'] ?? ''),
                    'search'    => (string) ($assoc_args['search'] ?? ''),
                    'limit'     => isset($assoc_args['limit']) ? (int) $assoc_args['limit'] : 100,
                ];
                $res = EventMonitor::query_detections($filters);

                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    break;
                }

                if (empty($res['detections'])) {
                    \WP_CLI::log('No detections found.');
                    break;
                }

                $rows = array_map(static fn(array $d): array => [
                    'ID'        => (string) ($d['id'] ?? ''),
                    'Time'      => (string) ($d['event_time'] ?? ''),
                    'Severity'  => strtoupper((string) ($d['severity'] ?? '')),
                    'Status'    => (string) ($d['status'] ?? ''),
                    'Rule'      => (string) ($d['rule'] ?? ''),
                    'Path'      => (string) ($d['path'] ?? ''),
                    'Component' => (string) ($d['component'] ?? ''),
                ], (array) $res['detections']);
                \WP_CLI\Utils\format_items('table', $rows, ['ID', 'Time', 'Severity', 'Status', 'Rule', 'Path', 'Component']);
                break;

            case 'logs':
                $format  = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';
                $filters = [
                    'search'          => (string) ($assoc_args['search'] ?? ''),
                    'event'           => (string) ($assoc_args['event'] ?? ''),
                    'component'       => (string) ($assoc_args['component'] ?? ''),
                    'source'          => (string) ($assoc_args['source'] ?? ''),
                    'since'           => (string) ($assoc_args['since'] ?? 'all'),
                    'only_suspicious' => isset($assoc_args['suspicious']),
                    'limit'           => isset($assoc_args['limit']) ? (int) $assoc_args['limit'] : 100,
                ];
                $res = EventMonitor::query_events($filters);

                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    break;
                }

                if (empty($res['events'])) {
                    \WP_CLI::log('No matching log events found.');
                    break;
                }

                $rows = array_map(static fn(array $e): array => [
                    'Time'      => (string) ($e['time'] ?? ''),
                    'Source'    => (string) ($e['source'] ?? ''),
                    'Event'     => (string) ($e['event'] ?? ''),
                    'Component' => (string) ($e['component'] ?? ''),
                    'Path'      => (string) ($e['path'] ?? ''),
                ], (array) $res['events']);
                \WP_CLI\Utils\format_items('table', $rows, ['Time', 'Source', 'Event', 'Component', 'Path']);
                break;

            case 'purge-verified':
                $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';
                $res    = EventMonitor::purge_verified_detections();

                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    break;
                }

                \WP_CLI::success("Purged {$res['removed']} verified false-positive detection(s); {$res['remaining']} remaining.");
                break;

            default:
                \WP_CLI::error("Unknown fim action '{$action}'. Use: status, scan, diff, baseline, instructions, wizard, trail, detections, logs, purge-verified.");
        }
    }

    /**
     * Set, reset, or disable a user's two-factor authentication secret.
     *
     * ## OPTIONS
     *
     * <action>
     * : What to do. One of: set, reset, disable.
     *   - set/reset generate a brand-new secret and store it (overwriting any existing one).
     *   - disable removes the user's 2FA secret entirely.
     *
     * <user>
     * : User ID or login name.
     *
     * ## EXAMPLES
     *
     *     wp juslintek-security 2fa set admin
     *     wp juslintek-security 2fa reset 1
     *     wp juslintek-security 2fa disable editor
     *
     * @subcommand 2fa
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args: action, user.
     * @param array<string,string> $assoc_args Associative args (unused).
     */
    // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI command signature.
    public function manage_2fa($args, $assoc_args): void {
        $action     = isset($args[0]) ? strtolower((string) $args[0]) : '';
        $identifier = isset($args[1]) ? (string) $args[1] : '';

        $user = is_numeric($identifier)
            ? get_user_by('id', (int) $identifier)
            : get_user_by('login', $identifier);

        if (!$user instanceof \WP_User) {
            \WP_CLI::error("User not found: {$identifier}");
            return;
        }

        switch ($action) {
            case 'set':
            case 'reset':
                $secret = TwoFactor::generateSecret();
                TwoFactor::setSecret($user->ID, $secret);
                \WP_CLI::log("Manual key: {$secret}");
                \WP_CLI::log('otpauth:    ' . TwoFactor::provisioningUri($user, $secret));
                \WP_CLI::log('Add it to an authenticator app (Google Authenticator, Aegis, 1Password, etc.).');
                \WP_CLI::success("2FA secret stored for {$user->user_login} (#{$user->ID}).");
                break;

            case 'disable':
                TwoFactor::clearForUser($user->ID);
                \WP_CLI::success("2FA disabled for {$user->user_login} (#{$user->ID}).");
                break;

            default:
                \WP_CLI::error("Unknown action '{$action}'. Use one of: set, reset, disable.");
        }
    }

    /**
     * Generate a 2FA secret for a user (alias of `2fa set`).
     * <user> : User ID or login.
     *
     * @subcommand 2fa-setup
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args.
     * @param array<string,string> $assoc_args Associative args (unused).
     */
    public function twofa_setup($args, $assoc_args): void {
        $this->manage_2fa(['set', isset($args[0]) ? (string) $args[0] : ''], $assoc_args);
    }

    /**
     * Diagnose security posture or run 1-click PHP auto-configuration.
     *
     * ## OPTIONS
     *
     * [--auto]
     * : Run PHP-first auto-configuration (hardens storage, sets safe defaults, syncs signatures, schedules cron, purges verified FIM false positives, runs initial scans).
     *
     * [--waf-mode=<mode>]
     * : WAF mode for --auto (monitor or block). Default: monitor.
     *
     * [--no-scans]
     * : Skip initial FIM and malware scans when running --auto.
     *
     * [--user=<mode>]
     * : Service user mode for server diagnostics (php or root). Default: php.
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * @subcommand wizard
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args (unused).
     * @param array<string,string> $assoc_args Associative args.
     */
    // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI command signature.
    public function wizard($args, $assoc_args): void {
        $format    = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';
        $user_mode = (isset($assoc_args['user']) && 'root' === strtolower((string) $assoc_args['user'])) ? 'root' : 'php';

        if (isset($assoc_args['auto'])) {
            $waf_mode  = isset($assoc_args['waf-mode']) ? strtolower((string) $assoc_args['waf-mode']) : 'monitor';
            $run_scans = !isset($assoc_args['no-scans']);
            $res       = SetupWizard::run_auto_configure([
                'waf_mode'  => $waf_mode,
                'run_scans' => $run_scans,
            ]);

            if ('json' === $format) {
                \WP_CLI::line(self::encode_json($res));
                return;
            }

            $rows = [];
            foreach ((array) ($res['steps'] ?? []) as $step_name => $step_data) {
                $step_arr = (array) $step_data;
                $status   = !empty($step_arr['skipped']) ? 'SKIPPED' : (!empty($step_arr['ok']) ? 'OK' : 'FAIL');
                $rows[]   = [
                    'Step'   => (string) $step_name,
                    'Status' => $status,
                    'Detail' => self::format_step_detail($step_arr),
                ];
            }
            if (!empty($rows)) {
                \WP_CLI\Utils\format_items('table', $rows, ['Step', 'Status', 'Detail']);
            }

            $audit = (array) ($res['audit'] ?? []);
            \WP_CLI::log('Score: ' . (int) ($audit['score'] ?? 0) . '/100 (Grade ' . (string) ($audit['grade'] ?? 'F') . ')');
            \WP_CLI::success('Security auto-configuration complete.');
            return;
        }

        $diag = SetupWizard::diagnose($user_mode);
        if ('json' === $format) {
            \WP_CLI::line(self::encode_json($diag));
            return;
        }

        $audit = (array) ($diag['audit'] ?? []);
        $php   = (array) ($diag['php_capabilities'] ?? []);
        $srv   = (array) ($diag['server'] ?? []);
        $exts  = [];
        foreach ((array) ($php['extensions'] ?? []) as $ext => $loaded) {
            $exts[] = $ext . ':' . ($loaded ? 'on' : 'off');
        }

        \WP_CLI::log('=== Juslintek Security: Setup Wizard Diagnostics ===');
        \WP_CLI::log('Score:             ' . (int) ($audit['score'] ?? 0) . '/100 (Grade ' . (string) ($audit['grade'] ?? 'F') . ')');
        \WP_CLI::log('Wizard Completed:  ' . ('' !== (string) ($diag['wizard_completed_at'] ?? '') ? (string) $diag['wizard_completed_at'] : 'Not yet'));
        \WP_CLI::log('Storage Writable:  ' . (!empty($php['storage_writable']) ? 'Yes' : 'No') . ' (' . (string) ($php['storage_dir'] ?? '') . ')');
        \WP_CLI::log('WP-Cron:           ' . (string) ($php['wp_cron_note'] ?? ''));
        \WP_CLI::log('PHP Extensions:    ' . implode(', ', $exts));
        $clam = (array) ($php['clamav'] ?? []);
        \WP_CLI::log('ClamAV:            ' . (!empty($clam['available']) ? ((string) ($clam['type'] ?? 'available') . ' (' . (string) ($clam['binary'] ?? '') . ')') : 'Not installed'));

        $srv_checks = (array) ($srv['checks'] ?? []);
        if (!empty($srv_checks)) {
            \WP_CLI::log("\n--- Server Checks (mode: {$user_mode}) ---");
            $check_rows = array_map(static fn(array $c): array => [
                'ID'     => (string) ($c['id'] ?? ''),
                'Check'  => (string) ($c['label'] ?? ''),
                'Status' => strtoupper((string) ($c['status'] ?? '')),
                'Detail' => (string) ($c['detail'] ?? ''),
            ], $srv_checks);
            \WP_CLI\Utils\format_items('table', $check_rows, ['ID', 'Check', 'Status', 'Detail']);
        }

        $upgrades = (array) ($diag['optional_os_upgrades'] ?? []);
        if (!empty($upgrades)) {
            \WP_CLI::log("\n--- Optional OS-Level Commands ---");
            foreach ($upgrades as $idx => $up) {
                \WP_CLI::log(($idx + 1) . '. ' . (string) ($up['title'] ?? '') . ' — ' . (string) ($up['why_manual'] ?? ''));
                if (!empty($up['command'])) {
                    \WP_CLI::log((string) $up['command'] . "\n");
                }
            }
        }
    }

    /**
     * Run the pure-PHP WordPress and plugin security posture audit.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * @subcommand audit
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args (unused).
     * @param array<string,string> $assoc_args Associative args.
     */
    // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI command signature.
    public function audit($args, $assoc_args): void {
        $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';
        $res    = SecurityAudit::run();

        if ('json' === $format) {
            \WP_CLI::line(self::encode_json($res));
            return;
        }

        $rows = array_map(static fn(array $c): array => [
            'ID'     => (string) ($c['id'] ?? ''),
            'Check'  => (string) ($c['label'] ?? ''),
            'Status' => strtoupper((string) ($c['status'] ?? '')),
            'Weight' => (string) (int) ($c['weight'] ?? 0),
            'Detail' => (string) ($c['detail'] ?? ''),
        ], (array) ($res['checks'] ?? []));

        if (!empty($rows)) {
            \WP_CLI\Utils\format_items('table', $rows, ['ID', 'Check', 'Status', 'Weight', 'Detail']);
        }

        \WP_CLI::log('Score: ' . (int) ($res['score'] ?? 0) . '/100 (Grade ' . (string) ($res['grade'] ?? 'F') . ')');
    }

    /**
     * Audit php.ini, WordPress configuration, and webroot exposure with concrete remediation steps.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * ## EXAMPLES
     *
     *     wp juslintek-security config-audit
     *     wp juslintek-security config-audit --format=json
     *
     * @subcommand config-audit
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args (unused).
     * @param array<string,string> $assoc_args Associative args.
     */
    // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI command signature.
    public function config_audit($args, $assoc_args): void {
        $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';
        $report = ConfigAuditor::run();

        if ('json' === $format) {
            \WP_CLI::line(self::encode_json($report));
            return;
        }

        $counts = is_array($report['counts'] ?? null) ? $report['counts'] : [];
        \WP_CLI::log('=== Juslintek Security: Configuration & Exposure Audit ===');
        \WP_CLI::log('Verdict:  ' . strtoupper((string) ($report['verdict'] ?? 'unknown')));
        \WP_CLI::log('Headline: ' . (string) ($report['headline'] ?? ''));
        \WP_CLI::log('Summary:  ' . (string) ($report['summary'] ?? ''));
        \WP_CLI::log(sprintf(
            'Checks:   %d total (%d good, %d warn, %d fail)',
            (int) ($counts['total'] ?? 0),
            (int) ($counts['good'] ?? 0),
            (int) ($counts['warn'] ?? 0),
            (int) ($counts['fail'] ?? 0)
        ));

        $needs = (array) ($report['needs_improvement'] ?? []);
        if (!empty($needs)) {
            \WP_CLI::log("\n--- Needs Improvement ---");
            $need_rows = array_map(static fn(array $item): array => [
                'Severity'       => strtoupper((string) ($item['severity'] ?? 'warn')),
                'Category'       => (string) ($item['category'] ?? ''),
                'Check'          => (string) ($item['label'] ?? ''),
                'Current'        => (string) ($item['current'] ?? ''),
                'Recommendation' => (string) ($item['recommendation'] ?? ''),
            ], $needs);
            \WP_CLI\Utils\format_items('table', $need_rows, ['Severity', 'Category', 'Check', 'Current', 'Recommendation']);
        }

        $good = (array) ($report['good'] ?? []);
        if (!empty($good)) {
            \WP_CLI::log("\n--- Good ---");
            $good_rows = array_map(static fn(array $item): array => [
                'Category' => (string) ($item['category'] ?? ''),
                'Check'    => (string) ($item['label'] ?? ''),
                'Current'  => (string) ($item['current'] ?? ''),
                'Detail'   => (string) ($item['detail'] ?? ''),
            ], $good);
            \WP_CLI\Utils\format_items('table', $good_rows, ['Category', 'Check', 'Current', 'Detail']);
        }
    }

    // phpcs:disable WordPress.WP.CapitalPDangit.MisspelledInComment -- Literal CLI category slug 'wordpress'.
    /**
     * View normalized WordPress, PHP, and incident security news feeds.
     *
     * ## OPTIONS
     *
     * [--category=<category>]
     * : Filter by category (all, wordpress, php, incident). Default: all.
     *
     * [--refresh]
     * : Refresh threat intelligence feeds before listing news items.
     *
     * [--limit=<n>]
     * : Maximum number of items to return. Default: 18.
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * ## EXAMPLES
     *
     *     wp juslintek-security news
     *     wp juslintek-security news --category=wordpress --refresh
     *     wp juslintek-security news --category=php --limit=10 --format=json
     *
     * @subcommand news
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args (unused).
     * @param array<string,string> $assoc_args Associative args.
     */
    // phpcs:enable WordPress.WP.CapitalPDangit.MisspelledInComment
    // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI command signature.
    public function news($args, $assoc_args): void {
        $cat = isset($assoc_args['category']) ? strtolower(trim((string) $assoc_args['category'])) : 'all';
        if (!in_array($cat, ['all', 'wordpress', 'php', 'incident'], true)) {
            $cat = 'all';
        }
        $refresh = isset($assoc_args['refresh']);
        $limit   = isset($assoc_args['limit']) ? max(1, min(100, (int) $assoc_args['limit'])) : 18;
        $format  = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';

        if ($refresh) {
            ThreatIntel::refresh_all();
        }

        $items = ThreatIntel::get_news_stream(null, $cat, $limit);
        if ('json' === $format) {
            \WP_CLI::line(self::encode_json([
                'category' => $cat,
                'count'    => count($items),
                'items'    => $items,
            ]));
            return;
        }

        if (empty($items)) {
            \WP_CLI::log("No cached security news items for category '{$cat}'. Run with --refresh to fetch feeds.");
            return;
        }

        $rows = array_map(static fn(array $item): array => [
            'Published' => (string) ($item['published_at'] ?? ''),
            'Category'  => (string) ($item['category'] ?? ''),
            'Severity'  => strtoupper((string) ($item['severity'] ?? 'info')),
            'Source'    => (string) ($item['source'] ?? ''),
            'Title'     => (string) ($item['title'] ?? ''),
            'URL'       => '' !== (string) ($item['url'] ?? '') ? (string) $item['url'] : '-',
        ], $items);
        \WP_CLI\Utils\format_items('table', $rows, ['Published', 'Category', 'Severity', 'Source', 'Title', 'URL']);
    }

    /**
     * View status or update malware/WAF/checksum signature feeds.
     *
     * ## OPTIONS
     *
     * [<action>]
     * : Action: status (default) or update.
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * @subcommand signatures
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args: [action].
     * @param array<string,string> $assoc_args Associative args.
     */
    public function signatures($args, $assoc_args): void {
        $action = isset($args[0]) ? strtolower((string) $args[0]) : 'status';
        $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';

        switch ($action) {
            case 'status':
                $res = SignatureFeed::get_status();
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                \WP_CLI::log('Signature Feed Version: ' . (string) ($res['version'] ?? ''));
                \WP_CLI::log('Last Updated:           ' . ('' !== (string) ($res['last_updated'] ?? '') ? (string) $res['last_updated'] : 'Built-in only'));
                $counts = (array) ($res['counts'] ?? []);
                $rows   = [
                    ['Metric' => 'Malware Rules', 'Count' => (string) (int) ($counts['malware_rules'] ?? 0)],
                    ['Metric' => 'Request Rules', 'Count' => (string) (int) ($counts['request_rules'] ?? 0)],
                    ['Metric' => 'Bad Hashes', 'Count' => (string) (int) ($counts['bad_hashes'] ?? 0)],
                    ['Metric' => 'Feed IPs', 'Count' => (string) (int) ($counts['feed_ips'] ?? 0)],
                    ['Metric' => 'WP Checksums', 'Count' => (string) (int) ($counts['wp_checksums'] ?? 0)],
                ];
                \WP_CLI\Utils\format_items('table', $rows, ['Metric', 'Count']);
                break;

            case 'update':
                $res = SignatureFeed::update();
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                $counts = (array) ($res['counts'] ?? []);
                $errors = (array) ($res['errors'] ?? []);
                \WP_CLI::log('Signature Feed Version: ' . (string) ($res['version'] ?? ''));
                \WP_CLI::log('Last Updated:           ' . (string) ($res['last_updated'] ?? ''));
                \WP_CLI::log(sprintf(
                    'Counts — Malware: %d, Request: %d, Bad Hashes: %d, Feed IPs: %d, WP Checksums: %d',
                    (int) ($counts['malware_rules'] ?? 0),
                    (int) ($counts['request_rules'] ?? 0),
                    (int) ($counts['bad_hashes'] ?? 0),
                    (int) ($counts['feed_ips'] ?? 0),
                    (int) ($counts['wp_checksums'] ?? 0)
                ));
                if (!empty($errors)) {
                    foreach ($errors as $err) {
                        \WP_CLI::warning((string) $err);
                    }
                }
                \WP_CLI::success('Signature feeds updated.');
                break;

            default:
                \WP_CLI::error("Unknown signatures action '{$action}'. Use: status, update.");
        }
    }

    /**
     * Manage quarantined malware files.
     *
     * ## OPTIONS
     *
     * [<action>]
     * : Action: list (default), restore, delete, add.
     *
     * [<file_or_id>]
     * : Quarantine ID (for restore/delete) or relative project file path (for add).
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * @subcommand quarantine
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args: [action], [file_or_id].
     * @param array<string,string> $assoc_args Associative args.
     */
    public function quarantine($args, $assoc_args): void {
        $action = isset($args[0]) ? strtolower((string) $args[0]) : 'list';
        $target = isset($args[1]) ? (string) $args[1] : '';
        $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';

        switch ($action) {
            case 'list':
                $items = MalwareScanner::list_quarantine();
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($items));
                    return;
                }
                if (empty($items)) {
                    \WP_CLI::log('Quarantine is empty.');
                    return;
                }
                $rows = array_map(static fn(array $item): array => [
                    'ID'             => (string) ($item['id'] ?? ''),
                    'Path'           => (string) ($item['original_rel_path'] ?? ''),
                    'Size'           => isset($item['size']) ? (string) (int) $item['size'] : '0',
                    'Quarantined At' => (string) ($item['quarantined_at'] ?? ''),
                    'Reason'         => (string) ($item['reason'] ?? ''),
                ], $items);
                \WP_CLI\Utils\format_items('table', $rows, ['ID', 'Path', 'Size', 'Quarantined At', 'Reason']);
                break;

            case 'restore':
                if ('' === $target) {
                    \WP_CLI::error('Provide a quarantine ID: wp juslintek-security quarantine restore <id>');
                    return;
                }
                $res = MalwareScanner::restore_quarantine($target);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                if (empty($res['success'])) {
                    \WP_CLI::error((string) ($res['error'] ?? 'Failed to restore quarantined file.'));
                    return;
                }
                \WP_CLI::success('Restored file to ' . (string) ($res['restored_path'] ?? $target));
                break;

            case 'delete':
                if ('' === $target) {
                    \WP_CLI::error('Provide a quarantine ID: wp juslintek-security quarantine delete <id>');
                    return;
                }
                $res = MalwareScanner::delete_quarantine($target);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                if (empty($res['success'])) {
                    \WP_CLI::error((string) ($res['error'] ?? 'Failed to delete quarantined file.'));
                    return;
                }
                \WP_CLI::success("Deleted quarantined item {$target}.");
                break;

            case 'add':
                if ('' === $target) {
                    \WP_CLI::error('Provide a relative file path: wp juslintek-security quarantine add <path>');
                    return;
                }
                $res = MalwareScanner::quarantine_file($target);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                if (empty($res['success'])) {
                    \WP_CLI::error((string) ($res['error'] ?? 'Failed to quarantine file.'));
                    return;
                }
                $item = (array) ($res['item'] ?? []);
                \WP_CLI::success('Quarantined ' . (string) ($item['original_rel_path'] ?? $target) . ' (ID: ' . (string) ($item['id'] ?? '') . ').');
                break;

            default:
                \WP_CLI::error("Unknown quarantine action '{$action}'. Use: list, restore, delete, add.");
        }
    }

    /**
     * Inspect malicious requests, IP rules, and temporary auto-bans.
     *
     * ## OPTIONS
     *
     * [<action>]
     * : Action: list (default), clear, block-ip, unblock-ip, allow-ip, unban, bans.
     *
     * [<ip>]
     * : IP or CIDR for block-ip, unblock-ip, allow-ip, unban, or optional filter for list.
     *
     * [--note=<text>]
     * : Note when adding an IP rule.
     *
     * [--category=<cat>]
     * : Filter list by threat category.
     *
     * [--severity=<sev>]
     * : Filter list by severity (critical, high, medium, low).
     *
     * [--action=<action>]
     * : Filter list by action (blocked or logged).
     *
     * [--since=<window>]
     * : Filter list by time window (1h, 24h, 7d, all).
     *
     * [--limit=<n>]
     * : Maximum rows for list. Default: 50.
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * @subcommand requests
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args: [action], [ip].
     * @param array<string,string> $assoc_args Associative args.
     */
    public function requests($args, $assoc_args): void {
        $action = isset($args[0]) ? strtolower((string) $args[0]) : 'list';
        $ip     = isset($args[1]) ? trim((string) $args[1]) : '';
        $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';

        switch ($action) {
            case 'list':
                $filters = [
                    'ip'       => $ip,
                    'category' => (string) ($assoc_args['category'] ?? ''),
                    'severity' => (string) ($assoc_args['severity'] ?? ''),
                    'action'   => (string) ($assoc_args['action'] ?? ''),
                    'since'    => (string) ($assoc_args['since'] ?? 'all'),
                    'limit'    => isset($assoc_args['limit']) ? (int) $assoc_args['limit'] : 50,
                ];
                $res = RequestGuard::query_requests($filters);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                $entries = (array) ($res['requests'] ?? []);
                if (empty($entries)) {
                    \WP_CLI::log('No matching requests recorded.');
                    return;
                }
                $rows = array_map(static fn(array $e): array => [
                    'Time'     => (string) ($e['time'] ?? ''),
                    'IP'       => (string) ($e['ip'] ?? ''),
                    'Action'   => strtoupper((string) ($e['action'] ?? '')),
                    'Severity' => strtoupper((string) ($e['severity'] ?? '')),
                    'Category' => (string) ($e['category'] ?? ''),
                    'Rule'     => (string) ($e['rule'] ?? ''),
                    'URI'      => (string) ($e['uri'] ?? ''),
                ], $entries);
                \WP_CLI\Utils\format_items('table', $rows, ['Time', 'IP', 'Action', 'Severity', 'Category', 'Rule', 'URI']);
                break;

            case 'clear':
                RequestGuard::clear_requests();
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json(['success' => true]));
                    return;
                }
                \WP_CLI::success('Malicious request log cleared.');
                break;

            case 'block-ip':
            case 'allow-ip':
                if ('' === $ip) {
                    \WP_CLI::error("Provide an IP or CIDR: wp juslintek-security requests {$action} <ip>");
                    return;
                }
                $list = ('allow-ip' === $action) ? 'allowlist' : 'blocklist';
                $note = (string) ($assoc_args['note'] ?? '');
                $res  = RequestGuard::add_ip_rule($ip, $list, $note);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                if (empty($res['success'])) {
                    \WP_CLI::error((string) ($res['error'] ?? 'Failed to add IP rule.'));
                    return;
                }
                \WP_CLI::success("Added {$ip} to {$list}.");
                break;

            case 'unblock-ip':
                if ('' === $ip) {
                    \WP_CLI::error('Provide an IP or CIDR: wp juslintek-security requests unblock-ip <ip>');
                    return;
                }
                $ok = RequestGuard::remove_ip_rule($ip, 'blocklist');
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json(['success' => $ok, 'ip' => $ip, 'list' => 'blocklist']));
                    return;
                }
                if ($ok) {
                    \WP_CLI::success("Removed {$ip} from blocklist.");
                } else {
                    \WP_CLI::warning("{$ip} was not in blocklist.");
                }
                break;

            case 'unban':
                if ('' === $ip) {
                    \WP_CLI::error('Provide an IP: wp juslintek-security requests unban <ip>');
                    return;
                }
                $ok = RequestGuard::unban_ip($ip);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json(['success' => $ok, 'ip' => $ip]));
                    return;
                }
                if ($ok) {
                    \WP_CLI::success("Removed active auto-ban for {$ip}.");
                } else {
                    \WP_CLI::warning("No active auto-ban found for {$ip}.");
                }
                break;

            case 'bans':
                $bans = RequestGuard::get_active_bans();
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json(array_values($bans)));
                    return;
                }
                if (empty($bans)) {
                    \WP_CLI::log('No active IP bans.');
                    return;
                }
                $rows = array_map(static fn(array $b): array => [
                    'IP'      => (string) ($b['ip'] ?? ''),
                    'Expires' => (string) ($b['expires_at'] ?? ''),
                    'Minutes' => (string) (int) ($b['minutes'] ?? 0),
                    'Reason'  => (string) ($b['reason'] ?? ''),
                ], array_values($bans));
                \WP_CLI\Utils\format_items('table', $rows, ['IP', 'Expires', 'Minutes', 'Reason']);
                break;

            default:
                \WP_CLI::error("Unknown requests action '{$action}'. Use: list, clear, block-ip, unblock-ip, allow-ip, unban, bans.");
        }
    }

    /**
     * Check WordPress Core, plugins, and themes for known CVEs via WPVulnerability.
     *
     * ## OPTIONS
     *
     * [--refresh]
     * : Bypass the 24-hour local CVE cache and fetch fresh data from WPVulnerability.
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * ## EXAMPLES
     *
     *     wp juslintek-security cve
     *     wp juslintek-security cve --refresh
     *     wp juslintek-security cve --format=json
     *
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args (unused).
     * @param array<string,string> $assoc_args Associative args.
     */
    // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundBeforeLastUsed -- WP-CLI command signature.
    public function cve($args, $assoc_args): void {
        $refresh = isset($assoc_args['refresh']);
        $format  = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';

        $report = VulnerabilityScanner::scan(['force_refresh' => $refresh]);
        if ('json' === $format) {
            \WP_CLI::line(self::encode_json($report));
            return;
        }

        $checked = (array) ($report['checked'] ?? []);
        $counts  = (array) ($report['counts'] ?? []);
        \WP_CLI::log(sprintf(
            'Checked Core (%d), Plugins (%d), Themes (%d) in %ss.',
            (int) ($checked['core'] ?? 0),
            (int) ($checked['plugins'] ?? 0),
            (int) ($checked['themes'] ?? 0),
            (string) ($report['duration'] ?? '0')
        ));

        $findings = (array) ($report['findings'] ?? []);
        if (empty($findings)) {
            \WP_CLI::success('No known CVE vulnerabilities found.');
            return;
        }

        \WP_CLI::warning(sprintf(
            '%d vulnerability finding(s) (Critical: %d, High: %d, Medium: %d, Low: %d):',
            (int) ($counts['total'] ?? count($findings)),
            (int) ($counts['critical'] ?? 0),
            (int) ($counts['high'] ?? 0),
            (int) ($counts['medium'] ?? 0),
            (int) ($counts['low'] ?? 0)
        ));

        $rows = array_map(static fn(array $f): array => [
            'Component' => (string) ($f['component'] ?? $f['slug'] ?? ''),
            'Type'      => (string) ($f['type'] ?? ''),
            'Installed' => (string) ($f['installed_version'] ?? ''),
            'Severity'  => strtoupper((string) ($f['severity'] ?? 'medium')),
            'CVE'       => (string) ($f['cve'] ?? ''),
            'Fixed'     => '' !== (string) ($f['fixed_in'] ?? '')
                ? (string) $f['fixed_in']
                : (!empty($f['unfixed']) ? 'unfixed' : '-'),
            'Title'     => (string) ($f['name'] ?? ''),
        ], $findings);
        \WP_CLI\Utils\format_items('table', $rows, ['Component', 'Type', 'Installed', 'Severity', 'CVE', 'Fixed', 'Title']);
    }

    /**
     * Inspect and verify the pure-PHP malware and YARA signature engine.
     *
     * ## OPTIONS
     *
     * <action>
     * : One of: status, verify.
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * ## EXAMPLES
     *
     *     wp juslintek-security scanner status
     *     wp juslintek-security scanner verify --format=json
     *
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args: action.
     * @param array<string,string> $assoc_args Associative args.
     */
    public function scanner($args, $assoc_args): void {
        $action = isset($args[0]) ? strtolower((string) $args[0]) : 'status';
        $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';

        if ('install' === $action) {
            \WP_CLI::error('External binary downloads are disabled in pure-PHP mode. Use "wp juslintek-security intel yara-forge" to sync .yar rules.');
            return;
        }

        if (!in_array($action, ['status', 'verify'], true)) {
            \WP_CLI::error("Unknown scanner action '{$action}'. Use: status, verify.");
            return;
        }

        $intel      = ThreatIntel::get_status();
        $yf         = is_array($intel['yara_forge'] ?? null) ? $intel['yara_forge'] : [];
        $sig_status = SignatureFeed::get_status();
        $yar_path   = ThreatIntel::get_yara_forge_rules_path() ?? (string) ($yf['yar_path'] ?? '');
        $yar_exists = '' !== $yar_path && is_file($yar_path) && is_readable($yar_path);
        $rules_cnt  = 0;
        if ($yar_exists) {
            $raw = file_get_contents($yar_path); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reading local on-disk .yar signature file.
            if (is_string($raw) && '' !== $raw) {
                $rules_cnt = count(MalwareScanner::parse_yar_rules_text($raw));
            }
        }

        $status = [
            'engine'             => 'pure-php-yara',
            'external_binaries'  => 'disabled',
            'signature_version'  => (string) ($sig_status['version'] ?? SignatureFeed::BUILTIN_VERSION),
            'yara_forge_tag'     => (string) ($yf['tag'] ?? ''),
            'yara_forge_present' => $yar_exists,
            'yara_forge_path'    => $yar_exists ? $yar_path : '',
            'yara_forge_rules'   => $rules_cnt,
            'integrity_ok'       => true,
        ];

        if ('json' === $format) {
            \WP_CLI::line(self::encode_json($status));
            return;
        }

        $rows = [
            ['Key' => 'engine', 'Value' => $status['engine']],
            ['Key' => 'external_binaries', 'Value' => $status['external_binaries']],
            ['Key' => 'signature_version', 'Value' => $status['signature_version']],
            ['Key' => 'yara_forge_tag', 'Value' => '' !== $status['yara_forge_tag'] ? $status['yara_forge_tag'] : '-'],
            ['Key' => 'yara_forge_present', 'Value' => $yar_exists ? 'yes' : 'no'],
            ['Key' => 'yara_forge_rules', 'Value' => (string) $rules_cnt],
            ['Key' => 'yara_forge_path', 'Value' => '' !== $status['yara_forge_path'] ? $status['yara_forge_path'] : '-'],
        ];
        \WP_CLI\Utils\format_items('table', $rows, ['Key', 'Value']);
    }

    /**
     * Manage and inspect the background malware scanner daemon.
     *
     * ## OPTIONS
     *
     * <action>
     * : One of: status, start, stop, disable, enable, tick, caps.
     *
     * [--autostart]
     * : Enable daemon autostart when invoking `start`.
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * ## EXAMPLES
     *
     *     wp juslintek-security daemon status
     *     wp juslintek-security daemon start --autostart
     *     wp juslintek-security daemon stop
     *     wp juslintek-security daemon disable
     *     wp juslintek-security daemon enable
     *     wp juslintek-security daemon tick
     *     wp juslintek-security daemon caps --format=json
     *
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args: action.
     * @param array<string,string> $assoc_args Associative args.
     */
    public function daemon($args, $assoc_args): void {
        $action = isset($args[0]) ? strtolower((string) $args[0]) : 'status';
        $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';

        switch ($action) {
            case 'caps':
                $caps    = FileIntegrity::get_shell_capabilities();
                $php_cli = ScannerDaemon::get_php_cli_binary();
                $payload = array_merge($caps, ['php_cli' => $php_cli]);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($payload));
                    return;
                }
                $direct = is_array($caps['direct'] ?? null) ? $caps['direct'] : [];
                $rows   = [
                    ['Capability' => 'can_shell', 'Value' => !empty($caps['can_shell']) ? 'yes' : 'no'],
                    ['Capability' => 'preferred', 'Value' => (string) ($caps['preferred'] ?? '') ?: '-'],
                    ['Capability' => 'can_background_cli', 'Value' => !empty($caps['can_background_cli']) ? 'yes' : 'no'],
                    ['Capability' => 'loopback_capable', 'Value' => !empty($caps['loopback_capable']) ? 'yes' : 'no'],
                    ['Capability' => 'php_cli', 'Value' => '' !== $php_cli ? $php_cli : '-'],
                    ['Capability' => 'proc_open', 'Value' => !empty($direct['proc_open']) ? 'ok' : 'disabled'],
                    ['Capability' => 'exec', 'Value' => !empty($direct['exec']) ? 'ok' : 'disabled'],
                    ['Capability' => 'popen', 'Value' => !empty($direct['popen']) ? 'ok' : 'disabled'],
                    ['Capability' => 'shell_exec', 'Value' => !empty($direct['shell_exec']) ? 'ok' : 'disabled'],
                ];
                \WP_CLI\Utils\format_items('table', $rows, ['Capability', 'Value']);
                break;

            case 'status':
                $status = ScannerDaemon::get_status();
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($status));
                    return;
                }
                $caps     = is_array($status['capabilities'] ?? null) ? $status['capabilities'] : [];
                $executor = (string) ($status['executor'] ?? ($caps['preferred'] ?? ''));
                $rows     = [
                    [
                        'State'     => (string) ($status['state'] ?? 'stopped'),
                        'Tier'      => (string) ($status['tier'] ?? ''),
                        'Executor'  => '' !== $executor ? $executor : '-',
                        'PID'       => !empty($status['pid']) ? (string) (int) $status['pid'] : '-',
                        'Autostart' => !empty($status['autostart']) ? 'yes' : 'no',
                        'CPU %'     => (string) (int) ($status['cpu_limit_pct'] ?? 20),
                        'Memory MB' => (string) (int) ($status['memory_limit_mb'] ?? 64),
                        'Heartbeat' => '' !== (string) ($status['heartbeat_at'] ?? '') ? (string) $status['heartbeat_at'] : '-',
                        'Socket'    => !empty($status['socket_available']) ? 'yes' : 'no',
                    ],
                ];
                \WP_CLI\Utils\format_items('table', $rows, ['State', 'Tier', 'Executor', 'PID', 'Autostart', 'CPU %', 'Memory MB', 'Heartbeat', 'Socket']);
                break;

            case 'start':
                $autostart = isset($assoc_args['autostart']) ? true : null;
                $res       = ScannerDaemon::start(null, $autostart);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                if (empty($res['success'])) {
                    \WP_CLI::error((string) ($res['error'] ?? 'Failed to start scanner daemon.'));
                    return;
                }
                $tier = (string) ($res['tier'] ?? ($res['status']['tier'] ?? ''));
                \WP_CLI::success(!empty($res['already_running']) ? "Scanner daemon already running ({$tier})." : "Scanner daemon started ({$tier}).");
                break;

            case 'stop':
                $res = ScannerDaemon::stop(null, false);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                \WP_CLI::success('Scanner daemon stop requested.');
                break;

            case 'disable':
                $res = ScannerDaemon::stop(null, true);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                \WP_CLI::success('Scanner daemon stopped and autostart disabled.');
                break;

            case 'enable':
                if (function_exists('get_option') && function_exists('update_option')) {
                    $opt                     = get_option(Settings::OPTION, []);
                    $opt                     = is_array($opt) ? $opt : [];
                    $opt['daemon_autostart'] = 1;
                    $opt['scanner_mode']     = 'process';
                    update_option(Settings::OPTION, $opt);
                }
                $res = ScannerDaemon::start(null, true);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                if (empty($res['success'])) {
                    \WP_CLI::error((string) ($res['error'] ?? 'Failed to enable and start scanner daemon.'));
                    return;
                }
                \WP_CLI::success('Scanner daemon autostart enabled and daemon started.');
                break;

            case 'tick':
                $res = ScannerDaemon::ensure_running();
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                $reason = (string) ($res['reason'] ?? (!empty($res['started']) ? 'started' : 'noop'));
                \WP_CLI::log("Daemon watchdog tick result: {$reason}");
                break;

            default:
                \WP_CLI::error("Unknown daemon action '{$action}'. Use: status, start, stop, disable, enable, tick, caps.");
        }
    }

    /**
     * Inspect and synchronize open-source threat intelligence (CISA KEV, Shodan InternetDB, Ransomware.live, YARA Forge).
     *
     * ## OPTIONS
     *
     * [<action>]
     * : One of: status (default), sync, shodan, darknet, kev, yara-forge.
     *
     * [--yara-forge]
     * : Also download YARA Forge .yar ruleset when running `sync`.
     *
     * [--ip=<ip>]
     * : Public IPv4/IPv6 address to query via Shodan InternetDB (defaults to server public IP).
     *
     * [--domain=<domain>]
     * : Domain to check against Ransomware.live leak claims (defaults to site domain).
     *
     * [--refresh]
     * : Force refresh CISA KEV catalog when running `kev`.
     *
     * [--format=<format>]
     * : Output format (table or json). Default: table.
     *
     * ## EXAMPLES
     *
     *     wp juslintek-security intel status
     *     wp juslintek-security intel sync --yara-forge
     *     wp juslintek-security intel shodan --ip=1.1.1.1
     *     wp juslintek-security intel darknet --domain=example.com
     *     wp juslintek-security intel kev
     *     wp juslintek-security intel yara-forge
     *
     * @subcommand intel
     * @when after_wp_load
     *
     * @param array<int,string>    $args       Positional args: [action].
     * @param array<string,string> $assoc_args Associative args.
     */
    public function intel($args, $assoc_args): void {
        $action = isset($args[0]) ? strtolower((string) $args[0]) : 'status';
        $format = isset($assoc_args['format']) ? strtolower((string) $assoc_args['format']) : 'table';

        switch ($action) {
            case 'status':
                $status = ThreatIntel::get_status();
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($status));
                    return;
                }
                self::render_intel_status_table($status);
                break;

            case 'sync':
                $sync_yf = isset($assoc_args['yara-forge']);
                $status  = ThreatIntel::refresh_all(null, ['sync_yara_forge' => $sync_yf]);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($status));
                    return;
                }
                self::render_intel_status_table($status);
                \WP_CLI::success('Threat intelligence synchronized.');
                break;

            case 'shodan':
                $ip  = isset($assoc_args['ip']) ? trim((string) $assoc_args['ip']) : '';
                $res = '' !== $ip
                    ? ThreatIntel::lookup_shodan_ip($ip)
                    : ThreatIntel::check_server_shodan();
                if ('' !== $ip && !empty($res['ok'])) {
                    $conn = ThreatIntel::query_optional_connectors($ip, 'ip');
                    if (!empty($conn['results'])) {
                        $res['connectors'] = $conn;
                    }
                }
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                if (!empty($res['skipped'])) {
                    \WP_CLI::warning((string) ($res['reason'] ?? 'Skipped local/private environment.'));
                    return;
                }
                if (empty($res['ok'])) {
                    \WP_CLI::error((string) ($res['error'] ?? 'Shodan InternetDB lookup failed.'));
                    return;
                }
                $risky = is_array($res['risky_ports'] ?? null) ? $res['risky_ports'] : [];
                $r_str = [];
                foreach ($risky as $rp => $rname) {
                    $r_str[] = $rp . ' (' . $rname . ')';
                }
                $rows = [
                    ['Field' => 'IP', 'Value' => (string) ($res['ip'] ?? '')],
                    ['Field' => 'Ports', 'Value' => !empty($res['ports']) ? implode(', ', (array) $res['ports']) : '-'],
                    ['Field' => 'Risky Ports', 'Value' => !empty($r_str) ? implode(', ', $r_str) : '-'],
                    ['Field' => 'CVEs', 'Value' => !empty($res['vulns']) ? implode(', ', (array) $res['vulns']) : '-'],
                    ['Field' => 'Hostnames', 'Value' => !empty($res['hostnames']) ? implode(', ', (array) $res['hostnames']) : '-'],
                    ['Field' => 'Tags', 'Value' => !empty($res['tags']) ? implode(', ', (array) $res['tags']) : '-'],
                    ['Field' => 'Checked At', 'Value' => (string) ($res['checked_at'] ?? '')],
                ];
                \WP_CLI\Utils\format_items('table', $rows, ['Field', 'Value']);
                break;

            case 'darknet':
                $domain = isset($assoc_args['domain']) && '' !== trim((string) $assoc_args['domain'])
                    ? trim((string) $assoc_args['domain'])
                    : null;
                $res = ThreatIntel::fetch_darknet_intel($domain);
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                $hits = (array) ($res['domain_hits'] ?? []);
                if ('' !== (string) ($res['domain'] ?? '')) {
                    \WP_CLI::log(sprintf('Domain %s hits: %d', (string) $res['domain'], count($hits)));
                }
                $victims = (array) ($res['recent_victims'] ?? []);
                if (empty($victims)) {
                    \WP_CLI::log('No recent Ransomware.live victim claims returned.');
                    return;
                }
                $rows = array_map(static fn(array $v): array => [
                    'Victim'     => (string) ($v['victim'] ?? $v['post_title'] ?? ''),
                    'Group'      => (string) ($v['group'] ?? ''),
                    'Country'    => (string) ($v['country'] ?? ''),
                    'Activity'   => (string) ($v['activity'] ?? ''),
                    'Discovered' => (string) ($v['discovered'] ?? $v['attackdate'] ?? ''),
                ], $victims);
                \WP_CLI\Utils\format_items('table', $rows, ['Victim', 'Group', 'Country', 'Activity', 'Discovered']);
                break;

            case 'kev':
                $status = ThreatIntel::get_status();
                if (isset($assoc_args['refresh']) || 0 === (int) ($status['kev_count'] ?? 0)) {
                    $ref = ThreatIntel::refresh_kev();
                    if (empty($ref['ok']) && 'json' !== $format) {
                        \WP_CLI::warning((string) ($ref['error'] ?? 'Failed to refresh CISA KEV catalog.'));
                    }
                    $status = ThreatIntel::get_status();
                }
                $payload = [
                    'kev_count'   => (int) ($status['kev_count'] ?? 0),
                    'kev_version' => (string) ($status['kev_version'] ?? ''),
                    'kev_recent'  => (array) ($status['kev_recent'] ?? []),
                ];
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($payload));
                    return;
                }
                \WP_CLI::log(sprintf('CISA KEV Version: %s | Total CVEs: %d', '' !== $payload['kev_version'] ? $payload['kev_version'] : '-', $payload['kev_count']));
                if (empty($payload['kev_recent'])) {
                    \WP_CLI::log('No CISA KEV entries cached.');
                    return;
                }
                $rows = array_map(static fn(array $k): array => [
                    'CVE'        => (string) ($k['cve'] ?? ''),
                    'Vendor'     => (string) ($k['vendor'] ?? ''),
                    'Product'    => (string) ($k['product'] ?? ''),
                    'Date Added' => (string) ($k['date_added'] ?? ''),
                    'Ransomware' => (string) ($k['ransomware'] ?? ''),
                    'Name'       => (string) ($k['name'] ?? ''),
                ], $payload['kev_recent']);
                \WP_CLI\Utils\format_items('table', $rows, ['CVE', 'Vendor', 'Product', 'Date Added', 'Ransomware', 'Name']);
                break;

            case 'yara-forge':
                $res = ThreatIntel::sync_yara_forge();
                if ('json' === $format) {
                    \WP_CLI::line(self::encode_json($res));
                    return;
                }
                if (empty($res['ok'])) {
                    \WP_CLI::error((string) ($res['error'] ?? 'Failed to sync YARA Forge ruleset.'));
                    return;
                }
                $rows = [
                    ['Key' => 'tag', 'Value' => (string) ($res['tag'] ?? '')],
                    ['Key' => 'mode', 'Value' => 'pure-php-yara'],
                    ['Key' => 'yar_path', 'Value' => '' !== (string) ($res['yar_path'] ?? '') ? (string) $res['yar_path'] : '-'],
                    ['Key' => 'updated_at', 'Value' => (string) ($res['updated_at'] ?? '')],
                ];
                \WP_CLI\Utils\format_items('table', $rows, ['Key', 'Value']);
                \WP_CLI::success('YARA Forge ruleset synchronized.');
                break;

            default:
                \WP_CLI::error("Unknown intel action '{$action}'. Use: status, sync, shodan, darknet, kev, yara-forge.");
        }
    }

    /**
     * @param array<string,mixed> $status
     */
    private static function render_intel_status_table(array $status): void {
        $yf      = is_array($status['yara_forge'] ?? null) ? $status['yara_forge'] : [];
        $darknet = is_array($status['darknet'] ?? null) ? $status['darknet'] : [];
        $shodan  = is_array($status['shodan_server'] ?? null) ? $status['shodan_server'] : [];
        $rows    = [
            ['Metric' => 'Updated At', 'Value' => '' !== (string) ($status['updated_at'] ?? '') ? (string) $status['updated_at'] : '-'],
            ['Metric' => 'CISA KEV Version', 'Value' => '' !== (string) ($status['kev_version'] ?? '') ? (string) $status['kev_version'] : '-'],
            ['Metric' => 'CISA KEV Count', 'Value' => (string) (int) ($status['kev_count'] ?? 0)],
            ['Metric' => 'WP Security News', 'Value' => (string) count((array) ($status['wp_news'] ?? []))],
            ['Metric' => 'YARA Forge Tag', 'Value' => '' !== (string) ($yf['tag'] ?? '') ? (string) $yf['tag'] : '-'],
            ['Metric' => 'YARA Forge Rules', 'Value' => '' !== (string) ($yf['yar_path'] ?? '') ? 'loaded (.yar)' : 'built-in only'],
            ['Metric' => 'Darknet Domain', 'Value' => '' !== (string) ($darknet['domain'] ?? '') ? (string) $darknet['domain'] : '-'],
            ['Metric' => 'Darknet Domain Hits', 'Value' => (string) count((array) ($darknet['domain_hits'] ?? []))],
            ['Metric' => 'Shodan Server IP', 'Value' => '' !== (string) ($shodan['ip'] ?? '') ? (string) $shodan['ip'] : (!empty($shodan['skipped']) ? 'skipped' : '-')],
            ['Metric' => 'IntelOwl Configured', 'Value' => !empty($status['intelowl_configured']) ? 'yes' : 'no'],
            ['Metric' => 'OTX Configured', 'Value' => !empty($status['otx_configured']) ? 'yes' : 'no'],
            ['Metric' => 'Abuse.ch Configured', 'Value' => !empty($status['abusech_configured']) ? 'yes' : 'no'],
        ];
        \WP_CLI\Utils\format_items('table', $rows, ['Metric', 'Value']);
    }

    private static function encode_json(mixed $data): string {
        $flags = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
        if (function_exists('wp_json_encode')) {
            $encoded = wp_json_encode($data, $flags);
            return is_string($encoded) ? $encoded : '{}';
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- Fallback when executed outside WordPress runtime.
        $encoded = json_encode($data, $flags);
        return is_string($encoded) ? $encoded : '{}';
    }

    /**
     * @param array<string,mixed> $step
     */
    private static function format_step_detail(array $step): string {
        $parts = [];
        foreach ($step as $k => $v) {
            if ('ok' === $k || 'skipped' === $k) {
                continue;
            }
            if (is_array($v)) {
                $parts[] = $k . '=' . (string) wp_json_encode($v, JSON_UNESCAPED_SLASHES);
            } elseif (is_bool($v)) {
                $parts[] = $k . '=' . ($v ? 'true' : 'false');
            } else {
                $parts[] = $k . '=' . (string) $v;
            }
        }
        return implode(', ', $parts);
    }
}
