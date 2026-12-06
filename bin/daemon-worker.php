<?php declare(strict_types=1);

PHP_SAPI === 'cli' || exit(1);

$root       = '';
$storage    = '';
$max_cycles = 0;

foreach (array_slice($argv ?? [], 1) as $arg) {
    if (str_starts_with($arg, '--root=')) {
        $root = substr($arg, 7);
    } elseif (str_starts_with($arg, '--storage=')) {
        $storage = substr($arg, 10);
    } elseif (str_starts_with($arg, '--max-cycles=')) {
        $max_cycles = max(0, (int) substr($arg, 13));
    }
}

$wp_load_candidates = [];
if ('' !== $root) {
    $norm_root            = rtrim(str_replace('\\', '/', $root), '/');
    $wp_load_candidates[] = $norm_root . '/wp-load.php';
    $wp_load_candidates[] = $norm_root . '/web/wp/wp-load.php';
    $wp_load_candidates[] = $norm_root . '/wp/wp-load.php';
}

$plugin_dir           = dirname(__DIR__);
$wp_load_candidates[] = dirname($plugin_dir, 3) . '/wp-load.php';
$wp_load_candidates[] = dirname($plugin_dir, 3) . '/wp/wp-load.php';
$wp_load_candidates[] = dirname($plugin_dir, 3) . '/web/wp/wp-load.php';
$wp_load_candidates[] = dirname($plugin_dir, 4) . '/wp-load.php';
$wp_load_candidates[] = dirname($plugin_dir, 4) . '/web/wp/wp-load.php';

$loaded_wp = false;
foreach (array_unique($wp_load_candidates) as $candidate) {
    if ('' !== $candidate && is_file($candidate)) {
        $_SERVER['HTTP_HOST'] ??= 'localhost';
        require_once $candidate;
        $loaded_wp = true;
        break;
    }
}

if (!$loaded_wp) {
    $fallback_root = '' !== $root ? rtrim(str_replace('\\', '/', $root), '/') : $plugin_dir;
    if (!defined('ABSPATH')) {
        define('ABSPATH', $fallback_root . '/');
    }
    if (!defined('WP_CONTENT_DIR')) {
        if (is_dir($fallback_root . '/wp-content')) {
            define('WP_CONTENT_DIR', $fallback_root . '/wp-content');
        } elseif (is_dir($fallback_root . '/app')) {
            define('WP_CONTENT_DIR', $fallback_root . '/app');
        }
    }
}

require_once $plugin_dir . '/autoload.php';

$options = [
    'max_cycles' => $max_cycles,
];
if ('' !== $root) {
    $options['project_root'] = $root;
}
if ('' !== $storage) {
    $options['storage_dir'] = $storage;
}

Juslintek\Security\ScannerDaemon::run_cli_loop($options);
