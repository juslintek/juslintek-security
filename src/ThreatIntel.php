<?php declare(strict_types=1);

namespace Juslintek\Security;

defined('ABSPATH') || exit;

/**
 * Free, keyless open-source threat intelligence and optional connector client.
 */
final class ThreatIntel {

    public const CACHE_FILE            = 'threat-intel.json';
    public const KEV_FILE              = 'cisa-kev.json';
    public const YARA_FORGE_DIR        = 'yara-forge';
    public const YARA_FORGE_YAR        = 'yara-rules-core.yar';
    public const YARA_FORGE_YARC       = 'yara-forge-core.yarc';
    public const CISA_KEV_URL            = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
    public const WP_SEC_RSS_URL          = 'https://wordpress.org/news/category/security/feed/';
    public const COMPOSER_ADVISORIES_URL = 'https://api.github.com/advisories?ecosystem=composer&per_page=15';
    public const PHP_NET_FEED_URL        = 'https://www.php.net/feed.atom';
    public const CISA_ADVISORIES_RSS_URL = 'https://www.cisa.gov/cybersecurity-advisories/all.xml';
    public const SHODAN_INTERNETDB_URL   = 'https://internetdb.shodan.io/';
    public const RANSOMWARE_LIVE_URL     = 'https://api.ransomware.live/v2';
    public const YARA_FORGE_RELEASE_API  = 'https://api.github.com/repos/YARAHQ/yara-forge/releases/latest';

    public const PUBLIC_IP_FEEDS = [
        'spamhaus_drop'       => 'https://www.spamhaus.org/drop/drop.txt',
        'emerging_threats'    => 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
        'feodo_tracker'       => 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt',
        'blocklist_de_apache' => 'https://lists.blocklist.de/lists/apache.txt',
    ];

    public const RISKY_PORTS = [
        21    => 'FTP',
        22    => 'SSH',
        23    => 'Telnet',
        445   => 'SMB',
        1433  => 'MSSQL',
        3306  => 'MySQL',
        3389  => 'RDP',
        5432  => 'PostgreSQL',
        5900  => 'VNC',
        6379  => 'Redis',
        9200  => 'Elasticsearch',
        11211 => 'Memcached',
        27017 => 'MongoDB',
    ];

    private const MAX_YARA_FORGE_BYTES = 20971520; // 20 MB

    /**
     * Read cached threat intelligence status and connector configuration flags.
     *
     * @return array<string,mixed>
     */
    public static function get_status(?string $storage_dir = null): array {
        $storage = self::resolve_storage_dir($storage_dir);
        $cache   = self::read_cache($storage);

        $yf_dir    = $storage . '/' . self::YARA_FORGE_DIR;
        $yar_file  = $yf_dir . '/' . self::YARA_FORGE_YAR;
        $yarc_file = $yf_dir . '/' . self::YARA_FORGE_YARC;
        $has_yar   = @is_file($yar_file) && (int) @filesize($yar_file) > 0; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        $has_yarc  = @is_file($yarc_file) && (int) @filesize($yarc_file) > 0; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        $yf_cache  = is_array($cache['yara_forge'] ?? null) ? $cache['yara_forge'] : [];

        $darknet_cache = is_array($cache['darknet'] ?? null) ? $cache['darknet'] : [];
        $connectors    = self::get_connector_status();

        return [
            'updated_at'          => (string) ($cache['updated_at'] ?? ''),
            'kev_count'           => (int) ($cache['kev_count'] ?? 0),
            'kev_version'         => (string) ($cache['kev_version'] ?? ''),
            'kev_recent'          => is_array($cache['kev_recent'] ?? null) ? $cache['kev_recent'] : [],
            'wp_news'             => is_array($cache['wp_news'] ?? null) ? $cache['wp_news'] : [],
            'composer_advisories' => is_array($cache['composer_advisories'] ?? null) ? $cache['composer_advisories'] : [],
            'php_news'            => is_array($cache['php_news'] ?? null) ? $cache['php_news'] : [],
            'cisa_advisories'     => is_array($cache['cisa_advisories'] ?? null) ? $cache['cisa_advisories'] : [],
            'news_stream'         => self::build_news_stream_from_cache($cache, 'all', 15),
            'shodan_server'       => is_array($cache['shodan_server'] ?? null) ? $cache['shodan_server'] : [],
            'darknet'             => [
                'domain'         => (string) ($darknet_cache['domain'] ?? ''),
                'domain_hits'    => is_array($darknet_cache['domain_hits'] ?? null) ? $darknet_cache['domain_hits'] : [],
                'recent_victims' => is_array($darknet_cache['recent_victims'] ?? null) ? $darknet_cache['recent_victims'] : [],
                'checked_at'     => (string) ($darknet_cache['checked_at'] ?? ''),
            ],
            'yara_forge'          => [
                'tag'        => (string) ($yf_cache['tag'] ?? ''),
                'compiled'   => $has_yarc,
                'yarc_path'  => $has_yarc ? $yarc_file : '',
                'yar_path'   => $has_yar ? $yar_file : '',
                'updated_at' => (string) ($yf_cache['updated_at'] ?? ''),
            ],
            'intelowl_configured' => $connectors['intelowl'],
            'otx_configured'      => $connectors['otx'],
            'abusech_configured'  => $connectors['abusech'],
            'ai_configured'       => self::is_ai_configured(),
        ];
    }

    /**
     * Refresh the CISA Known Exploited Vulnerabilities (KEV) catalog.
     *
     * @return array<string,mixed>
     */
    public static function refresh_kev(?string $storage_dir = null, ?string $raw_json_override = null): array {
        $storage = self::resolve_storage_dir($storage_dir);

        if (null !== $raw_json_override) {
            $raw = $raw_json_override;
        } else {
            $fetch = self::http_get_body(self::CISA_KEV_URL, 15);
            if (!$fetch['ok']) {
                return [
                    'ok'      => false,
                    'error'   => $fetch['error'],
                    'count'   => 0,
                    'version' => '',
                    'recent'  => [],
                ];
            }
            $raw = $fetch['body'];
        }

        $decoded = FileIntegrity::simd_decode($raw, true);
        if (!is_array($decoded) || !isset($decoded['vulnerabilities']) || !is_array($decoded['vulnerabilities'])) {
            return [
                'ok'      => false,
                'error'   => 'Invalid CISA KEV JSON payload.',
                'count'   => 0,
                'version' => '',
                'recent'  => [],
            ];
        }

        $version = trim((string) ($decoded['catalogVersion'] ?? ''));
        $map     = [];

        foreach ($decoded['vulnerabilities'] as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $cve = strtoupper(trim((string) ($entry['cveID'] ?? $entry['cve'] ?? '')));
            if ('' === $cve) {
                continue;
            }
            $map[$cve] = [
                'cve'        => $cve,
                'vendor'     => trim((string) ($entry['vendorProject'] ?? $entry['vendor'] ?? '')),
                'product'    => trim((string) ($entry['product'] ?? '')),
                'name'       => trim((string) ($entry['vulnerabilityName'] ?? $entry['name'] ?? '')),
                'date_added' => trim((string) ($entry['dateAdded'] ?? $entry['date_added'] ?? '')),
                'ransomware' => trim((string) ($entry['knownRansomwareCampaignUse'] ?? $entry['ransomware'] ?? '')),
                'due_date'   => trim((string) ($entry['dueDate'] ?? $entry['due_date'] ?? '')),
            ];
        }

        self::atomic_write($storage . '/' . self::KEV_FILE, FileIntegrity::simd_encode($map));

        $sorted = array_values($map);
        usort(
            $sorted,
            static function (array $a, array $b): int {
                $cmp = strcmp((string) $b['date_added'], (string) $a['date_added']);
                return 0 !== $cmp ? $cmp : strcmp((string) $b['cve'], (string) $a['cve']);
            }
        );
        $recent = array_slice($sorted, 0, 12);

        self::update_cache(
            $storage,
            [
                'kev_count'   => count($map),
                'kev_version' => $version,
                'kev_recent'  => $recent,
            ]
        );

        return [
            'ok'      => true,
            'count'   => count($map),
            'version' => $version,
            'recent'  => $recent,
        ];
    }

    /**
     * Load the locally cached CISA KEV map without making network requests.
     *
     * @return array<string,array<string,string>>
     */
    public static function get_kev_map(?string $storage_dir = null): array {
        $storage = self::resolve_storage_dir($storage_dir);
        $file    = $storage . '/' . self::KEV_FILE;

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
     * Query Shodan InternetDB (keyless) for a single public IPv4/IPv6 address.
     *
     * @return array<string,mixed>
     */
    public static function lookup_shodan_ip(string $ip): array {
        $ip  = trim($ip);
        $now = gmdate('c');

        if (!self::is_public_ip($ip)) {
            return [
                'ok'          => false,
                'ip'          => $ip,
                'ports'       => [],
                'risky_ports' => [],
                'vulns'       => [],
                'cpes'        => [],
                'hostnames'   => [],
                'tags'        => [],
                'checked_at'  => $now,
                'error'       => 'Invalid or non-public IP address.',
            ];
        }

        $fetch = self::http_get_body(self::SHODAN_INTERNETDB_URL . rawurlencode($ip), 8);
        if (!$fetch['ok']) {
            if (404 === $fetch['status']) {
                return [
                    'ok'          => true,
                    'ip'          => $ip,
                    'ports'       => [],
                    'risky_ports' => [],
                    'vulns'       => [],
                    'cpes'        => [],
                    'hostnames'   => [],
                    'tags'        => [],
                    'checked_at'  => $now,
                ];
            }

            return [
                'ok'          => false,
                'ip'          => $ip,
                'ports'       => [],
                'risky_ports' => [],
                'vulns'       => [],
                'cpes'        => [],
                'hostnames'   => [],
                'tags'        => [],
                'checked_at'  => $now,
                'error'       => $fetch['error'],
            ];
        }

        $data = FileIntegrity::simd_decode($fetch['body'], true);
        if (!is_array($data)) {
            return [
                'ok'          => false,
                'ip'          => $ip,
                'ports'       => [],
                'risky_ports' => [],
                'vulns'       => [],
                'cpes'        => [],
                'hostnames'   => [],
                'tags'        => [],
                'checked_at'  => $now,
                'error'       => 'Invalid JSON response from Shodan InternetDB.',
            ];
        }

        $ports = [];
        foreach ((is_array($data['ports'] ?? null) ? $data['ports'] : []) as $port) {
            $p = (int) $port;
            if ($p > 0 && $p <= 65535) {
                $ports[] = $p;
            }
        }
        $ports = array_values(array_unique($ports));
        sort($ports, SORT_NUMERIC);

        $risky_ports = [];
        foreach ($ports as $port) {
            if (isset(self::RISKY_PORTS[$port])) {
                $risky_ports[$port] = self::RISKY_PORTS[$port];
            }
        }

        return [
            'ok'          => true,
            'ip'          => $ip,
            'ports'       => $ports,
            'risky_ports' => $risky_ports,
            'vulns'       => self::normalize_string_list($data['vulns'] ?? []),
            'cpes'        => self::normalize_string_list($data['cpes'] ?? []),
            'hostnames'   => self::normalize_string_list($data['hostnames'] ?? []),
            'tags'        => self::normalize_string_list($data['tags'] ?? []),
            'checked_at'  => $now,
        ];
    }

    /**
     * Check the current server's public IP against Shodan InternetDB and cache the result.
     *
     * @return array<string,mixed>
     */
    public static function check_server_shodan(?string $storage_dir = null, ?string $ip_override = null): array {
        $storage   = self::resolve_storage_dir($storage_dir);
        $public_ip = self::resolve_public_server_ip($ip_override);

        if ('' === $public_ip) {
            $result = [
                'ok'      => false,
                'skipped' => true,
                'reason'  => 'No public server IP detected (local/private environment).',
            ];
            self::update_cache($storage, ['shodan_server' => $result]);
            return $result;
        }

        $result = self::lookup_shodan_ip($public_ip);
        self::update_cache($storage, ['shodan_server' => $result]);
        return $result;
    }

    /**
     * Fetch Ransomware.live recent victims and optional domain leak hits, stripping .onion URLs.
     *
     * @param array<string,mixed>|null $fixtures
     * @return array<string,mixed>
     */
    public static function fetch_darknet_intel(?string $domain = null, ?string $storage_dir = null, ?array $fixtures = null): array {
        $storage       = self::resolve_storage_dir($storage_dir);
        $target_domain = self::resolve_target_domain($domain);
        $public_domain = self::is_public_domain($target_domain);
        $now           = gmdate('c');

        $raw_recent = [];
        if (null !== $fixtures && array_key_exists('recent', $fixtures)) {
            $raw_recent = is_array($fixtures['recent']) ? $fixtures['recent'] : [];
        } else {
            $fetch = self::http_get_body(self::RANSOMWARE_LIVE_URL . '/recentvictims', 10);
            if ($fetch['ok']) {
                $decoded = FileIntegrity::simd_decode($fetch['body'], true);
                if (is_array($decoded)) {
                    $raw_recent = $decoded;
                }
            }
        }

        $recent_victims = [];
        foreach ($raw_recent as $row) {
            if (!is_array($row)) {
                continue;
            }
            $recent_victims[] = self::sanitize_victim_record($row);
            if (count($recent_victims) >= 12) {
                break;
            }
        }

        $raw_hits = [];
        if (null !== $fixtures && array_key_exists('domain_hits', $fixtures)) {
            $raw_hits = is_array($fixtures['domain_hits']) ? $fixtures['domain_hits'] : [];
        } elseif ($public_domain) {
            $fetch = self::http_get_body(self::RANSOMWARE_LIVE_URL . '/searchvictims/' . rawurlencode($target_domain), 10);
            if ($fetch['ok']) {
                $decoded = FileIntegrity::simd_decode($fetch['body'], true);
                if (is_array($decoded)) {
                    $raw_hits = $decoded;
                }
            }
        }

        $domain_hits = [];
        foreach ($raw_hits as $row) {
            if (is_array($row)) {
                $domain_hits[] = self::sanitize_victim_record($row);
            }
        }

        $darknet = [
            'domain'         => $public_domain ? $target_domain : '',
            'domain_hits'    => $domain_hits,
            'recent_victims' => $recent_victims,
            'checked_at'     => $now,
        ];

        self::update_cache($storage, ['darknet' => $darknet]);

        return [
            'ok'             => true,
            'domain'         => $darknet['domain'],
            'domain_hits'    => $darknet['domain_hits'],
            'recent_victims' => $darknet['recent_victims'],
            'checked_at'     => $darknet['checked_at'],
        ];
    }

    /**
     * Fetch and parse official WordPress Security News RSS entries.
     *
     * @return array<string,mixed>
     */
    public static function fetch_wp_security_news(?string $storage_dir = null, ?string $raw_xml_override = null): array {
        $storage = self::resolve_storage_dir($storage_dir);
        $raw_xml = self::resolve_feed_payload(self::WP_SEC_RSS_URL, $raw_xml_override, 10);
        if (!$raw_xml['ok']) {
            return [
                'ok'    => false,
                'error' => $raw_xml['error'],
                'items' => [],
                'count' => 0,
            ];
        }

        $parsed = self::parse_rss_items($raw_xml['body'], 10, 'WordPress Security News RSS XML');
        if (!$parsed['ok']) {
            return $parsed;
        }

        self::update_cache($storage, ['wp_news' => $parsed['items']]);

        return [
            'ok'         => true,
            'items'      => $parsed['items'],
            'count'      => count($parsed['items']),
            'checked_at' => gmdate('c'),
        ];
    }

    /**
     * Fetch and parse GitHub Security Advisories for the PHP Composer ecosystem (keyless).
     *
     * @return array<string,mixed>
     */
    public static function fetch_php_composer_advisories(?string $storage_dir = null, ?string $raw_json_override = null): array {
        $storage = self::resolve_storage_dir($storage_dir);
        $raw     = self::resolve_feed_payload(
            self::COMPOSER_ADVISORIES_URL,
            $raw_json_override,
            10,
            [
                'User-Agent' => 'Juslintek-Security/2.0',
                'Accept'     => 'application/vnd.github+json',
            ]
        );
        if (!$raw['ok']) {
            return [
                'ok'    => false,
                'error' => $raw['error'],
                'items' => [],
                'count' => 0,
            ];
        }

        $decoded = FileIntegrity::simd_decode($raw['body'], true);
        if (!is_array($decoded)) {
            return [
                'ok'    => false,
                'error' => 'Invalid Composer advisories JSON payload.',
                'items' => [],
                'count' => 0,
            ];
        }

        $items = [];
        foreach ($decoded as $entry) {
            if (!is_array($entry)) {
                continue;
            }

            $ghsa_id      = self::clean_text((string) ($entry['ghsa_id'] ?? ''));
            $cve_id       = strtoupper(self::clean_text((string) ($entry['cve_id'] ?? '')));
            $severity     = self::normalize_severity((string) ($entry['severity'] ?? 'medium'));
            $summary      = self::truncate_text(self::clean_text((string) ($entry['summary'] ?? $entry['description'] ?? '')), 240);
            $html_url     = self::validate_https_url(trim((string) ($entry['html_url'] ?? '')));
            $published_at = trim((string) ($entry['published_at'] ?? ''));

            $package = '';
            $vulns   = $entry['vulnerabilities'] ?? null;
            if (is_array($vulns) && isset($vulns[0]) && is_array($vulns[0])) {
                $pkg = $vulns[0]['package'] ?? null;
                if (is_array($pkg)) {
                    $package = self::clean_text((string) ($pkg['name'] ?? ''));
                }
            }

            if ('' === $ghsa_id && '' === $cve_id && '' === $summary && '' === $html_url) {
                continue;
            }

            $items[] = [
                'ghsa_id'      => $ghsa_id,
                'cve_id'       => $cve_id,
                'package'      => $package,
                'severity'     => $severity,
                'summary'      => $summary,
                'html_url'     => $html_url,
                'published_at' => $published_at,
            ];

            if (count($items) >= 12) {
                break;
            }
        }

        self::update_cache($storage, ['composer_advisories' => $items]);

        return [
            'ok'         => true,
            'items'      => $items,
            'count'      => count($items),
            'checked_at' => gmdate('c'),
        ];
    }

    /**
     * Fetch and parse official PHP.net release and security Atom feed entries.
     *
     * @return array<string,mixed>
     */
    public static function fetch_php_releases_news(?string $storage_dir = null, ?string $raw_atom_override = null): array {
        $storage = self::resolve_storage_dir($storage_dir);
        $raw     = self::resolve_feed_payload(
            self::PHP_NET_FEED_URL,
            $raw_atom_override,
            10,
            ['User-Agent' => 'Juslintek-Security/2.0']
        );
        if (!$raw['ok']) {
            return [
                'ok'    => false,
                'error' => $raw['error'],
                'items' => [],
                'count' => 0,
            ];
        }

        $parsed = self::parse_atom_entries($raw['body'], 8);
        if (!$parsed['ok']) {
            return $parsed;
        }

        self::update_cache($storage, ['php_news' => $parsed['items']]);

        return [
            'ok'         => true,
            'items'      => $parsed['items'],
            'count'      => count($parsed['items']),
            'checked_at' => gmdate('c'),
        ];
    }

    /**
     * Fetch and parse CISA Cybersecurity Advisories RSS entries.
     *
     * @return array<string,mixed>
     */
    public static function fetch_cisa_advisories(?string $storage_dir = null, ?string $raw_xml_override = null): array {
        $storage = self::resolve_storage_dir($storage_dir);
        $raw_xml = self::resolve_feed_payload(
            self::CISA_ADVISORIES_RSS_URL,
            $raw_xml_override,
            10,
            ['User-Agent' => 'Juslintek-Security/2.0']
        );
        if (!$raw_xml['ok']) {
            return [
                'ok'    => false,
                'error' => $raw_xml['error'],
                'items' => [],
                'count' => 0,
            ];
        }

        $parsed = self::parse_rss_items($raw_xml['body'], 10, 'CISA Advisories RSS XML');
        if (!$parsed['ok']) {
            return $parsed;
        }

        self::update_cache($storage, ['cisa_advisories' => $parsed['items']]);

        return [
            'ok'         => true,
            'items'      => $parsed['items'],
            'count'      => count($parsed['items']),
            'checked_at' => gmdate('c'),
        ];
    }

    /**
     * Build a normalized, chronologically sorted security news stream from cached feeds.
     *
     * @return array<int,array<string,mixed>>
     */
    public static function get_news_stream(?string $storage_dir = null, string $category = 'all', int $limit = 18): array {
        $storage = self::resolve_storage_dir($storage_dir);
        $cache   = self::read_cache($storage);
        return self::build_news_stream_from_cache($cache, $category, $limit);
    }

    /**
     * Generate an optional opt-in AI summary of a secret-free configuration audit via Ollama or OpenAI-compatible API.
     *
     * @param array<string,mixed>|null $config_audit
     * @return array<string,mixed>
     */
    public static function generate_ai_summary(?array $config_audit = null, ?string $storage_dir = null): array {
        $settings = function_exists('get_option') ? Settings::all() : Settings::defaults();
        $provider = strtolower(trim((string) ($settings['ai_provider'] ?? 'none')));
        $endpoint = trim((string) ($settings['ai_endpoint'] ?? ''));
        $model    = trim((string) ($settings['ai_model'] ?? ''));
        $api_key  = trim((string) ($settings['ai_api_key'] ?? ''));

        if (!in_array($provider, ['ollama', 'openai'], true) || '' === $endpoint) {
            return [
                'ok'         => false,
                'configured' => false,
                'message'    => 'AI advisor is optional and disabled. Using built-in zero-cost deterministic ConfigAuditor recommendations.',
            ];
        }

        $validated_endpoint = self::validate_ai_endpoint($provider, $endpoint);
        if ('' === $validated_endpoint) {
            return [
                'ok'         => false,
                'configured' => false,
                'provider'   => $provider,
                'message'    => 'Invalid AI endpoint URL for the selected provider.',
            ];
        }

        if ('' === $model) {
            $model = 'ollama' === $provider ? 'llama3.2' : 'gpt-4o-mini';
        }

        if (null === $config_audit) {
            if (class_exists(ConfigAuditor::class) && method_exists(ConfigAuditor::class, 'audit')) {
                $config_audit = ConfigAuditor::audit(null, $storage_dir);
            } else {
                $config_audit = SecurityAudit::run(null, $storage_dir);
            }
        }

        if (class_exists(ConfigAuditor::class) && method_exists(ConfigAuditor::class, 'build_safe_ai_prompt_context')) {
            $raw_context = ConfigAuditor::build_safe_ai_prompt_context($config_audit);
            $prompt_ctx  = is_array($raw_context) ? FileIntegrity::simd_encode($raw_context) : (string) $raw_context;
        } else {
            $prompt_ctx = self::build_fallback_ai_context($config_audit);
        }

        if ('ollama' === $provider) {
            $base       = rtrim($validated_endpoint, '/');
            $target_url = (str_ends_with($base, '/api/generate') || str_ends_with($base, '/api/chat'))
                ? $base
                : $base . '/api/generate';

            $res = self::http_post_json(
                $target_url,
                [
                    'model'  => $model,
                    'prompt' => "Summarize the following sanitized WordPress/PHP security configuration audit into prioritized, actionable hardening steps:\n\n" . $prompt_ctx,
                    'stream' => false,
                ],
                [],
                20,
                true
            );

            if (!$res['ok']) {
                return [
                    'ok'         => false,
                    'configured' => true,
                    'provider'   => $provider,
                    'model'      => $model,
                    'error'      => (string) ($res['error'] ?? 'Ollama request failed.'),
                    'message'    => 'AI summary request failed: ' . (string) ($res['error'] ?? 'Unknown error'),
                ];
            }

            $data    = is_array($res['data'] ?? null) ? $res['data'] : [];
            $summary = self::clean_text((string) ($data['response'] ?? ($data['message']['content'] ?? '')));
        } else {
            $base       = rtrim($validated_endpoint, '/');
            $target_url = str_ends_with($base, '/chat/completions')
                ? $base
                : (str_ends_with($base, '/v1') ? $base . '/chat/completions' : $base . '/v1/chat/completions');

            $headers = [];
            if ('' !== $api_key) {
                $headers['Authorization'] = 'Bearer ' . $api_key;
            }

            $res = self::http_post_json(
                $target_url,
                [
                    'model'       => $model,
                    'messages'    => [
                        [
                            'role'    => 'system',
                            'content' => 'You are a concise WordPress and PHP server security advisor. Provide prioritized hardening recommendations based strictly on the sanitized audit summary.',
                        ],
                        [
                            'role'    => 'user',
                            'content' => $prompt_ctx,
                        ],
                    ],
                    'temperature' => 0.2,
                ],
                $headers,
                20,
                false
            );

            if (!$res['ok']) {
                return [
                    'ok'         => false,
                    'configured' => true,
                    'provider'   => $provider,
                    'model'      => $model,
                    'error'      => (string) ($res['error'] ?? 'OpenAI-compatible request failed.'),
                    'message'    => 'AI summary request failed: ' . (string) ($res['error'] ?? 'Unknown error'),
                ];
            }

            $data    = is_array($res['data'] ?? null) ? $res['data'] : [];
            $choices = is_array($data['choices'] ?? null) ? $data['choices'] : [];
            $first   = is_array($choices[0] ?? null) ? $choices[0] : [];
            $msg     = is_array($first['message'] ?? null) ? $first['message'] : [];
            $summary = self::clean_text((string) ($msg['content'] ?? ($first['text'] ?? '')));
        }

        if ('' === $summary) {
            return [
                'ok'         => false,
                'configured' => true,
                'provider'   => $provider,
                'model'      => $model,
                'error'      => 'Empty summary returned by AI provider.',
                'message'    => 'AI provider returned an empty response.',
            ];
        }

        return [
            'ok'       => true,
            'summary'  => $summary,
            'provider' => $provider,
            'model'    => $model,
        ];
    }

    /**
     * Return the active YARA Forge .yar rules path, or null if absent.
     */
    public static function get_yara_forge_rules_path(?string $storage_dir = null): ?string {
        $storage = self::resolve_storage_dir($storage_dir);
        $yf_dir  = $storage . '/' . self::YARA_FORGE_DIR;

        $yar = $yf_dir . '/' . self::YARA_FORGE_YAR;
        if (@is_file($yar) && (int) @filesize($yar) > 0) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return $yar;
        }

        $yarc = $yf_dir . '/' . self::YARA_FORGE_YARC;
        if (@is_file($yarc) && (int) @filesize($yarc) > 0) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return $yarc;
        }

        return null;
    }

    /**
     * Sync YARA Forge weekly curated core .yar ruleset for pure-PHP signature matching.
     *
     * @return array<string,mixed>
     */
    public static function sync_yara_forge(?string $storage_dir = null, ?string $zip_override = null): array {
        if (!class_exists('ZipArchive')) {
            return [
                'ok'        => false,
                'error'     => 'PHP ZipArchive extension is not available.',
                'tag'       => '',
                'compiled'  => false,
                'yarc_path' => '',
                'yar_path'  => '',
            ];
        }

        $storage = self::resolve_storage_dir($storage_dir);
        $yf_dir  = $storage . '/' . self::YARA_FORGE_DIR;
        self::ensure_hardened_dir($storage);
        self::ensure_hardened_dir($yf_dir);

        $tag          = '';
        $zip_path     = '';
        $owns_tmp_zip = false;

        if (null !== $zip_override && '' !== $zip_override) {
            if (!@is_file($zip_override) || !@is_readable($zip_override)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                return [
                    'ok'        => false,
                    'error'     => 'YARA Forge ZIP override file is missing or unreadable.',
                    'tag'       => '',
                    'compiled'  => false,
                    'yarc_path' => '',
                    'yar_path'  => '',
                ];
            }
            $zip_path = $zip_override;
            $tag      = 'local';
        } else {
            $http_get = function_exists('wp_safe_remote_get') ? 'wp_safe_remote_get' : '';
            if ('' === $http_get) {
                return [
                    'ok'        => false,
                    'error'     => 'WordPress HTTP API is unavailable.',
                    'tag'       => '',
                    'compiled'  => false,
                    'yarc_path' => '',
                    'yar_path'  => '',
                ];
            }

            $meta_fetch = self::http_get_body(
                self::YARA_FORGE_RELEASE_API,
                15,
                [
                    'User-Agent' => 'Juslintek-Security/2.0',
                    'Accept'     => 'application/vnd.github+json',
                ]
            );
            if (!$meta_fetch['ok']) {
                return [
                    'ok'        => false,
                    'error'     => 'Failed to fetch YARA Forge release metadata: ' . $meta_fetch['error'],
                    'tag'       => '',
                    'compiled'  => false,
                    'yarc_path' => '',
                    'yar_path'  => '',
                ];
            }

            $release = FileIntegrity::simd_decode($meta_fetch['body'], true);
            if (!is_array($release)) {
                return [
                    'ok'        => false,
                    'error'     => 'Invalid YARA Forge release JSON.',
                    'tag'       => '',
                    'compiled'  => false,
                    'yarc_path' => '',
                    'yar_path'  => '',
                ];
            }

            $tag       = trim((string) ($release['tag_name'] ?? ''));
            $asset_url = '';
            foreach ((is_array($release['assets'] ?? null) ? $release['assets'] : []) as $asset) {
                if (!is_array($asset)) {
                    continue;
                }
                $name = (string) ($asset['name'] ?? '');
                $url  = trim((string) ($asset['browser_download_url'] ?? ''));
                if (str_ends_with($name, 'yara-forge-rules-core.zip')
                    && '' !== self::validate_https_url($url)
                    && str_starts_with($url, 'https://github.com/YARAHQ/yara-forge/')
                ) {
                    $asset_url = $url;
                    break;
                }
            }

            if ('' === $asset_url) {
                return [
                    'ok'        => false,
                    'error'     => 'Could not locate yara-forge-rules-core.zip asset in latest release.',
                    'tag'       => $tag,
                    'compiled'  => false,
                    'yarc_path' => '',
                    'yar_path'  => '',
                ];
            }

            $tmp_zip = @tempnam($yf_dir, 'gs_yf_'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            if (false === $tmp_zip) {
                return [
                    'ok'        => false,
                    'error'     => 'Failed to allocate temporary file for YARA Forge ZIP.',
                    'tag'       => $tag,
                    'compiled'  => false,
                    'yarc_path' => '',
                    'yar_path'  => '',
                ];
            }

            $zip_path     = $tmp_zip;
            $owns_tmp_zip = true;

            $dl = $http_get(
                $asset_url,
                [
                    'timeout'  => 30,
                    'stream'   => true,
                    'filename' => $zip_path,
                    'headers'  => ['User-Agent' => 'Juslintek-Security/2.0'],
                ]
            );
            if (function_exists('is_wp_error') && is_wp_error($dl)) {
                @unlink($zip_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
                return [
                    'ok'        => false,
                    'error'     => 'Download failed: ' . $dl->get_error_message(),
                    'tag'       => $tag,
                    'compiled'  => false,
                    'yarc_path' => '',
                    'yar_path'  => '',
                ];
            }

            $dl_code = function_exists('wp_remote_retrieve_response_code')
                ? (int) wp_remote_retrieve_response_code($dl)
                : 0;
            if (200 !== $dl_code || !@is_file($zip_path) || 0 === (int) @filesize($zip_path)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                @unlink($zip_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
                return [
                    'ok'        => false,
                    'error'     => 'YARA Forge ZIP download failed with HTTP ' . $dl_code . '.',
                    'tag'       => $tag,
                    'compiled'  => false,
                    'yarc_path' => '',
                    'yar_path'  => '',
                ];
            }
        }

        $yar_content = null;
        $extract_err = '';
        $zip         = new \ZipArchive();

        try {
            if (true !== $zip->open($zip_path)) {
                return [
                    'ok'        => false,
                    'error'     => 'Failed to open YARA Forge ZIP archive.',
                    'tag'       => $tag,
                    'compiled'  => false,
                    'yarc_path' => '',
                    'yar_path'  => '',
                ];
            }

            $num_files = $zip->numFiles;
            for ($i = 0; $i < $num_files; $i++) {
                $entry_name = (string) $zip->getNameIndex($i);
                $norm_name  = str_replace('\\', '/', $entry_name);

                if ('' === $norm_name || str_contains($norm_name, "\0") || str_contains($norm_name, '..')) {
                    continue;
                }

                if (!str_ends_with($norm_name, self::YARA_FORGE_YAR)) {
                    continue;
                }
                if (basename($norm_name) !== self::YARA_FORGE_YAR) {
                    continue;
                }

                $stat = $zip->statIndex($i);
                $size = is_array($stat) && isset($stat['size']) ? (int) $stat['size'] : 0;
                if ($size <= 0 || $size > self::MAX_YARA_FORGE_BYTES) {
                    $extract_err = 'YARA Forge ruleset size is invalid or exceeds 20 MB limit.';
                    break;
                }

                $raw_entry = $zip->getFromIndex($i);
                if (!is_string($raw_entry) || '' === $raw_entry || strlen($raw_entry) > self::MAX_YARA_FORGE_BYTES) {
                    $extract_err = 'Failed to read YARA Forge ruleset from ZIP archive.';
                    break;
                }

                $yar_content = $raw_entry;
                break;
            }

            $zip->close();
        } finally {
            if ($owns_tmp_zip && '' !== $zip_path && @is_file($zip_path)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
                @unlink($zip_path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
            }
        }

        if (null === $yar_content) {
            return [
                'ok'        => false,
                'error'     => '' !== $extract_err ? $extract_err : 'yara-rules-core.yar not found inside ZIP archive.',
                'tag'       => $tag,
                'compiled'  => false,
                'yarc_path' => '',
                'yar_path'  => '',
            ];
        }

        $yar_target = $yf_dir . '/' . self::YARA_FORGE_YAR;
        self::atomic_write($yar_target, $yar_content);

        // Pure-PHP ruleset mode: never download or execute external YARA binaries.
        $has_yarc = false;
        $now      = gmdate('c');

        $yf_meta = [
            'tag'        => $tag,
            'compiled'   => false,
            'yarc_path'  => '',
            'yar_path'   => $yar_target,
            'updated_at' => $now,
        ];
        self::update_cache($storage, ['yara_forge' => $yf_meta]);

        return [
            'ok'         => true,
            'tag'        => $tag,
            'compiled'   => $has_yarc,
            'yarc_path'  => $yf_meta['yarc_path'],
            'yar_path'   => $yar_target,
            'updated_at' => $now,
        ];
    }

    /**
     * Fetch and parse keyless public IP blocklists (Spamhaus DROP, Emerging Threats, Feodo, Blocklist.de).
     *
     * @param array<string,string>|null $fixtures
     * @return array{ips:array<int,string>,sources:array<string,array<string,mixed>>}
     */
    public static function fetch_public_ip_feeds(int $max_total = 10000, ?array $fixtures = null): array {
        if ($max_total <= 0) {
            return ['ips' => [], 'sources' => []];
        }

        $feeds   = null !== $fixtures ? $fixtures : self::PUBLIC_IP_FEEDS;
        $seen    = [];
        $sources = [];

        foreach ($feeds as $source_name => $url_or_body) {
            $source_key = (string) $source_name;
            $body       = '';

            if (null !== $fixtures) {
                $body = (string) $url_or_body;
            } else {
                $fetch = self::http_get_body((string) $url_or_body, 10);
                if (!$fetch['ok']) {
                    $sources[$source_key] = [
                        'ok'    => false,
                        'count' => 0,
                        'error' => $fetch['error'],
                    ];
                    continue;
                }
                $body = $fetch['body'];
            }

            $source_count = 0;
            $lines        = preg_split('/\R/', $body);
            if (is_array($lines)) {
                foreach ($lines as $line) {
                    if (count($seen) >= $max_total) {
                        break;
                    }
                    $stripped = (string) preg_replace('/[;#].*$/', '', $line);
                    $trimmed  = trim($stripped);
                    if ('' === $trimmed) {
                        continue;
                    }
                    $tokens = preg_split('/\s+/', $trimmed);
                    if (!is_array($tokens) || empty($tokens[0])) {
                        continue;
                    }
                    $candidate = trim((string) $tokens[0]);
                    if (!SignatureFeed::is_valid_ip_or_cidr($candidate)) {
                        continue;
                    }
                    if (!isset($seen[$candidate])) {
                        $seen[$candidate] = true;
                        ++$source_count;
                    }
                }
            }

            $sources[$source_key] = [
                'ok'    => true,
                'count' => $source_count,
            ];

            if (count($seen) >= $max_total) {
                break;
            }
        }

        return [
            'ips'     => array_keys($seen),
            'sources' => $sources,
        ];
    }

    /**
     * Query optional user-configured threat intelligence connectors (IntelOwl, AlienVault OTX, Abuse.ch ThreatFox).
     *
     * @return array{configured:array{intelowl:bool,otx:bool,abusech:bool},results:array<string,mixed>}
     */
    public static function query_optional_connectors(string $observable, string $type = 'ip'): array {
        $observable = trim($observable);
        $type       = strtolower(trim($type));

        $intelowl_url = trim(Settings::get_string('intelowl_url'));
        $intelowl_key = trim(Settings::get_string('intelowl_api_key'));
        $otx_key      = trim(Settings::get_string('otx_api_key'));
        $abusech_key  = trim(Settings::get_string('abusech_auth_key'));

        $configured = [
            'intelowl' => '' !== $intelowl_key && '' !== self::validate_https_url($intelowl_url),
            'otx'      => '' !== $otx_key,
            'abusech'  => '' !== $abusech_key,
        ];

        $results = [];
        if ('' === $observable) {
            return [
                'configured' => $configured,
                'results'    => $results,
            ];
        }

        if ($configured['intelowl']) {
            $endpoint = rtrim(self::validate_https_url($intelowl_url), '/') . '/api/analyze_observable';
            $auth_hdr = (str_starts_with($intelowl_key, 'Token ') || str_starts_with($intelowl_key, 'Bearer '))
                ? $intelowl_key
                : 'Token ' . $intelowl_key;

            $results['intelowl'] = self::http_post_json(
                $endpoint,
                [
                    'observable_name'           => $observable,
                    'observable_classification' => '' !== $type ? $type : 'ip',
                ],
                ['Authorization' => $auth_hdr],
                10
            );
        }

        if ($configured['otx']) {
            $section  = self::resolve_otx_section($observable, $type);
            $endpoint = 'https://otx.alienvault.com/api/v1/indicators/' . $section . '/' . rawurlencode($observable) . '/general';
            $fetch    = self::http_get_body(
                $endpoint,
                10,
                [
                    'X-OTX-API-KEY' => $otx_key,
                    'Accept'        => 'application/json',
                ]
            );
            if ($fetch['ok']) {
                $decoded        = FileIntegrity::simd_decode($fetch['body'], true);
                $results['otx'] = is_array($decoded)
                    ? ['ok' => true, 'data' => $decoded]
                    : ['ok' => false, 'error' => 'Invalid JSON from AlienVault OTX.'];
            } else {
                $results['otx'] = ['ok' => false, 'error' => $fetch['error']];
            }
        }

        if ($configured['abusech']) {
            $results['abusech'] = self::http_post_json(
                'https://threatfox-api.abuse.ch/api/v1/',
                [
                    'query'       => 'search_ioc',
                    'search_term' => $observable,
                ],
                ['Auth-Key' => $abusech_key],
                10
            );
        }

        return [
            'configured' => $configured,
            'results'    => $results,
        ];
    }

    /**
     * Refresh all enabled keyless threat intelligence sources and return the updated status.
     *
     * @param array<string,mixed> $options
     * @return array<string,mixed>
     */
    public static function refresh_all(?string $storage_dir = null, array $options = []): array {
        $kev_override      = isset($options['kev_json']) && is_string($options['kev_json']) ? $options['kev_json'] : null;
        $news_override     = isset($options['wp_news_xml']) && is_string($options['wp_news_xml']) ? $options['wp_news_xml'] : null;
        $composer_override = isset($options['composer_json']) && is_string($options['composer_json']) ? $options['composer_json'] : null;
        $php_news_override = isset($options['php_news_atom']) && is_string($options['php_news_atom']) ? $options['php_news_atom'] : null;
        $cisa_override     = isset($options['cisa_xml']) && is_string($options['cisa_xml']) ? $options['cisa_xml'] : null;
        $darknet_domain    = isset($options['domain']) && is_string($options['domain']) ? $options['domain'] : null;
        $darknet_fixtures  = isset($options['darknet_fixtures']) && is_array($options['darknet_fixtures']) ? $options['darknet_fixtures'] : null;
        $shodan_override   = isset($options['shodan_ip']) && is_string($options['shodan_ip']) ? $options['shodan_ip'] : null;
        $yf_zip_override   = isset($options['yara_forge_zip']) && is_string($options['yara_forge_zip']) ? $options['yara_forge_zip'] : null;

        self::refresh_kev($storage_dir, $kev_override);
        self::fetch_wp_security_news($storage_dir, $news_override);
        self::fetch_php_composer_advisories($storage_dir, $composer_override);
        self::fetch_php_releases_news($storage_dir, $php_news_override);
        self::fetch_cisa_advisories($storage_dir, $cisa_override);
        self::fetch_darknet_intel($darknet_domain, $storage_dir, $darknet_fixtures);
        self::check_server_shodan($storage_dir, $shodan_override);

        $sync_yf = !empty($options['sync_yara_forge'])
            || Settings::get_bool('sync_yara_forge', false)
            || Settings::get_bool('yara_forge_enabled', false);
        if ($sync_yf) {
            self::sync_yara_forge($storage_dir, $yf_zip_override);
        }

        return self::get_status($storage_dir);
    }

    /**
     * @return array{intelowl:bool,otx:bool,abusech:bool}
     */
    private static function get_connector_status(): array {
        $intelowl_url = trim(Settings::get_string('intelowl_url'));
        $intelowl_key = trim(Settings::get_string('intelowl_api_key'));
        $otx_key      = trim(Settings::get_string('otx_api_key'));
        $abusech_key  = trim(Settings::get_string('abusech_auth_key'));

        return [
            'intelowl' => '' !== $intelowl_key && '' !== self::validate_https_url($intelowl_url),
            'otx'      => '' !== $otx_key,
            'abusech'  => '' !== $abusech_key,
        ];
    }

    private static function resolve_otx_section(string $observable, string $type): string {
        if ('ip' === $type || false !== filter_var($observable, FILTER_VALIDATE_IP)) {
            return str_contains($observable, ':') ? 'IPv6' : 'IPv4';
        }
        if (in_array($type, ['hash', 'md5', 'sha1', 'sha256'], true)) {
            return 'file';
        }
        if ('url' === $type) {
            return 'url';
        }
        if ('hostname' === $type) {
            return 'hostname';
        }
        return 'domain';
    }

    private static function is_public_ip(string $ip): bool {
        if ('' === $ip) {
            return false;
        }
        return false !== filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
    }

    private static function resolve_public_server_ip(?string $ip_override): string {
        if (null !== $ip_override) {
            $candidate = trim($ip_override);
            return self::is_public_ip($candidate) ? $candidate : '';
        }

        if (isset($_SERVER['SERVER_ADDR'])) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- IPv4/IPv6 address validated strictly via filter_var(FILTER_VALIDATE_IP).
            $server_addr = trim((string) $_SERVER['SERVER_ADDR']);
            if (self::is_public_ip($server_addr)) {
                return $server_addr;
            }
        }

        $site_host = self::resolve_target_domain(null);
        if ('' !== $site_host && self::is_public_domain($site_host) && function_exists('gethostbyname')) {
            $resolved = @gethostbyname($site_host); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level DNS probe in restricted environments.
            if (is_string($resolved) && $resolved !== $site_host && self::is_public_ip($resolved)) {
                return $resolved;
            }
        }

        return '';
    }

    private static function resolve_target_domain(?string $domain): string {
        if (null !== $domain && '' !== trim($domain)) {
            $raw = trim($domain);
            if (str_contains($raw, '://')) {
                $host = self::parse_url_host($raw);
                return strtolower($host);
            }
            $host = preg_replace('/:\d+$/', '', $raw);
            return strtolower(trim((string) $host));
        }

        if (function_exists('home_url')) {
            $home = (string) home_url();
            $host = self::parse_url_host($home);
            if ('' !== $host) {
                return strtolower($host);
            }
        }

        return '';
    }

    private static function is_public_domain(string $domain): bool {
        $domain = strtolower(trim($domain, ". \t\n\r\0\x0B"));
        if ('' === $domain || !str_contains($domain, '.')) {
            return false;
        }
        if ('localhost' === $domain || '127.0.0.1' === $domain || '::1' === $domain) {
            return false;
        }
        if (false !== filter_var($domain, FILTER_VALIDATE_IP)) {
            return false;
        }
        foreach (['.local', '.test', '.localhost', '.internal', '.invalid', '.example'] as $suffix) {
            if (str_ends_with($domain, $suffix)) {
                return false;
            }
        }
        return 1 === preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/', $domain);
    }

    /**
     * @param array<string,mixed> $row
     * @return array<string,string>
     */
    private static function sanitize_victim_record(array $row): array {
        $victim = self::strip_onion_urls(self::clean_text((string) ($row['victim'] ?? $row['post_title'] ?? '')));
        $title  = self::strip_onion_urls(self::clean_text((string) ($row['post_title'] ?? $row['victim'] ?? '')));

        return [
            'victim'     => $victim,
            'post_title' => $title,
            'group'      => self::strip_onion_urls(self::clean_text((string) ($row['group'] ?? $row['group_name'] ?? ''))),
            'country'    => self::clean_text((string) ($row['country'] ?? '')),
            'activity'   => self::strip_onion_urls(self::clean_text((string) ($row['activity'] ?? ''))),
            'discovered' => self::clean_text((string) ($row['discovered'] ?? '')),
            'attackdate' => self::clean_text((string) ($row['attackdate'] ?? '')),
        ];
    }

    private static function strip_onion_urls(string $text): string {
        if ('' === $text) {
            return '';
        }
        $cleaned = preg_replace('/(?:https?:\/\/)?[a-z0-9.-]+\.onion(?:\/[^\s]*)?/i', '', $text);
        return trim((string) preg_replace('/\s+/', ' ', (string) $cleaned));
    }

    private static function clean_text(string $text): string {
        $stripped = function_exists('wp_strip_all_tags')
            ? wp_strip_all_tags($text)
            : strip_tags($text); // phpcs:ignore WordPress.WP.AlternativeFunctions.strip_tags_strip_tags -- Fallback when executed outside WordPress runtime.
        $decoded = html_entity_decode($stripped, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        return trim((string) preg_replace('/\s+/', ' ', $decoded));
    }

    /**
     * @param array<string,string> $headers
     * @return array{ok:bool,body:string,error:string}
     */
    private static function resolve_feed_payload(string $url, ?string $override, int $timeout = 10, array $headers = []): array {
        if (null !== $override) {
            return ['ok' => true, 'body' => $override, 'error' => ''];
        }

        $fetch = self::http_get_body($url, $timeout, $headers);
        if (!$fetch['ok']) {
            return ['ok' => false, 'body' => '', 'error' => $fetch['error']];
        }

        return ['ok' => true, 'body' => $fetch['body'], 'error' => ''];
    }

    /**
     * @return array<string,mixed>
     */
    private static function parse_rss_items(string $raw_xml, int $limit, string $label): array {
        if ('' === trim($raw_xml) || false !== stripos($raw_xml, '<!ENTITY')) {
            return [
                'ok'    => false,
                'error' => 'Invalid or empty RSS XML payload.',
                'items' => [],
                'count' => 0,
            ];
        }

        $prev = libxml_use_internal_errors(true);
        $xml  = @simplexml_load_string($raw_xml, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOCDATA); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Guard malformed external RSS XML without emitting warnings.
        libxml_clear_errors();
        libxml_use_internal_errors($prev);

        if (!$xml instanceof \SimpleXMLElement) {
            return [
                'ok'    => false,
                'error' => 'Failed to parse ' . $label . '.',
                'items' => [],
                'count' => 0,
            ];
        }

        $items     = [];
        $raw_items = $xml->channel->item ?? ($xml->item ?? []);
        foreach ($raw_items as $entry) {
            $title   = self::clean_text((string) ($entry->title ?? ''));
            $link    = self::validate_https_url(trim((string) ($entry->link ?? '')));
            $pubdate = trim((string) ($entry->pubDate ?? ''));
            $summary = self::truncate_text(self::clean_text((string) ($entry->description ?? '')), 240);

            if ('' === $title && '' === $link) {
                continue;
            }

            $items[] = [
                'title'   => $title,
                'link'    => $link,
                'pubDate' => $pubdate,
                'summary' => $summary,
            ];

            if (count($items) >= $limit) {
                break;
            }
        }

        return [
            'ok'    => true,
            'items' => $items,
            'count' => count($items),
        ];
    }

    /**
     * Parse up to $limit Atom <entry> nodes while capping large feeds at 256 KB.
     *
     * @return array<string,mixed>
     */
    private static function parse_atom_entries(string $raw_atom, int $limit): array {
        if ('' === trim($raw_atom) || false !== stripos($raw_atom, '<!ENTITY')) {
            return [
                'ok'    => false,
                'error' => 'Invalid or empty Atom XML payload.',
                'items' => [],
                'count' => 0,
            ];
        }

        $chunk = strlen($raw_atom) > 262144 ? substr($raw_atom, 0, 262144) : $raw_atom;
        if (strlen($raw_atom) > 262144) {
            $last_entry_end = strrpos($chunk, '</entry>');
            if (false !== $last_entry_end) {
                $chunk = substr($chunk, 0, $last_entry_end + 8);
                if (false === stripos($chunk, '</feed>')) {
                    $chunk .= "\n</feed>";
                }
            }
        }

        $prev = libxml_use_internal_errors(true);
        $xml  = @simplexml_load_string($chunk, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOCDATA); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Guard malformed external Atom XML without emitting warnings.
        libxml_clear_errors();
        libxml_use_internal_errors($prev);

        if (!$xml instanceof \SimpleXMLElement && preg_match_all('/<entry\b[^>]*>.*?<\/entry>/is', $chunk, $matches)) {
            $subset = array_slice($matches[0], 0, $limit);
            $prev   = libxml_use_internal_errors(true);
            $xml    = @simplexml_load_string( // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Guard malformed external Atom XML fragments without emitting warnings.
                '<feed xmlns="http://www.w3.org/2005/Atom">' . implode("\n", $subset) . '</feed>',
                'SimpleXMLElement',
                LIBXML_NONET | LIBXML_NOCDATA
            );
            libxml_clear_errors();
            libxml_use_internal_errors($prev);
        }

        if (!$xml instanceof \SimpleXMLElement) {
            return [
                'ok'    => false,
                'error' => 'Failed to parse PHP.net Atom feed.',
                'items' => [],
                'count' => 0,
            ];
        }

        $items       = [];
        $raw_entries = $xml->entry ?? [];
        foreach ($raw_entries as $entry) {
            $title = self::clean_text((string) ($entry->title ?? ''));
            $link  = '';

            if (isset($entry->link)) {
                foreach ($entry->link as $lnk) {
                    $rel       = strtolower(trim((string) ($lnk['rel'] ?? '')));
                    $href      = self::validate_https_url(trim((string) ($lnk['href'] ?? '')));
                    $text_link = '' !== $href ? $href : self::validate_https_url(trim((string) $lnk));
                    if ('' !== $text_link) {
                        $link = $text_link;
                        if ('' === $rel || 'alternate' === $rel) {
                            break;
                        }
                    }
                }
            }

            if ('' === $link) {
                $link = self::validate_https_url(trim((string) ($entry->id ?? '')));
            }

            $published_at = trim((string) ($entry->updated ?? $entry->published ?? ''));

            $raw_summary = '';
            if (isset($entry->summary)) {
                $raw_summary = trim((string) $entry->summary);
                if ('' === $raw_summary) {
                    $raw_summary = (string) $entry->summary->asXML();
                }
            } elseif (isset($entry->content)) {
                $raw_summary = trim((string) $entry->content);
                if ('' === $raw_summary) {
                    $raw_summary = (string) $entry->content->asXML();
                }
            }
            $summary = self::truncate_text(self::clean_text($raw_summary), 240);

            if ('' === $title && '' === $link) {
                continue;
            }

            $items[] = [
                'title'        => $title,
                'link'         => $link,
                'published_at' => $published_at,
                'summary'      => $summary,
            ];

            if (count($items) >= $limit) {
                break;
            }
        }

        return [
            'ok'    => true,
            'items' => $items,
            'count' => count($items),
        ];
    }

    /**
     * @param array<string,mixed> $cache
     * @return array<int,array<string,mixed>>
     */
    private static function build_news_stream_from_cache(array $cache, string $category, int $limit): array {
        if ($limit <= 0) {
            return [];
        }

        $filter = strtolower(trim($category));
        $cards  = [];

        foreach ((is_array($cache['wp_news'] ?? null) ? $cache['wp_news'] : []) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $title        = self::strip_onion_urls(self::clean_text((string) ($row['title'] ?? '')));
            $summary      = self::truncate_text(self::strip_onion_urls(self::clean_text((string) ($row['summary'] ?? ''))), 240);
            $url          = self::validate_https_url((string) ($row['link'] ?? ''));
            $published_at = trim((string) ($row['pubDate'] ?? $row['published_at'] ?? ''));
            if ('' === $title && '' === $url) {
                continue;
            }
            $cards[] = self::build_news_card(
                'wp-' . substr(sha1($title . '|' . $url . '|' . $published_at), 0, 12),
                'wordpress', // phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- Machine-readable category slug.
                'WordPress.org',
                self::infer_text_severity($title, $summary, 'high'),
                $title,
                $summary,
                'Check WordPress Core & plugin updates in Malware > CVEs',
                $url,
                $published_at
            );
        }

        foreach ((is_array($cache['composer_advisories'] ?? null) ? $cache['composer_advisories'] : []) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $ghsa_id      = self::clean_text((string) ($row['ghsa_id'] ?? ''));
            $cve_id       = strtoupper(self::clean_text((string) ($row['cve_id'] ?? '')));
            $package      = self::clean_text((string) ($row['package'] ?? ''));
            $summary      = self::truncate_text(self::strip_onion_urls(self::clean_text((string) ($row['summary'] ?? ''))), 240);
            $url          = self::validate_https_url((string) ($row['html_url'] ?? ''));
            $published_at = trim((string) ($row['published_at'] ?? ''));

            $prefix_parts = array_filter([$package, $cve_id], static fn(string $p): bool => '' !== $p);
            $title        = [] !== $prefix_parts
                ? implode(' ', $prefix_parts) . ('' !== $summary ? ': ' . $summary : '')
                : $summary;
            if ('' === $title && '' !== $ghsa_id) {
                $title = $ghsa_id;
            }
            if ('' === $title && '' === $url) {
                continue;
            }

            $cards[] = self::build_news_card(
                '' !== $ghsa_id ? $ghsa_id : ('composer-' . substr(sha1($title . '|' . $url . '|' . $published_at), 0, 12)),
                'php',
                'GitHub Advisory (Composer)',
                self::normalize_severity((string) ($row['severity'] ?? 'medium')),
                self::truncate_text($title, 180),
                $summary,
                'Verify Composer/PHP dependencies and upgrade patched packages',
                $url,
                $published_at
            );
        }

        foreach ((is_array($cache['php_news'] ?? null) ? $cache['php_news'] : []) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $title        = self::strip_onion_urls(self::clean_text((string) ($row['title'] ?? '')));
            $summary      = self::truncate_text(self::strip_onion_urls(self::clean_text((string) ($row['summary'] ?? ''))), 240);
            $url          = self::validate_https_url((string) ($row['link'] ?? ''));
            $published_at = trim((string) ($row['published_at'] ?? $row['updated'] ?? $row['published'] ?? ''));
            if ('' === $title && '' === $url) {
                continue;
            }
            $cards[] = self::build_news_card(
                'php-' . substr(sha1($title . '|' . $url . '|' . $published_at), 0, 12),
                'php',
                'PHP.net',
                self::infer_text_severity($title, $summary, 'info'),
                $title,
                $summary,
                'Verify Composer/PHP dependencies and upgrade patched packages',
                $url,
                $published_at
            );
        }

        foreach ((is_array($cache['cisa_advisories'] ?? null) ? $cache['cisa_advisories'] : []) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $title        = self::strip_onion_urls(self::clean_text((string) ($row['title'] ?? '')));
            $summary      = self::truncate_text(self::strip_onion_urls(self::clean_text((string) ($row['summary'] ?? ''))), 240);
            $url          = self::validate_https_url((string) ($row['link'] ?? ''));
            $published_at = trim((string) ($row['pubDate'] ?? $row['published_at'] ?? ''));
            if ('' === $title && '' === $url) {
                continue;
            }
            $cards[] = self::build_news_card(
                'cisa-' . substr(sha1($title . '|' . $url . '|' . $published_at), 0, 12),
                'incident',
                'CISA Advisories',
                self::infer_text_severity($title, $summary, 'high'),
                $title,
                $summary,
                'Active exploit tracked by CISA — patch affected software immediately',
                $url,
                $published_at
            );
        }

        foreach ((is_array($cache['kev_recent'] ?? null) ? $cache['kev_recent'] : []) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $cve          = strtoupper(self::clean_text((string) ($row['cve'] ?? '')));
            $vendor       = self::clean_text((string) ($row['vendor'] ?? ''));
            $product      = self::clean_text((string) ($row['product'] ?? ''));
            $name         = self::clean_text((string) ($row['name'] ?? ''));
            $ransomware   = self::clean_text((string) ($row['ransomware'] ?? ''));
            $due_date     = self::clean_text((string) ($row['due_date'] ?? ''));
            $published_at = trim((string) ($row['date_added'] ?? ''));
            $title        = trim(('' !== $cve ? $cve . ': ' : '') . ('' !== $name ? $name : trim($vendor . ' ' . $product)));
            if ('' === $title) {
                continue;
            }

            $summary_parts = [];
            if ('' !== $vendor || '' !== $product) {
                $summary_parts[] = trim($vendor . ' ' . $product);
            }
            if ('' !== $due_date) {
                $summary_parts[] = 'Due ' . $due_date;
            }
            if ('' !== $ransomware) {
                $summary_parts[] = 'Ransomware: ' . $ransomware;
            }
            $summary = self::truncate_text(implode(' | ', $summary_parts), 240);
            $url     = '' !== $cve ? 'https://nvd.nist.gov/vuln/detail/' . rawurlencode($cve) : '';

            $cards[] = self::build_news_card(
                '' !== $cve ? 'kev-' . $cve : ('kev-' . substr(sha1($title . '|' . $published_at), 0, 12)),
                'incident',
                'CISA KEV',
                'critical',
                $title,
                $summary,
                'Active exploit tracked by CISA — patch affected software immediately',
                $url,
                $published_at
            );
        }

        $darknet_cache = is_array($cache['darknet'] ?? null) ? $cache['darknet'] : [];
        foreach ((is_array($darknet_cache['recent_victims'] ?? null) ? $darknet_cache['recent_victims'] : []) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $victim       = self::strip_onion_urls(self::clean_text((string) ($row['victim'] ?? $row['post_title'] ?? '')));
            $group        = self::strip_onion_urls(self::clean_text((string) ($row['group'] ?? '')));
            $country      = self::clean_text((string) ($row['country'] ?? ''));
            $activity     = self::strip_onion_urls(self::clean_text((string) ($row['activity'] ?? '')));
            $published_at = trim((string) ($row['discovered'] ?? $row['attackdate'] ?? ''));
            $title        = trim(('' !== $group ? '[' . $group . '] ' : '') . $victim);
            if ('' === $title) {
                continue;
            }

            $meta = array_filter([
                '' !== $activity ? 'Sector: ' . $activity : '',
                '' !== $country ? 'Country: ' . $country : '',
                '' !== $group ? 'Group: ' . $group : '',
            ]);
            $summary = self::truncate_text(implode(' | ', $meta), 240);

            $cards[] = self::build_news_card(
                'darknet-' . substr(sha1($victim . '|' . $group . '|' . $published_at), 0, 12),
                'incident',
                'Ransomware.live',
                'high',
                $title,
                $summary,
                'Monitor sector/domain extortion trends and verify offline backups',
                '',
                $published_at
            );
        }

        if ('' !== $filter && 'all' !== $filter) {
            $cards = array_values(
                array_filter(
                    $cards,
                    static fn(array $card): bool => ($card['category'] ?? '') === $filter
                )
            );
        }

        usort(
            $cards,
            static function (array $a, array $b): int {
                $cmp = ((int) $b['timestamp']) <=> ((int) $a['timestamp']);
                return 0 !== $cmp ? $cmp : strcmp((string) $a['id'], (string) $b['id']);
            }
        );

        return array_slice($cards, 0, $limit);
    }

    /**
     * @return array<string,mixed>
     */
    private static function build_news_card(
        string $id,
        string $category,
        string $source,
        string $severity,
        string $title,
        string $summary,
        string $recommendation,
        string $url,
        string $published_at
    ): array {
        return [
            'id'             => $id,
            'category'       => $category,
            'source'         => $source,
            'severity'       => $severity,
            'title'          => $title,
            'summary'        => $summary,
            'recommendation' => $recommendation,
            'url'            => $url,
            'published_at'   => $published_at,
            'timestamp'      => self::parse_timestamp($published_at),
        ];
    }

    private static function normalize_severity(string $severity): string {
        return match (strtolower(trim($severity))) {
            'critical'         => 'critical',
            'high'             => 'high',
            'medium', 'moderate' => 'medium',
            default            => 'info',
        };
    }

    private static function infer_text_severity(string $title, string $summary, string $default_severity): string {
        $haystack = strtolower($title . ' ' . $summary);
        if (str_contains($haystack, 'critical') || str_contains($haystack, 'zero-day') || str_contains($haystack, 'actively exploited') || str_contains($haystack, 'ransomware')) {
            return 'critical';
        }
        if (str_contains($haystack, 'security') || str_contains($haystack, 'cve-') || str_contains($haystack, 'vulnerability') || str_contains($haystack, 'exploit') || str_contains($haystack, 'rce')) {
            return 'high';
        }
        return self::normalize_severity($default_severity);
    }

    private static function truncate_text(string $text, int $max_len = 240): string {
        if ($max_len <= 3 || strlen($text) <= $max_len) {
            return $text;
        }
        return rtrim(substr($text, 0, $max_len - 3)) . '...';
    }

    private static function parse_timestamp(string $date_str): int {
        $trimmed = trim($date_str);
        if ('' === $trimmed) {
            return 0;
        }
        $ts = strtotime($trimmed);
        return false === $ts ? 0 : $ts;
    }

    private static function is_ai_configured(): bool {
        $settings = function_exists('get_option') ? Settings::all() : Settings::defaults();
        $provider = strtolower(trim((string) ($settings['ai_provider'] ?? 'none')));
        $endpoint = trim((string) ($settings['ai_endpoint'] ?? ''));

        if (!in_array($provider, ['ollama', 'openai'], true) || '' === $endpoint) {
            return false;
        }

        return '' !== self::validate_ai_endpoint($provider, $endpoint);
    }

    private static function validate_ai_endpoint(string $provider, string $endpoint): string {
        $endpoint = trim($endpoint);
        if ('' === $endpoint) {
            return '';
        }

        if ('ollama' === $provider) {
            $https = self::validate_https_url($endpoint);
            if ('' !== $https) {
                return $https;
            }
            return self::validate_local_http_url($endpoint);
        }

        if ('openai' === $provider) {
            return self::validate_https_url($endpoint);
        }

        return '';
    }

    private static function validate_local_http_url(string $url): string {
        $url = trim($url);
        if ('' === $url || false === filter_var($url, FILTER_VALIDATE_URL)) {
            return '';
        }
        $scheme = function_exists('wp_parse_url')
            ? wp_parse_url($url, PHP_URL_SCHEME)
            : parse_url($url, PHP_URL_SCHEME); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Fallback when executed outside WordPress runtime.
        $host = strtolower(self::parse_url_host($url));
        if (!is_string($scheme) || 'http' !== strtolower($scheme)) {
            return '';
        }
        if (!in_array($host, ['localhost', '127.0.0.1', '[::1]', '::1'], true)) {
            return '';
        }
        return $url;
    }

    /**
     * @param array<string,mixed> $audit
     */
    private static function build_fallback_ai_context(array $audit): string {
        $lines = [
            'Score: ' . (int) ($audit['score'] ?? 0) . '/100 (Grade ' . self::clean_text((string) ($audit['grade'] ?? 'N/A')) . ')',
        ];
        $checks = is_array($audit['checks'] ?? null) ? $audit['checks'] : [];
        foreach ($checks as $chk) {
            if (!is_array($chk)) {
                continue;
            }
            $status = self::clean_text((string) ($chk['status'] ?? ''));
            if ('pass' === $status) {
                continue;
            }
            $title = self::clean_text((string) ($chk['title'] ?? $chk['id'] ?? ''));
            $rec   = self::truncate_text(self::clean_text((string) ($chk['recommendation'] ?? '')), 180);
            $lines[] = '- [' . strtoupper($status) . '] ' . $title . ('' !== $rec ? ': ' . $rec : '');
        }
        return implode("\n", $lines);
    }

    private static function validate_https_url(string $url): string {
        $url = trim($url);
        if ('' === $url) {
            return '';
        }
        $scheme = function_exists('wp_parse_url')
            ? wp_parse_url($url, PHP_URL_SCHEME)
            : parse_url($url, PHP_URL_SCHEME); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Fallback when executed outside WordPress runtime.
        $host = strtolower(self::parse_url_host($url));
        if (!is_string($scheme) || 'https' !== strtolower($scheme) || '' === $host || str_ends_with($host, '.onion')) {
            return '';
        }
        if (false === filter_var($url, FILTER_VALIDATE_URL)) {
            return '';
        }
        return $url;
    }

    private static function parse_url_host(string $url): string {
        $host = function_exists('wp_parse_url')
            ? wp_parse_url($url, PHP_URL_HOST)
            : parse_url($url, PHP_URL_HOST); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Fallback when executed outside WordPress runtime.
        return is_string($host) ? trim($host) : '';
    }

    /**
     * @param array<string,string> $headers
     * @return array{ok:bool,status:int,body:string,error:string}
     */
    private static function http_get_body(string $url, int $timeout = 10, array $headers = []): array {
        if ('' === self::validate_https_url($url)) {
            return [
                'ok'     => false,
                'status' => 0,
                'body'   => '',
                'error'  => 'Refusing non-HTTPS or invalid URL.',
            ];
        }

        $http_get = function_exists('wp_safe_remote_get') ? 'wp_safe_remote_get' : '';
        if ('' === $http_get) {
            return [
                'ok'     => false,
                'status' => 0,
                'body'   => '',
                'error'  => 'WordPress HTTP API is unavailable.',
            ];
        }

        $args = ['timeout' => $timeout];
        if ([] !== $headers) {
            $args['headers'] = $headers;
        }

        $response = $http_get($url, $args);
        if (function_exists('is_wp_error') && is_wp_error($response)) {
            return [
                'ok'     => false,
                'status' => 0,
                'body'   => '',
                'error'  => $response->get_error_message(),
            ];
        }

        $code = function_exists('wp_remote_retrieve_response_code')
            ? (int) wp_remote_retrieve_response_code($response)
            : 0;
        $body = function_exists('wp_remote_retrieve_body')
            ? (string) wp_remote_retrieve_body($response)
            : '';

        if (200 !== $code) {
            return [
                'ok'     => false,
                'status' => $code,
                'body'   => $body,
                'error'  => 'HTTP status ' . $code,
            ];
        }

        return [
            'ok'     => true,
            'status' => $code,
            'body'   => $body,
            'error'  => '',
        ];
    }

    /**
     * @param array<string,mixed> $payload
     * @param array<string,string> $headers
     * @return array<string,mixed>
     */
    private static function http_post_json(string $url, array $payload, array $headers = [], int $timeout = 10, bool $allow_local_http = false): array {
        $is_valid_url = '' !== self::validate_https_url($url)
            || ($allow_local_http && '' !== self::validate_local_http_url($url));
        if (!$is_valid_url) {
            return ['ok' => false, 'error' => 'Refusing non-HTTPS or invalid URL.'];
        }

        $http_post = function_exists('wp_safe_remote_post') ? 'wp_safe_remote_post' : '';
        if ('' === $http_post) {
            return ['ok' => false, 'error' => 'WordPress HTTP API is unavailable.'];
        }

        $merged_headers = array_merge(['Content-Type' => 'application/json', 'Accept' => 'application/json'], $headers);
        $allow_filter   = null;
        if ($allow_local_http && '' !== self::validate_local_http_url($url) && function_exists('add_filter') && function_exists('remove_filter')) {
            $local_host   = strtolower((string) parse_url($url, PHP_URL_HOST)); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Validated local Ollama host allowlist.
            $allow_filter = static fn(bool $external, string $host): bool => $external || (0 === strcasecmp($host, $local_host));
            add_filter('http_request_host_is_external', $allow_filter, 10, 2);
        }

        try {
            $response = $http_post(
                $url,
                [
                    'timeout' => $timeout,
                    'headers' => $merged_headers,
                    'body'    => FileIntegrity::simd_encode($payload),
                ]
            );
        } finally {
            if (null !== $allow_filter && function_exists('remove_filter')) {
                remove_filter('http_request_host_is_external', $allow_filter, 10);
            }
        }

        if (function_exists('is_wp_error') && is_wp_error($response)) {
            return ['ok' => false, 'error' => $response->get_error_message()];
        }

        $code = function_exists('wp_remote_retrieve_response_code')
            ? (int) wp_remote_retrieve_response_code($response)
            : 0;
        $body = function_exists('wp_remote_retrieve_body')
            ? (string) wp_remote_retrieve_body($response)
            : '';

        if ($code < 200 || $code >= 300) {
            return ['ok' => false, 'status' => $code, 'error' => 'HTTP status ' . $code];
        }

        $decoded = FileIntegrity::simd_decode($body, true);
        return is_array($decoded)
            ? ['ok' => true, 'data' => $decoded]
            : ['ok' => false, 'error' => 'Invalid JSON response.'];
    }

    /**
     * @param mixed $values
     * @return array<int,string>
     */
    private static function normalize_string_list(mixed $values): array {
        if (!is_array($values)) {
            return [];
        }
        $out = [];
        foreach ($values as $v) {
            if (is_scalar($v)) {
                $s = trim((string) $v);
                if ('' !== $s) {
                    $out[] = $s;
                }
            }
        }
        return array_values(array_unique($out));
    }

    /**
     * @return array<string,mixed>
     */
    private static function read_cache(string $storage): array {
        $file = $storage . '/' . self::CACHE_FILE;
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
    private static function update_cache(string $storage, array $patch): array {
        $current               = self::read_cache($storage);
        $merged                = array_merge($current, $patch);
        $merged['updated_at']  = gmdate('c');
        self::atomic_write($storage . '/' . self::CACHE_FILE, FileIntegrity::simd_encode($merged));
        return $merged;
    }

    private static function resolve_storage_dir(?string $override): string {
        $dir = (null !== $override && '' !== $override) ? $override : FileIntegrity::get_storage_dir();
        return rtrim(str_replace('\\', '/', $dir), '/');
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

    private static function atomic_write(string $target, string $content): void {
        $dir = dirname($target);
        self::ensure_hardened_dir($dir);
        $tmp = @tempnam($dir, 'gs_ti_'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        if (false === $tmp) {
            @file_put_contents($target, $content, LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            return;
        }
        if (false !== @file_put_contents($tmp, $content, LOCK_EX)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            @chmod($tmp, 0640); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Low-level local filesystem/OS security operation.
            if (!@rename($tmp, $target)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.rename_rename -- Low-level local filesystem/OS security operation.
                @unlink($tmp); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
                @file_put_contents($target, $content, LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Low-level local filesystem/OS security operation.
            }
        } else {
            @unlink($tmp); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.unlink_unlink -- Low-level local filesystem/OS security operation.
        }
    }
}
