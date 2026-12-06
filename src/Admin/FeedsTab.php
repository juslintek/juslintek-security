<?php declare(strict_types=1);

namespace Juslintek\Security\Admin;

use Juslintek\Security\FileIntegrity;
use Juslintek\Security\Settings;
use Juslintek\Security\SignatureFeed;
use Juslintek\Security\ThreatIntel;

defined('ABSPATH') || exit;

/**
 * Threat Intelligence & Signature Subscriptions tab renderer.
 */
final class FeedsTab {

    /**
     * Render the Threat Intelligence & Signature Feeds tab.
     */
    public static function render(string $nonce): void {
        $status   = SignatureFeed::get_status();
        $settings = Settings::all();
        $intel    = ThreatIntel::get_status();
        $counts   = (array) ($status['counts'] ?? []);
        $sources  = (array) ($status['sources'] ?? []);

        $wp_checksums_cached = self::has_cached_wp_checksums();
        $wp_src_status       = (string) ($sources['wp_checksums']['status'] ?? '');
        $wp_cache_label      = $wp_checksums_cached
            ? __('Cached on disk', 'juslintek-security')
            : (('ok' === $wp_src_status) ? __('Synced', 'juslintek-security') : __('Not synced yet', 'juslintek-security'));

        // KPI strip
        echo '<div class="gs-kpi-grid">';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('Signature Pack Version', 'juslintek-security') . '</div>';
        echo '<div id="gs-feeds-kpi-ver" class="gs-kpi-value">' . esc_html((string) ($status['version'] ?? SignatureFeed::BUILTIN_VERSION)) . '</div>';
        echo '<div id="gs-feeds-kpi-updated" class="gs-kpi-sub">' . esc_html(!empty($status['last_updated']) ? (string) $status['last_updated'] : __('Not synced yet', 'juslintek-security')) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('Malware Rules', 'juslintek-security') . '</div>';
        echo '<div id="gs-feeds-kpi-mw" class="gs-kpi-value">' . esc_html((string) (int) ($counts['malware_rules'] ?? 0)) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('WAF Request Rules', 'juslintek-security') . '</div>';
        echo '<div id="gs-feeds-kpi-req" class="gs-kpi-value">' . esc_html((string) (int) ($counts['request_rules'] ?? 0)) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('Bad SHA-256 / Feed IPs', 'juslintek-security') . '</div>';
        echo '<div id="gs-feeds-kpi-hashes" class="gs-kpi-value">' . esc_html(sprintf('%d / %d', (int) ($counts['bad_hashes'] ?? 0), (int) ($counts['blocked_ips'] ?? 0))) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('WP Core Checksums', 'juslintek-security') . '</div>';
        echo '<div id="gs-feeds-kpi-wp" class="gs-kpi-value" style="font-size:14px;">';
        echo '<span class="gs-badge ' . esc_attr($wp_checksums_cached ? 'gs-badge-ok' : 'gs-badge-warn') . '">' . esc_html($wp_cache_label) . '</span>';
        echo '</div>';
        echo '</div>';

        echo '</div>';

        // Update Now + Source Status Card
        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Sync & Source Status', 'juslintek-security') . '</h2>';
        echo '<div class="gs-toolbar">';
        echo '<button type="button" id="gs-feeds-update-btn" class="button button-primary">' . esc_html__('Update Signatures Now', 'juslintek-security') . '</button>';
        echo '<span id="gs-feeds-update-spinner" class="spinner" style="float:none; margin:0;"></span>';
        echo '<span id="gs-feeds-update-msg" class="gs-msg"></span>';
        echo '</div>';

        echo '<table class="widefat striped">';
        echo '<thead><tr><th style="width:200px;">' . esc_html__('Source', 'juslintek-security') . '</th><th style="width:120px;">' . esc_html__('Status', 'juslintek-security') . '</th><th>' . esc_html__('Details', 'juslintek-security') . '</th></tr></thead>';
        echo '<tbody id="gs-feeds-sources-body">';
        self::render_source_rows($sources);
        echo '</tbody></table>';
        echo '</div>';

        self::render_threat_intel_cards($intel);

        // Subscription Settings Form Card
        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('External Threat Feed Settings', 'juslintek-security') . '</h2>';
        echo '<table class="form-table" role="presentation"><tbody>';

        echo '<tr><th scope="row">' . esc_html__('Automatic Updates', 'juslintek-security') . '</th><td>';
        echo '<label><input type="checkbox" id="gs-feed-auto-update" value="1"' . checked((int) ($settings['signature_auto_update'] ?? 1), 1, false) . '> ';
        echo esc_html__('Automatically update signatures daily via WP-Cron', 'juslintek-security') . '</label>';
        echo '</td></tr>';

        echo '<tr><th scope="row">' . esc_html__('WordPress.org Checksums', 'juslintek-security') . '</th><td>';
        echo '<label><input type="checkbox" id="gs-feed-sync-wp" value="1"' . checked((int) ($settings['sync_wp_checksums'] ?? 1), 1, false) . '> ';
        echo esc_html__('Sync official WordPress.org Core checksums', 'juslintek-security') . '</label>';
        echo '</td></tr>';

        echo '<tr><th scope="row">' . esc_html__('Public IP Block Feeds', 'juslintek-security') . '</th><td>';
        echo '<label><input type="checkbox" id="gs-feed-sync-public-ips" value="1"' . checked((int) ($settings['sync_public_ip_feeds'] ?? 1), 1, false) . '> ';
        echo esc_html__('Sync public IP feeds (Spamhaus DROP, Emerging Threats, Feodo, Blocklist.de)', 'juslintek-security') . '</label>';
        echo '</td></tr>';

        echo '<tr><th scope="row">' . esc_html__('YARA Forge Ruleset', 'juslintek-security') . '</th><td>';
        echo '<label><input type="checkbox" id="gs-feed-use-yara-forge" value="1"' . checked((int) ($settings['use_yara_forge'] ?? 1), 1, false) . '> ';
        echo esc_html__('Use and sync YARA Forge ruleset (yara-rules-core.yar) for pure-PHP scanning', 'juslintek-security') . '</label>';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs-feed-url">' . esc_html__('Custom JSON Signature Feed URL', 'juslintek-security') . '</label></th><td>';
        echo '<input type="url" id="gs-feed-url" class="regular-text" placeholder="https://example.com/signatures.json" value="' . esc_attr((string) ($settings['signature_feed_url'] ?? '')) . '">';
        echo '<p class="description">' . esc_html__('Must use HTTPS. Returns a JSON bundle with malware_rules, request_rules, bad_hashes, and blocked_ips.', 'juslintek-security') . '</p>';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs-feed-token">' . esc_html__('Feed API Token / Bearer Key', 'juslintek-security') . '</label></th><td>';
        echo '<input type="password" id="gs-feed-token" class="regular-text" autocomplete="new-password" value="' . esc_attr((string) ($settings['signature_feed_token'] ?? '')) . '">';
        echo '<p class="description">' . esc_html__('Optional key sent in Authorization: Bearer and X-API-Key headers.', 'juslintek-security') . '</p>';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs-ip-feed-url">' . esc_html__('External IP Blocklist Feed URL', 'juslintek-security') . '</label></th><td>';
        echo '<input type="url" id="gs-ip-feed-url" class="regular-text" placeholder="https://example.com/blocklist.txt" value="' . esc_attr((string) ($settings['ip_feed_url'] ?? '')) . '">';
        echo '<p class="description">' . esc_html__('Must use HTTPS. Plain text list of IPv4/IPv6 addresses or CIDRs, one per line.', 'juslintek-security') . '</p>';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs-intelowl-url">' . esc_html__('IntelOwl Server URL (optional)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="url" id="gs-intelowl-url" class="regular-text" placeholder="https://intelowl.example.com" value="' . esc_attr((string) ($settings['intelowl_url'] ?? '')) . '">';
        echo '<p class="description">' . esc_html__('Must use HTTPS. Self-hosted IntelOwl analysis server.', 'juslintek-security') . '</p>';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs-intelowl-key">' . esc_html__('IntelOwl API Key (optional)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="password" id="gs-intelowl-key" class="regular-text" autocomplete="new-password" value="' . esc_attr((string) ($settings['intelowl_api_key'] ?? '')) . '">';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs-otx-key">' . esc_html__('AlienVault OTX API Key (optional)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="password" id="gs-otx-key" class="regular-text" autocomplete="new-password" value="' . esc_attr((string) ($settings['otx_api_key'] ?? '')) . '">';
        echo '</td></tr>';

        echo '<tr><th scope="row"><label for="gs-abusech-key">' . esc_html__('Abuse.ch ThreatFox Auth-Key (optional)', 'juslintek-security') . '</label></th><td>';
        echo '<input type="password" id="gs-abusech-key" class="regular-text" autocomplete="new-password" value="' . esc_attr((string) ($settings['abusech_auth_key'] ?? '')) . '">';
        echo '</td></tr>';

        echo '</tbody></table>';

        echo '<div class="gs-toolbar" style="margin-bottom:0;">';
        echo '<button type="button" id="gs-feeds-save-btn" class="button button-primary">' . esc_html__('Save Feed Settings', 'juslintek-security') . '</button>';
        echo '<span id="gs-feeds-save-spinner" class="spinner" style="float:none; margin:0;"></span>';
        echo '<span id="gs-feeds-save-msg" class="gs-msg"></span>';
        echo '</div>';
        echo '</div>';

        self::render_js($nonce);
    }

    /**
     * Render OSINT ThreatIntel status, Shodan lookup, and recent threat cards.
     *
     * @param array<string,mixed> $intel
     */
    private static function render_threat_intel_cards(array $intel): void {
        $yf         = is_array($intel['yara_forge'] ?? null) ? $intel['yara_forge'] : [];
        $yf_tag     = (string) ($yf['tag'] ?? '');
        $yf_has_yar = '' !== (string) ($yf['yar_path'] ?? '');
        if ($yf_has_yar) {
            $yf_label = __('Rules loaded (.yar)', 'juslintek-security') . ('' !== $yf_tag ? ' (' . $yf_tag . ')' : '');
        } else {
            $yf_label = __('Not synced', 'juslintek-security');
        }

        $kev_count = (int) ($intel['kev_count'] ?? 0);
        $kev_ver   = (string) ($intel['kev_version'] ?? '');
        $kev_label = sprintf('%d CVE (%s)', $kev_count, '' !== $kev_ver ? 'v' . $kev_ver : '-');

        $shodan_srv   = is_array($intel['shodan_server'] ?? null) ? $intel['shodan_server'] : [];
        $shodan_label = self::format_shodan_server_summary($shodan_srv);

        $darknet        = is_array($intel['darknet'] ?? null) ? $intel['darknet'] : [];
        $darknet_domain = (string) ($darknet['domain'] ?? '');
        $darknet_hits   = is_array($darknet['domain_hits'] ?? null) ? $darknet['domain_hits'] : [];
        $darknet_at     = (string) ($darknet['checked_at'] ?? '');
        if ('' === $darknet_at) {
            $darknet_label = __('Not checked yet', 'juslintek-security');
        } elseif ('' === $darknet_domain) {
            $darknet_label = __('Domain not assigned (local environment)', 'juslintek-security');
        } elseif (empty($darknet_hits)) {
            $darknet_label = sprintf('%s - %s', $darknet_domain, __('no leaks found (0)', 'juslintek-security'));
        } else {
            $darknet_label = sprintf('%s - %s: %d', $darknet_domain, __('ENTRIES FOUND', 'juslintek-security'), count($darknet_hits));
        }

        // 1. OSINT & YARA Forge Sync Card
        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Open-Source Threat Intelligence (OSINT / CISA KEV / Shodan / Darknet / YARA Forge)', 'juslintek-security') . '</h2>';
        echo '<div class="gs-toolbar">';
        echo '<button type="button" id="gs-intel-sync-btn" class="button button-primary">' . esc_html__('Sync OSINT & YARA Forge Now', 'juslintek-security') . '</button>';
        echo '<span id="gs-intel-spinner" class="spinner" style="float:none; margin:0;"></span>';
        echo '<span id="gs-intel-msg" class="gs-msg"></span>';
        echo '</div>';

        echo '<div class="gs-kpi-grid" style="margin-bottom:0;">';
        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('YARA Forge (Core)', 'juslintek-security') . '</div>';
        echo '<div id="gs-yf-status" class="gs-kpi-value" style="font-size:13px;">' . esc_html($yf_label) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('CISA KEV Catalog', 'juslintek-security') . '</div>';
        echo '<div id="gs-kev-count" class="gs-kpi-value" style="font-size:14px;">' . esc_html($kev_label) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('Server Shodan Exposure', 'juslintek-security') . '</div>';
        echo '<div id="gs-shodan-server" class="gs-kpi-value" style="font-size:13px;">' . esc_html($shodan_label) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('Darknet / Ransomware.live', 'juslintek-security') . '</div>';
        echo '<div id="gs-darknet-domain" class="gs-kpi-value" style="font-size:13px;">' . esc_html($darknet_label) . '</div>';
        echo '</div>';
        echo '</div>';
        echo '</div>';

        // 2. Shodan InternetDB IP Lookup Card
        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Shodan InternetDB IP Lookup (No API Key Required)', 'juslintek-security') . '</h2>';
        echo '<div class="gs-toolbar">';
        echo '<input type="text" id="gs-shodan-ip-input" class="regular-text" placeholder="' . esc_attr__('e.g. 1.1.1.1 or 8.8.8.8', 'juslintek-security') . '">';
        echo '<button type="button" id="gs-shodan-lookup-btn" class="button button-secondary">' . esc_html__('Lookup IP via Shodan InternetDB', 'juslintek-security') . '</button>';
        echo '<span id="gs-shodan-spinner" class="spinner" style="float:none; margin:0;"></span>';
        echo '<span id="gs-shodan-msg" class="gs-msg"></span>';
        echo '</div>';
        echo '<div id="gs-shodan-result" style="display:none; padding:12px 14px; background:#f6f7f7; border:1px solid #dcdcde; border-radius:4px; font-size:13px;"></div>';
        echo '</div>';

        // 3. Recent Threats Card (CISA KEV, WP Security News, Ransomware.live)
        $kev_recent     = is_array($intel['kev_recent'] ?? null) ? $intel['kev_recent'] : [];
        $wp_news        = is_array($intel['wp_news'] ?? null) ? $intel['wp_news'] : [];
        $recent_victims = is_array($darknet['recent_victims'] ?? null) ? $darknet['recent_victims'] : [];

        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Recent Threats: CISA KEV Active Exploits, Darknet Reports & WP Security News', 'juslintek-security') . '</h2>';
        echo '<div class="gs-toolbar">';
        echo '<button type="button" class="button button-primary gs-intel-tab-btn" data-panel="kev">' . esc_html__('CISA KEV', 'juslintek-security') . '</button>';
        echo '<button type="button" class="button button-secondary gs-intel-tab-btn" data-panel="news">' . esc_html__('WP Security News', 'juslintek-security') . '</button>';
        echo '<button type="button" class="button button-secondary gs-intel-tab-btn" data-panel="darknet">' . esc_html__('Darknet (Ransomware.live)', 'juslintek-security') . '</button>';
        echo '</div>';

        // Panel: CISA KEV
        echo '<div id="gs-intel-panel-kev" class="gs-intel-panel">';
        echo '<table class="widefat striped"><thead><tr>';
        echo '<th style="width:140px;">' . esc_html__('CVE', 'juslintek-security') . '</th>';
        echo '<th style="width:190px;">' . esc_html__('Vendor / Product', 'juslintek-security') . '</th>';
        echo '<th>' . esc_html__('Vulnerability', 'juslintek-security') . '</th>';
        echo '<th style="width:130px;">' . esc_html__('Added / Due', 'juslintek-security') . '</th>';
        echo '<th style="width:100px;">' . esc_html__('Ransomware', 'juslintek-security') . '</th>';
        echo '</tr></thead><tbody id="gs-kev-list">';
        if (empty($kev_recent)) {
            echo '<tr><td colspan="5" style="text-align:center; color:#646970; padding:12px;">' . esc_html__('No CISA KEV entries yet. Click "Sync OSINT & YARA Forge Now".', 'juslintek-security') . '</td></tr>';
        } else {
            foreach (array_slice($kev_recent, 0, 12) as $kev) {
                $k_cve  = (string) ($kev['cve'] ?? '');
                $k_vp   = trim((string) ($kev['vendor'] ?? '') . ' / ' . (string) ($kev['product'] ?? ''), ' /');
                $k_name = (string) ($kev['name'] ?? '');
                $k_dt   = trim((string) ($kev['date_added'] ?? '') . ('' !== (string) ($kev['due_date'] ?? '') ? ' / ' . (string) $kev['due_date'] : ''), ' /');
                $k_rw   = (string) ($kev['ransomware'] ?? '');
                echo '<tr>';
                echo '<td><code>' . esc_html($k_cve) . '</code></td>';
                echo '<td>' . esc_html('' !== $k_vp ? $k_vp : '-') . '</td>';
                echo '<td>' . esc_html($k_name) . '</td>';
                echo '<td><span style="font-size:12px;">' . esc_html('' !== $k_dt ? $k_dt : '-') . '</span></td>';
                echo '<td><span class="gs-badge ' . esc_attr('Known' === $k_rw ? 'gs-badge-danger' : 'gs-badge-muted') . '">' . esc_html('' !== $k_rw ? $k_rw : '-') . '</span></td>';
                echo '</tr>';
            }
        }
        echo '</tbody></table>';
        echo '</div>';

        // Panel: WP Security News
        echo '<div id="gs-intel-panel-news" class="gs-intel-panel" style="display:none;">';
        echo '<table class="widefat striped"><thead><tr>';
        echo '<th style="width:190px;">' . esc_html__('Date', 'juslintek-security') . '</th>';
        echo '<th>' . esc_html__('Headline & Summary', 'juslintek-security') . '</th>';
        echo '</tr></thead><tbody id="gs-wpnews-list">';
        if (empty($wp_news)) {
            echo '<tr><td colspan="2" style="text-align:center; color:#646970; padding:12px;">' . esc_html__('No WordPress security news entries yet.', 'juslintek-security') . '</td></tr>';
        } else {
            foreach (array_slice($wp_news, 0, 10) as $news) {
                $n_title = (string) ($news['title'] ?? '');
                $n_link  = (string) ($news['link'] ?? '');
                $n_date  = (string) ($news['pubDate'] ?? '');
                $n_sum   = (string) ($news['summary'] ?? '');
                echo '<tr>';
                echo '<td><span style="font-size:12px;">' . esc_html('' !== $n_date ? $n_date : '-') . '</span></td>';
                echo '<td>';
                if ('' !== $n_link && str_starts_with($n_link, 'https://')) {
                    echo '<a href="' . esc_url($n_link) . '" target="_blank" rel="noopener noreferrer"><strong>' . esc_html('' !== $n_title ? $n_title : $n_link) . '</strong></a>';
                } else {
                    echo '<strong>' . esc_html($n_title) . '</strong>';
                }
                if ('' !== $n_sum) {
                    echo '<div style="font-size:12px; color:#50575e; margin-top:3px;">' . esc_html($n_sum) . '</div>';
                }
                echo '</td>';
                echo '</tr>';
            }
        }
        echo '</tbody></table>';
        echo '</div>';

        // Panel: Darknet Ransomware.live (no clickable .onion links)
        echo '<div id="gs-intel-panel-darknet" class="gs-intel-panel" style="display:none;">';
        echo '<table class="widefat striped"><thead><tr>';
        echo '<th>' . esc_html__('Victim / Post', 'juslintek-security') . '</th>';
        echo '<th style="width:150px;">' . esc_html__('Group', 'juslintek-security') . '</th>';
        echo '<th style="width:90px;">' . esc_html__('Country', 'juslintek-security') . '</th>';
        echo '<th style="width:150px;">' . esc_html__('Sector', 'juslintek-security') . '</th>';
        echo '<th style="width:160px;">' . esc_html__('Discovered', 'juslintek-security') . '</th>';
        echo '</tr></thead><tbody id="gs-darknet-list">';
        if (empty($recent_victims)) {
            echo '<tr><td colspan="5" style="text-align:center; color:#646970; padding:12px;">' . esc_html__('No Darknet entries yet.', 'juslintek-security') . '</td></tr>';
        } else {
            foreach (array_slice($recent_victims, 0, 12) as $v) {
                $v_name = (string) ($v['victim'] ?? $v['post_title'] ?? '');
                $v_grp  = (string) ($v['group'] ?? '');
                $v_ctry = (string) ($v['country'] ?? '');
                $v_act  = (string) ($v['activity'] ?? '');
                $v_disc = (string) ($v['discovered'] ?? $v['attackdate'] ?? '');
                echo '<tr>';
                echo '<td><strong>' . esc_html('' !== $v_name ? $v_name : '-') . '</strong></td>';
                echo '<td><code>' . esc_html('' !== $v_grp ? $v_grp : '-') . '</code></td>';
                echo '<td>' . esc_html('' !== $v_ctry ? $v_ctry : '-') . '</td>';
                echo '<td>' . esc_html('' !== $v_act ? $v_act : '-') . '</td>';
                echo '<td><span style="font-size:12px;">' . esc_html('' !== $v_disc ? $v_disc : '-') . '</span></td>';
                echo '</tr>';
            }
        }
        echo '</tbody></table>';
        echo '</div>';

        echo '</div>';
    }

    /**
     * Format server Shodan status summary into a concise human-readable line.
     *
     * @param array<string,mixed> $shodan_srv
     */
    private static function format_shodan_server_summary(array $shodan_srv): string {
        if (empty($shodan_srv)) {
            return __('Not checked yet', 'juslintek-security');
        }
        if (!empty($shodan_srv['skipped'])) {
            return __('Skipped (local IP)', 'juslintek-security');
        }
        if (empty($shodan_srv['ok'])) {
            return __('Error: ', 'juslintek-security') . (string) ($shodan_srv['error'] ?? __('unknown', 'juslintek-security'));
        }
        $ip    = (string) ($shodan_srv['ip'] ?? '');
        $ports = is_array($shodan_srv['ports'] ?? null) ? $shodan_srv['ports'] : [];
        $risky = is_array($shodan_srv['risky_ports'] ?? null) ? $shodan_srv['risky_ports'] : [];
        $vulns = is_array($shodan_srv['vulns'] ?? null) ? $shodan_srv['vulns'] : [];

        $parts   = [$ip];
        $parts[] = __('Ports: ', 'juslintek-security') . (!empty($ports) ? implode(', ', $ports) : __('none', 'juslintek-security'));
        if (!empty($risky)) {
            $r_labels = [];
            foreach ($risky as $rp => $rname) {
                $r_labels[] = (string) $rp . ' (' . (string) $rname . ')';
            }
            $parts[] = __('Risky: ', 'juslintek-security') . implode(', ', $r_labels);
        }
        if (!empty($vulns)) {
            $parts[] = 'CVE: ' . count($vulns);
        }
        return implode(' | ', $parts);
    }

    /**
     * Check whether WP Core checksums cache JSON exists in storage.
     */
    private static function has_cached_wp_checksums(): bool {
        $dir = FileIntegrity::get_storage_dir();
        if (!@is_dir($dir)) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
            return false;
        }
        $matches = @glob($dir . '/' . FileIntegrity::CORE_CACHE_PREFIX . '*.json'); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Low-level filesystem or OS probe under open_basedir/SELinux.
        return is_array($matches) && !empty($matches);
    }

    /**
     * Render source status rows.
     *
     * @param array<string,mixed> $sources
     */
    private static function render_source_rows(array $sources): void {
        $labels = [
            'builtin'        => __('Built-in Signature Pack', 'juslintek-security'),
            'wp_checksums'   => __('WordPress.org Core Checksums', 'juslintek-security'),
            'signature_feed' => __('Custom JSON Signature Feed', 'juslintek-security'),
            'ip_feed'        => __('External IP Blocklist Feed', 'juslintek-security'),
        ];

        foreach ($labels as $key => $title) {
            $src     = isset($sources[$key]) && is_array($sources[$key]) ? $sources[$key] : ['status' => 'skipped', 'reason' => 'not_synced'];
            $st      = (string) ($src['status'] ?? 'skipped');
            $cls     = ('ok' === $st) ? 'gs-badge-ok' : (('error' === $st) ? 'gs-badge-danger' : 'gs-badge-muted');
            $details = [];
            foreach ($src as $dk => $dv) {
                if ('status' === $dk) {
                    continue;
                }
                $details[] = $dk . ': ' . (is_scalar($dv) ? (string) $dv : wp_json_encode($dv));
            }
            echo '<tr>';
            echo '<td><strong>' . esc_html($title) . '</strong></td>';
            echo '<td><span class="gs-badge ' . esc_attr($cls) . '">' . esc_html(strtoupper($st)) . '</span></td>';
            echo '<td><code>' . esc_html(!empty($details) ? implode(' | ', $details) : '-') . '</code></td>';
            echo '</tr>';
        }
    }

    /**
     * Render safe DOM JS for Signature Feeds.
     */
    private static function render_js(string $nonce): void {
        $ajax_url = admin_url('admin-ajax.php');
        $header   = sprintf(
            "var ajaxEndpoint = (typeof ajaxurl !== 'undefined') ? ajaxurl : %s;\nvar nonce = %s;\n",
            wp_json_encode($ajax_url),
            wp_json_encode($nonce)
        );
        $body = <<<'JS'
document.addEventListener('DOMContentLoaded', function() {
    function clearNode(node) {
        while (node && node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function el(tag, text, cls) {
        var n = document.createElement(tag);
        if (typeof text === 'string') n.textContent = text;
        if (cls) n.className = cls;
        return n;
    }

    function postAjax(action, params) {
        var fd = new FormData();
        fd.append('action', action);
        fd.append('nonce', nonce);
        Object.keys(params || {}).forEach(function(k) {
            fd.append(k, params[k]);
        });
        return fetch(ajaxEndpoint, { method: 'POST', body: fd }).then(function(r) { return r.json(); });
    }

    function renderSources(sources) {
        var tbody = document.getElementById('gs-feeds-sources-body');
        if (!tbody) return;
        clearNode(tbody);
        var labels = {
            builtin: 'Built-in Signature Pack',
            wp_checksums: 'WordPress.org Core Checksums',
            signature_feed: 'Custom JSON Signature Feed',
            ip_feed: 'External IP Blocklist Feed'
        };
        Object.keys(labels).forEach(function(k) {
            var src = (sources && sources[k]) ? sources[k] : { status: 'skipped', reason: 'not_synced' };
            var st = String(src.status || 'skipped');
            var cls = st === 'ok' ? 'gs-badge gs-badge-ok' : (st === 'error' ? 'gs-badge gs-badge-danger' : 'gs-badge gs-badge-muted');
            var details = [];
            Object.keys(src).forEach(function(dk) {
                if (dk !== 'status') details.push(dk + ': ' + String(src[dk]));
            });
            var tr = document.createElement('tr');
            var tdN = document.createElement('td');
            tdN.appendChild(el('strong', labels[k]));
            var tdS = document.createElement('td');
            tdS.appendChild(el('span', st.toUpperCase(), cls));
            var tdD = document.createElement('td');
            tdD.appendChild(el('code', details.length ? details.join(' | ') : '-'));
            tr.appendChild(tdN);
            tr.appendChild(tdS);
            tr.appendChild(tdD);
            tbody.appendChild(tr);
        });
    }

    var updateBtn = document.getElementById('gs-feeds-update-btn');
    var updateSpin = document.getElementById('gs-feeds-update-spinner');
    var updateMsg = document.getElementById('gs-feeds-update-msg');

    if (updateBtn) {
        updateBtn.addEventListener('click', function() {
            updateBtn.disabled = true;
            if (updateSpin) updateSpin.classList.add('is-active');
            if (updateMsg) {
                updateMsg.style.color = '#2271b1';
                updateMsg.textContent = 'Syncing signatures...';
            }
            postAjax('juslintek_security_signatures_update', {}).then(function(res) {
                if (!res || !res.success || !res.data) {
                    if (updateMsg) {
                        updateMsg.style.color = '#d63638';
                        updateMsg.textContent = (res && res.data && res.data.message) ? res.data.message : 'Sync failed.';
                    }
                    return;
                }
                var d = res.data;
                var cnt = d.counts || {};
                var verEl = document.getElementById('gs-feeds-kpi-ver');
                var updEl = document.getElementById('gs-feeds-kpi-updated');
                var mwEl = document.getElementById('gs-feeds-kpi-mw');
                var reqEl = document.getElementById('gs-feeds-kpi-req');
                var hashEl = document.getElementById('gs-feeds-kpi-hashes');
                if (verEl) verEl.textContent = String(d.version || '');
                if (updEl) updEl.textContent = String(d.last_updated || '');
                if (mwEl) mwEl.textContent = String(cnt.malware_rules || 0);
                if (reqEl) reqEl.textContent = String(cnt.request_rules || 0);
                if (hashEl) hashEl.textContent = String(cnt.bad_hashes || 0) + ' / ' + String(cnt.blocked_ips || 0);

                if (d.sources && d.sources.wp_checksums) {
                    var wpEl = document.getElementById('gs-feeds-kpi-wp');
                    if (wpEl) {
                        clearNode(wpEl);
                        var wpOk = d.sources.wp_checksums.status === 'ok';
                        wpEl.appendChild(el('span', wpOk ? 'Synced' : String(d.sources.wp_checksums.status || 'Skipped'), wpOk ? 'gs-badge gs-badge-ok' : 'gs-badge gs-badge-warn'));
                    }
                }

                renderSources(d.sources || {});
                if (updateMsg) {
                    updateMsg.style.color = '#00a32a';
                    updateMsg.textContent = 'Signatures updated successfully.';
                }
            }).catch(function() {
                if (updateMsg) {
                    updateMsg.style.color = '#d63638';
                    updateMsg.textContent = 'Network error while updating signatures.';
                }
            }).finally(function() {
                updateBtn.disabled = false;
                if (updateSpin) updateSpin.classList.remove('is-active');
            });
        });
    }

    var saveBtn = document.getElementById('gs-feeds-save-btn');
    var saveSpin = document.getElementById('gs-feeds-save-spinner');
    var saveMsg = document.getElementById('gs-feeds-save-msg');
    if (saveBtn) {
        saveBtn.addEventListener('click', function() {
            saveBtn.disabled = true;
            if (saveSpin) saveSpin.classList.add('is-active');
            var autoCb = document.getElementById('gs-feed-auto-update');
            var wpCb = document.getElementById('gs-feed-sync-wp');
            var pubIpCb = document.getElementById('gs-feed-sync-public-ips');
            var yfCb = document.getElementById('gs-feed-use-yara-forge');
            var urlEl = document.getElementById('gs-feed-url');
            var tokEl = document.getElementById('gs-feed-token');
            var ipEl = document.getElementById('gs-ip-feed-url');
            var ioUrlEl = document.getElementById('gs-intelowl-url');
            var ioKeyEl = document.getElementById('gs-intelowl-key');
            var otxEl = document.getElementById('gs-otx-key');
            var abEl = document.getElementById('gs-abusech-key');

            postAjax('juslintek_security_signatures_save_feeds', {
                signature_auto_update: (autoCb && autoCb.checked) ? '1' : '0',
                sync_wp_checksums: (wpCb && wpCb.checked) ? '1' : '0',
                sync_public_ip_feeds: (pubIpCb && pubIpCb.checked) ? '1' : '0',
                use_yara_forge: (yfCb && yfCb.checked) ? '1' : '0',
                signature_feed_url: urlEl ? urlEl.value.trim() : '',
                signature_feed_token: tokEl ? tokEl.value.trim() : '',
                ip_feed_url: ipEl ? ipEl.value.trim() : '',
                intelowl_url: ioUrlEl ? ioUrlEl.value.trim() : '',
                intelowl_api_key: ioKeyEl ? ioKeyEl.value.trim() : '',
                otx_api_key: otxEl ? otxEl.value.trim() : '',
                abusech_auth_key: abEl ? abEl.value.trim() : ''
            }).then(function(res) {
                if (!res || !res.success) {
                    if (saveMsg) {
                        saveMsg.style.color = '#d63638';
                        saveMsg.textContent = (res && res.data && res.data.message) ? res.data.message : 'Failed to save.';
                    }
                    return;
                }
                if (saveMsg) {
                    saveMsg.style.color = '#00a32a';
                    saveMsg.textContent = 'Settings saved.';
                }
            }).catch(function() {
                if (saveMsg) {
                    saveMsg.style.color = '#d63638';
                    saveMsg.textContent = 'Network error while saving settings.';
                }
            }).finally(function() {
                saveBtn.disabled = false;
                if (saveSpin) saveSpin.classList.remove('is-active');
            });
        });
    }

    // OSINT ThreatIntel Sync
    function renderKevRows(items) {
        var tbody = document.getElementById('gs-kev-list');
        if (!tbody) return;
        clearNode(tbody);
        if (!Array.isArray(items) || !items.length) {
            var tr = document.createElement('tr');
            var td = el('td', 'No CISA KEV entries yet.');
            td.colSpan = 5;
            td.style.textAlign = 'center';
            td.style.color = '#646970';
            td.style.padding = '12px';
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        items.slice(0, 12).forEach(function(k) {
            var tr = document.createElement('tr');
            var tdCve = document.createElement('td');
            tdCve.appendChild(el('code', String(k.cve || '')));
            var vp = [String(k.vendor || ''), String(k.product || '')].filter(Boolean).join(' / ');
            var tdVp = el('td', vp || '-');
            var tdName = el('td', String(k.name || ''));
            var dt = [String(k.date_added || ''), String(k.due_date || '')].filter(Boolean).join(' / ');
            var tdDt = document.createElement('td');
            var dtSpan = el('span', dt || '-');
            dtSpan.style.fontSize = '12px';
            tdDt.appendChild(dtSpan);
            var rw = String(k.ransomware || '');
            var tdRw = document.createElement('td');
            tdRw.appendChild(el('span', rw || '-', 'gs-badge ' + (rw === 'Known' ? 'gs-badge-danger' : 'gs-badge-muted')));
            tr.appendChild(tdCve);
            tr.appendChild(tdVp);
            tr.appendChild(tdName);
            tr.appendChild(tdDt);
            tr.appendChild(tdRw);
            tbody.appendChild(tr);
        });
    }

    function renderWpNewsRows(items) {
        var tbody = document.getElementById('gs-wpnews-list');
        if (!tbody) return;
        clearNode(tbody);
        if (!Array.isArray(items) || !items.length) {
            var tr = document.createElement('tr');
            var td = el('td', 'No WordPress security news entries yet.');
            td.colSpan = 2;
            td.style.textAlign = 'center';
            td.style.color = '#646970';
            td.style.padding = '12px';
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        items.slice(0, 10).forEach(function(n) {
            var tr = document.createElement('tr');
            var tdDate = document.createElement('td');
            var dSpan = el('span', String(n.pubDate || '-'));
            dSpan.style.fontSize = '12px';
            tdDate.appendChild(dSpan);
            var tdBody = document.createElement('td');
            var link = String(n.link || '');
            var title = String(n.title || link);
            if (link.indexOf('https://') === 0) {
                var a = document.createElement('a');
                a.href = link;
                a.target = '_blank';
                a.rel = 'noopener noreferrer';
                a.appendChild(el('strong', title));
                tdBody.appendChild(a);
            } else {
                tdBody.appendChild(el('strong', title));
            }
            if (n.summary) {
                var sum = el('div', String(n.summary));
                sum.style.fontSize = '12px';
                sum.style.color = '#50575e';
                sum.style.marginTop = '3px';
                tdBody.appendChild(sum);
            }
            tr.appendChild(tdDate);
            tr.appendChild(tdBody);
            tbody.appendChild(tr);
        });
    }

    function renderDarknetRows(items) {
        var tbody = document.getElementById('gs-darknet-list');
        if (!tbody) return;
        clearNode(tbody);
        if (!Array.isArray(items) || !items.length) {
            var tr = document.createElement('tr');
            var td = el('td', 'No Darknet entries yet.');
            td.colSpan = 5;
            td.style.textAlign = 'center';
            td.style.color = '#646970';
            td.style.padding = '12px';
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }
        items.slice(0, 12).forEach(function(v) {
            var tr = document.createElement('tr');
            var tdV = document.createElement('td');
            tdV.appendChild(el('strong', String(v.victim || v.post_title || '-')));
            var tdG = document.createElement('td');
            tdG.appendChild(el('code', String(v.group || '-')));
            var tdC = document.createElement('td', String(v.country || '-'));
            var tdA = document.createElement('td', String(v.activity || '-'));
            var tdD = document.createElement('td');
            var dSpan = el('span', String(v.discovered || v.attackdate || '-'));
            dSpan.style.fontSize = '12px';
            tdD.appendChild(dSpan);
            tr.appendChild(tdV);
            tr.appendChild(tdG);
            tr.appendChild(tdC);
            tr.appendChild(tdA);
            tr.appendChild(tdD);
            tbody.appendChild(tr);
        });
    }

    var intelSyncBtn = document.getElementById('gs-intel-sync-btn');
    var intelSpin = document.getElementById('gs-intel-spinner');
    var intelMsg = document.getElementById('gs-intel-msg');
    if (intelSyncBtn) {
        intelSyncBtn.addEventListener('click', function() {
            intelSyncBtn.disabled = true;
            if (intelSpin) intelSpin.classList.add('is-active');
            if (intelMsg) {
                intelMsg.style.color = '#2271b1';
                intelMsg.textContent = 'Syncing OSINT intelligence & YARA Forge...';
            }
            var yfCb = document.getElementById('gs-feed-use-yara-forge');
            postAjax('juslintek_security_threat_intel_sync', {
                yara_forge: yfCb ? (yfCb.checked ? '1' : '0') : '1'
            }).then(function(res) {
                if (!res || !res.success || !res.data) {
                    if (intelMsg) {
                        intelMsg.style.color = '#d63638';
                        intelMsg.textContent = (res && res.data && res.data.message) ? res.data.message : 'OSINT sync failed.';
                    }
                    return;
                }
                var d = res.data;
                var yf = d.yara_forge || {};
                var yfEl = document.getElementById('gs-yf-status');
                if (yfEl) {
                    if (yf.yar_path) {
                        yfEl.textContent = 'Rules loaded (.yar)' + (yf.tag ? ' (' + yf.tag + ')' : '');
                    } else {
                        yfEl.textContent = 'Not synced';
                    }
                }
                var kevEl = document.getElementById('gs-kev-count');
                if (kevEl) {
                    kevEl.textContent = String(d.kev_count || 0) + ' CVE (' + (d.kev_version ? 'v' + d.kev_version : '-') + ')';
                }
                var shEl = document.getElementById('gs-shodan-server');
                if (shEl) {
                    var srv = d.shodan_server || {};
                    if (!srv || (!srv.ip && !srv.skipped && !srv.error)) {
                        shEl.textContent = 'Not checked yet';
                    } else if (srv.skipped) {
                        shEl.textContent = 'Skipped (local IP)';
                    } else if (!srv.ok) {
                        shEl.textContent = 'Error: ' + String(srv.error || 'unknown');
                    } else {
                        var pts = Array.isArray(srv.ports) && srv.ports.length ? srv.ports.join(', ') : 'none';
                        shEl.textContent = String(srv.ip || '') + ' | Ports: ' + pts;
                    }
                }
                var dnEl = document.getElementById('gs-darknet-domain');
                var dn = d.darknet || {};
                if (dnEl) {
                    if (!dn.checked_at) {
                        dnEl.textContent = 'Not checked yet';
                    } else if (!dn.domain) {
                        dnEl.textContent = 'Domain not assigned (local environment)';
                    } else if (!Array.isArray(dn.domain_hits) || !dn.domain_hits.length) {
                        dnEl.textContent = String(dn.domain) + ' - no leaks found (0)';
                    } else {
                        dnEl.textContent = String(dn.domain) + ' - ENTRIES FOUND: ' + String(dn.domain_hits.length);
                    }
                }
                renderKevRows(d.kev_recent || []);
                renderWpNewsRows(d.wp_news || []);
                renderDarknetRows(dn.recent_victims || []);
                if (intelMsg) {
                    intelMsg.style.color = '#00a32a';
                    intelMsg.textContent = 'OSINT intelligence updated.';
                }
            }).catch(function() {
                if (intelMsg) {
                    intelMsg.style.color = '#d63638';
                    intelMsg.textContent = 'Network error while syncing OSINT intelligence.';
                }
            }).finally(function() {
                intelSyncBtn.disabled = false;
                if (intelSpin) intelSpin.classList.remove('is-active');
            });
        });
    }

    // Shodan InternetDB Lookup
    var shodanBtn = document.getElementById('gs-shodan-lookup-btn');
    var shodanInp = document.getElementById('gs-shodan-ip-input');
    var shodanSpin = document.getElementById('gs-shodan-spinner');
    var shodanMsg = document.getElementById('gs-shodan-msg');
    var shodanRes = document.getElementById('gs-shodan-result');
    if (shodanBtn) {
        shodanBtn.addEventListener('click', function() {
            var ip = shodanInp ? shodanInp.value.trim() : '';
            if (!ip) {
                if (shodanMsg) {
                    shodanMsg.style.color = '#d63638';
                    shodanMsg.textContent = 'Enter a public IP address.';
                }
                return;
            }
            shodanBtn.disabled = true;
            if (shodanSpin) shodanSpin.classList.add('is-active');
            if (shodanMsg) {
                shodanMsg.style.color = '#2271b1';
                shodanMsg.textContent = 'Checking via Shodan InternetDB...';
            }
            postAjax('juslintek_security_shodan_lookup', { ip: ip }).then(function(res) {
                if (!res || !res.success || !res.data) {
                    if (shodanMsg) {
                        shodanMsg.style.color = '#d63638';
                        shodanMsg.textContent = (res && res.data && res.data.message) ? res.data.message : 'Shodan query failed.';
                    }
                    return;
                }
                var d = res.data;
                if (shodanRes) {
                    clearNode(shodanRes);
                    shodanRes.style.display = '';
                    var hdr = document.createElement('div');
                    hdr.style.marginBottom = '6px';
                    hdr.appendChild(el('strong', 'IP: ' + String(d.ip || ip)));
                    hdr.appendChild(document.createTextNode(' (' + String(d.checked_at || '') + ')'));
                    shodanRes.appendChild(hdr);

                    var portsRow = document.createElement('div');
                    portsRow.style.marginBottom = '6px';
                    var ports = Array.isArray(d.ports) ? d.ports : [];
                    portsRow.appendChild(el('strong', 'Open ports: '));
                    portsRow.appendChild(el('code', ports.length ? ports.join(', ') : 'none'));
                    var risky = (d.risky_ports && typeof d.risky_ports === 'object') ? d.risky_ports : {};
                    var riskyKeys = Object.keys(risky);
                    if (riskyKeys.length) {
                        portsRow.appendChild(document.createTextNode(' '));
                        var riskyLabel = riskyKeys.map(function(p) { return p + ' (' + risky[p] + ')'; }).join(', ');
                        portsRow.appendChild(el('span', 'RISKY: ' + riskyLabel, 'gs-badge gs-badge-danger'));
                    }
                    shodanRes.appendChild(portsRow);

                    var vulnsRow = document.createElement('div');
                    vulnsRow.style.marginBottom = '6px';
                    var vulns = Array.isArray(d.vulns) ? d.vulns : [];
                    vulnsRow.appendChild(el('strong', 'CVE: '));
                    vulnsRow.appendChild(el('code', vulns.length ? vulns.join(', ') : 'none'));
                    shodanRes.appendChild(vulnsRow);

                    var hostRow = document.createElement('div');
                    hostRow.style.marginBottom = '6px';
                    var hosts = Array.isArray(d.hostnames) ? d.hostnames : [];
                    hostRow.appendChild(el('strong', 'Hostnames: '));
                    hostRow.appendChild(document.createTextNode(hosts.length ? hosts.join(', ') : '-'));
                    shodanRes.appendChild(hostRow);

                    var tagRow = document.createElement('div');
                    var tags = Array.isArray(d.tags) ? d.tags : [];
                    tagRow.appendChild(el('strong', 'Tags: '));
                    tagRow.appendChild(document.createTextNode(tags.length ? tags.join(', ') : '-'));
                    shodanRes.appendChild(tagRow);

                    if (d.connectors && d.connectors.results) {
                        var connKeys = Object.keys(d.connectors.results);
                        if (connKeys.length) {
                            var connDiv = document.createElement('div');
                            connDiv.style.marginTop = '8px';
                            connDiv.appendChild(el('strong', 'Additional connectors: '));
                            connKeys.forEach(function(ck) {
                                var cr = d.connectors.results[ck] || {};
                                connDiv.appendChild(el('span', ck + ': ' + (cr.ok ? 'OK' : 'ERROR'), 'gs-badge ' + (cr.ok ? 'gs-badge-info' : 'gs-badge-warn')));
                                connDiv.appendChild(document.createTextNode(' '));
                            });
                            shodanRes.appendChild(connDiv);
                        }
                    }
                }
                if (shodanMsg) {
                    shodanMsg.style.color = '#00a32a';
                    shodanMsg.textContent = 'Check complete.';
                }
            }).catch(function() {
                if (shodanMsg) {
                    shodanMsg.style.color = '#d63638';
                    shodanMsg.textContent = 'Network error while querying Shodan InternetDB.';
                }
            }).finally(function() {
                shodanBtn.disabled = false;
                if (shodanSpin) shodanSpin.classList.remove('is-active');
            });
        });
    }

    // Recent Threats Tab Switcher
    document.querySelectorAll('.gs-intel-tab-btn').forEach(function(btn) {
        btn.addEventListener('click', function() {
            var target = btn.getAttribute('data-panel') || 'kev';
            document.querySelectorAll('.gs-intel-tab-btn').forEach(function(b) {
                b.className = 'button ' + (b === btn ? 'button-primary' : 'button-secondary') + ' gs-intel-tab-btn';
            });
            document.querySelectorAll('.gs-intel-panel').forEach(function(p) {
                p.style.display = (p.id === 'gs-intel-panel-' + target) ? '' : 'none';
            });
        });
    });
});
JS;
        UiHelpers::print_inline_script($header . $body);
    }
}
