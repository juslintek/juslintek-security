<?php declare(strict_types=1);

namespace Juslintek\Security\Admin;

use Juslintek\Security\RequestGuard;

defined('ABSPATH') || exit;

/**
 * Malicious Requests, WAF Mode, and IP Blocklist/Allowlist/Auto-Ban tab renderer.
 */
final class RequestsTab {

    private const PER_PAGE = 25;

    /**
     * Render the Malicious Requests & WAF tab.
     */
    public static function render(string $nonce): void {
        $data        = RequestGuard::query_requests(['page' => 1, 'per_page' => self::PER_PAGE]);
        $ip_rules    = RequestGuard::get_ip_rules();
        $active_bans = RequestGuard::get_active_bans();
        $mode        = RequestGuard::get_mode();

        $counts    = (array) ($data['counts'] ?? []);
        $rows      = (array) ($data['requests'] ?? []);
        $top_ips   = (array) ($data['top_ips'] ?? []);
        $tot_filt  = (int) ($data['total_filtered'] ?? count($rows));
        $tot_pages = (int) ($data['total_pages'] ?? 1);
        $allowlist = (array) ($ip_rules['allowlist'] ?? []);
        $blocklist = (array) ($ip_rules['blocklist'] ?? []);

        // KPI strip
        echo '<div class="gs-kpi-grid">';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('WAF Mode', 'juslintek-security') . '</div>';
        echo '<div class="gs-kpi-value"><span class="gs-badge ' . esc_attr(UiHelpers::badge_class('block' === $mode ? 'ok' : ('monitor' === $mode ? 'info' : 'warn'))) . '">' . esc_html(strtoupper($mode)) . '</span></div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('Threats (24h)', 'juslintek-security') . '</div>';
        echo '<div id="gs-req-kpi-24h" class="gs-kpi-value">' . esc_html((string) (int) ($counts['last_24h'] ?? 0)) . '</div>';
        echo '<div id="gs-req-kpi-total" class="gs-kpi-sub">' . esc_html(sprintf('Total in log: %d', (int) ($counts['total'] ?? 0))) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('Blocked / Logged', 'juslintek-security') . '</div>';
        echo '<div id="gs-req-kpi-actions" class="gs-kpi-value">' . esc_html(sprintf('%d / %d', (int) ($counts['blocked'] ?? 0), (int) ($counts['logged'] ?? 0))) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('Active Auto-Bans', 'juslintek-security') . '</div>';
        echo '<div id="gs-req-kpi-bans" class="gs-kpi-value">' . esc_html((string) count($active_bans)) . '</div>';
        echo '</div>';

        echo '<div class="gs-kpi-card">';
        echo '<div class="gs-kpi-label">' . esc_html__('Manual IP Rules', 'juslintek-security') . '</div>';
        echo '<div id="gs-req-kpi-rules" class="gs-kpi-value">' . esc_html(sprintf('%d blocked / %d allowed', count($blocklist), count($allowlist))) . '</div>';
        echo '</div>';

        echo '</div>';

        // Top attacking IPs (24h)
        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Top Attacking IPs (24h)', 'juslintek-security') . '</h2>';
        echo '<div id="gs-req-top-ips" class="gs-pills">';
        if (empty($top_ips)) {
            echo '<span style="font-size:12px; color:#646970;">' . esc_html__('No suspicious IPs recorded in the last 24 hours.', 'juslintek-security') . '</span>';
        } else {
            foreach ($top_ips as $tip) {
                $ip_str  = (string) ($tip['ip'] ?? '');
                $hit_cnt = (int) ($tip['count'] ?? 0);
                $blocked = !empty($tip['blocked']);
                echo '<span class="gs-pill">';
                echo '<code>' . esc_html($ip_str) . '</code>';
                echo '<strong>(' . esc_html((string) $hit_cnt) . ')</strong>';
                if ($blocked) {
                    echo '<span class="gs-badge gs-badge-danger">' . esc_html__('Blocked', 'juslintek-security') . '</span>';
                } else {
                    echo '<button type="button" class="button button-small gs-req-quick-block" data-ip="' . esc_attr($ip_str) . '">' . esc_html__('Block IP', 'juslintek-security') . '</button>';
                }
                echo '</span>';
            }
        }
        echo '</div>';
        echo '</div>';

        // Requests Log Table Card
        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('Suspicious & Blocked Requests Log', 'juslintek-security') . '</h2>';

        echo '<div class="gs-toolbar">';
        echo '<input type="search" id="gs-req-search" placeholder="' . esc_attr__('Search IP, URI, User-Agent...', 'juslintek-security') . '" style="width:220px;">';

        echo '<select id="gs-req-category">';
        $categories = [
            'all'          => __('All Categories', 'juslintek-security'),
            'sqli'         => 'sqli',
            'xss'          => 'xss',
            'lfi'          => 'lfi',
            'rce'          => 'rce',
            'php_object'   => 'php_object',
            'probe'        => 'probe',
            'scanner'      => 'scanner',
            'xmlrpc'       => 'xmlrpc',
            'bruteforce'   => 'bruteforce',
            'ip_blocklist' => 'ip_blocklist',
            '404_flood'    => '404_flood',
        ];
        foreach ($categories as $k => $lbl) {
            echo '<option value="' . esc_attr($k) . '">' . esc_html($lbl) . '</option>';
        }
        echo '</select>';

        echo '<select id="gs-req-severity">';
        echo '<option value="all">' . esc_html__('All Severities', 'juslintek-security') . '</option>';
        echo '<option value="critical">' . esc_html__('Critical', 'juslintek-security') . '</option>';
        echo '<option value="high">' . esc_html__('High', 'juslintek-security') . '</option>';
        echo '<option value="medium">' . esc_html__('Medium', 'juslintek-security') . '</option>';
        echo '<option value="low">' . esc_html__('Low', 'juslintek-security') . '</option>';
        echo '</select>';

        echo '<select id="gs-req-action">';
        echo '<option value="all">' . esc_html__('All Actions', 'juslintek-security') . '</option>';
        echo '<option value="blocked">' . esc_html__('Blocked', 'juslintek-security') . '</option>';
        echo '<option value="logged">' . esc_html__('Logged', 'juslintek-security') . '</option>';
        echo '</select>';

        echo '<select id="gs-req-since">';
        echo '<option value="1h">' . esc_html__('1h', 'juslintek-security') . '</option>';
        echo '<option value="24h">' . esc_html__('24h', 'juslintek-security') . '</option>';
        echo '<option value="7d">' . esc_html__('7d', 'juslintek-security') . '</option>';
        echo '<option value="all" selected>' . esc_html__('All Time', 'juslintek-security') . '</option>';
        echo '</select>';

        echo '<button type="button" id="gs-req-refresh-btn" class="button button-secondary">' . esc_html__('Refresh', 'juslintek-security') . '</button>';
        echo '<button type="button" id="gs-req-clear-btn" class="button button-secondary">' . esc_html__('Clear Log', 'juslintek-security') . '</button>';
        echo '<span id="gs-req-spinner" class="spinner" style="float:none; margin:0;"></span>';
        echo '<span id="gs-req-msg" class="gs-msg"></span>';
        echo '</div>';

        echo '<table class="widefat striped">';
        echo '<thead><tr>';
        echo '<th style="width:145px;">' . esc_html__('Time', 'juslintek-security') . '</th>';
        echo '<th style="width:125px;">' . esc_html__('IP Address', 'juslintek-security') . '</th>';
        echo '<th>' . esc_html__('Method & URI', 'juslintek-security') . '</th>';
        echo '<th style="width:105px;">' . esc_html__('Category', 'juslintek-security') . '</th>';
        echo '<th style="width:85px;">' . esc_html__('Severity', 'juslintek-security') . '</th>';
        echo '<th style="width:90px;">' . esc_html__('Action', 'juslintek-security') . '</th>';
        echo '<th>' . esc_html__('Snippet', 'juslintek-security') . '</th>';
        echo '<th style="width:165px;">' . esc_html__('Quick Actions', 'juslintek-security') . '</th>';
        echo '</tr></thead>';
        echo '<tbody id="gs-requests-body">';
        if (empty($rows)) {
            echo '<tr><td colspan="8" style="text-align:center; color:#646970; padding:16px;">' . esc_html__('No suspicious request records.', 'juslintek-security') . '</td></tr>';
        } else {
            foreach ($rows as $r) {
                $ip      = (string) ($r['ip'] ?? '');
                $sev     = (string) ($r['severity'] ?? 'medium');
                $act     = (string) ($r['action'] ?? 'logged');
                $method  = (string) ($r['method'] ?? 'GET');
                $uri     = (string) ($r['uri'] ?? '');
                $cat     = (string) ($r['category'] ?? '');
                $snip    = (string) ($r['matched_snippet'] ?? '');
                echo '<tr>';
                echo '<td><span style="font-size:12px;">' . esc_html((string) ($r['time'] ?? '')) . '</span></td>';
                echo '<td><code>' . esc_html($ip) . '</code></td>';
                echo '<td><strong>' . esc_html($method) . '</strong> <code style="word-break:break-all;">' . esc_html($uri) . '</code></td>';
                echo '<td><code>' . esc_html($cat) . '</code></td>';
                echo '<td><span class="gs-badge ' . esc_attr(UiHelpers::badge_class($sev)) . '">' . esc_html(strtoupper($sev)) . '</span></td>';
                echo '<td><span class="gs-badge ' . esc_attr(UiHelpers::badge_class($act)) . '">' . esc_html(strtoupper($act)) . '</span></td>';
                echo '<td><code class="gs-snippet">' . esc_html('' !== $snip ? $snip : '—') . '</code></td>';
                echo '<td style="white-space:nowrap;">';
                if ('' !== $ip) {
                    echo '<button type="button" class="button button-small gs-req-quick-block" data-ip="' . esc_attr($ip) . '" style="margin-right:4px;">' . esc_html__('Block IP', 'juslintek-security') . '</button>';
                    echo '<button type="button" class="button button-small gs-req-quick-allow" data-ip="' . esc_attr($ip) . '">' . esc_html__('Allow IP', 'juslintek-security') . '</button>';
                }
                echo '</td>';
                echo '</tr>';
            }
        }
        echo '</tbody></table>';

        echo '<div id="gs-requests-pager" class="gs-pager">';
        echo '<span id="gs-requests-pager-info">' . esc_html(sprintf('Page 1 of %d (%d total)', $tot_pages, $tot_filt)) . '</span>';
        echo '<div class="gs-pager-btns">';
        echo '<button type="button" id="gs-req-prev" class="button button-small" disabled>' . esc_html__('Previous', 'juslintek-security') . '</button>';
        echo '<button type="button" id="gs-req-next" class="button button-small"' . ($tot_pages <= 1 ? ' disabled' : '') . '>' . esc_html__('Next', 'juslintek-security') . '</button>';
        echo '</div></div>';
        echo '</div>';

        // IP Management Card (Allowlist / Blocklist / Auto-Bans)
        echo '<div class="gs-card">';
        echo '<h2>' . esc_html__('IP Management (Blocklist / Allowlist / Auto-Bans)', 'juslintek-security') . '</h2>';

        echo '<div class="gs-toolbar">';
        echo '<input type="text" id="gs-ip-input" placeholder="' . esc_attr__('IP or CIDR (e.g. 192.0.2.10 or 198.51.100.0/24)', 'juslintek-security') . '" style="width:280px;">';
        echo '<select id="gs-ip-list">';
        echo '<option value="blocklist">' . esc_html__('Block (Blocklist)', 'juslintek-security') . '</option>';
        echo '<option value="allowlist">' . esc_html__('Allow (Allowlist)', 'juslintek-security') . '</option>';
        echo '</select>';
        echo '<input type="text" id="gs-ip-note" placeholder="' . esc_attr__('Note (optional)', 'juslintek-security') . '" style="width:220px;">';
        echo '<button type="button" id="gs-ip-add-btn" class="button button-primary">' . esc_html__('Add IP Rule', 'juslintek-security') . '</button>';
        echo '<span id="gs-ip-msg" class="gs-msg"></span>';
        echo '</div>';

        echo '<div class="gs-two-col">';

        // Active Auto-Bans
        echo '<div>';
        echo '<h3>' . esc_html__('Active Auto-Bans', 'juslintek-security') . '</h3>';
        echo '<table class="widefat striped">';
        echo '<thead><tr><th>IP</th><th>' . esc_html__('Expires', 'juslintek-security') . '</th><th>' . esc_html__('Reason', 'juslintek-security') . '</th><th></th></tr></thead>';
        echo '<tbody id="gs-bans-body">';
        if (empty($active_bans)) {
            echo '<tr><td colspan="4" style="text-align:center; color:#646970;">' . esc_html__('No active bans.', 'juslintek-security') . '</td></tr>';
        } else {
            foreach ($active_bans as $ban) {
                $bip = (string) ($ban['ip'] ?? '');
                $until = gmdate('Y-m-d H:i', (int) ($ban['until'] ?? 0));
                echo '<tr>';
                echo '<td><code>' . esc_html($bip) . '</code></td>';
                echo '<td><span style="font-size:12px;">' . esc_html($until) . '</span></td>';
                echo '<td><span style="font-size:12px;">' . esc_html((string) ($ban['reason'] ?? '')) . '</span></td>';
                echo '<td><button type="button" class="button button-small gs-ip-unban-btn" data-ip="' . esc_attr($bip) . '">' . esc_html__('Unban', 'juslintek-security') . '</button></td>';
                echo '</tr>';
            }
        }
        echo '</tbody></table>';
        echo '</div>';

        // Blocklist & Allowlist
        echo '<div>';
        echo '<h3>' . esc_html__('Manual Blocklist / Allowlist', 'juslintek-security') . '</h3>';
        echo '<table class="widefat striped">';
        echo '<thead><tr><th>' . esc_html__('List', 'juslintek-security') . '</th><th>IP / CIDR</th><th>' . esc_html__('Note', 'juslintek-security') . '</th><th></th></tr></thead>';
        echo '<tbody id="gs-ip-rules-body">';
        if (empty($blocklist) && empty($allowlist)) {
            echo '<tr><td colspan="4" style="text-align:center; color:#646970;">' . esc_html__('No manual IP rules.', 'juslintek-security') . '</td></tr>';
        } else {
            foreach ($blocklist as $item) {
                $rip = (string) ($item['ip'] ?? '');
                echo '<tr>';
                echo '<td><span class="gs-badge gs-badge-danger">BLOCK</span></td>';
                echo '<td><code>' . esc_html($rip) . '</code></td>';
                echo '<td>' . esc_html((string) ($item['note'] ?? '')) . '</td>';
                echo '<td><button type="button" class="button button-small gs-ip-remove-btn" data-ip="' . esc_attr($rip) . '" data-list="blocklist">' . esc_html__('Remove', 'juslintek-security') . '</button></td>';
                echo '</tr>';
            }
            foreach ($allowlist as $item) {
                $rip = (string) ($item['ip'] ?? '');
                echo '<tr>';
                echo '<td><span class="gs-badge gs-badge-ok">ALLOW</span></td>';
                echo '<td><code>' . esc_html($rip) . '</code></td>';
                echo '<td>' . esc_html((string) ($item['note'] ?? '')) . '</td>';
                echo '<td><button type="button" class="button button-small gs-ip-remove-btn" data-ip="' . esc_attr($rip) . '" data-list="allowlist">' . esc_html__('Remove', 'juslintek-security') . '</button></td>';
                echo '</tr>';
            }
        }
        echo '</tbody></table>';
        echo '</div>';

        echo '</div>';
        echo '</div>';

        self::render_js($nonce);
    }

    /**
     * Render safe DOM JS for Malicious Requests & IP rules.
     */
    private static function render_js(string $nonce): void {
        $ajax_url = esc_js(admin_url('admin-ajax.php'));
        $js_nonce = esc_js($nonce);
        $per_page = (int) self::PER_PAGE;

        $js = strtr(
'document.addEventListener(\'DOMContentLoaded\', function() {
    var ajaxEndpoint = (typeof ajaxurl !== \'undefined\') ? ajaxurl : \'{$ajax_url}\';
    var nonce = \'{$js_nonce}\';
    var perPage = {$per_page};
    var currentPage = 1;

    function clearNode(node) {
        while (node && node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function el(tag, text, cls) {
        var n = document.createElement(tag);
        if (typeof text === \'string\') n.textContent = text;
        if (cls) n.className = cls;
        return n;
    }

    function badgeCls(val) {
        var v = String(val || \'\').toLowerCase();
        if (v === \'logged\' || v === \'ok\') return \'gs-badge gs-badge-ok\';
        if (v === \'medium\' || v === \'warn\') return \'gs-badge gs-badge-warn\';
        if (v === \'critical\' || v === \'high\' || v === \'blocked\') return \'gs-badge gs-badge-danger\';
        return \'gs-badge gs-badge-muted\';
    }

    function postAjax(action, params) {
        var fd = new FormData();
        fd.append(\'action\', action);
        fd.append(\'nonce\', nonce);
        Object.keys(params || {}).forEach(function(k) {
            fd.append(k, params[k]);
        });
        return fetch(ajaxEndpoint, { method: \'POST\', body: fd }).then(function(r) { return r.json(); });
    }

    var searchEl = document.getElementById(\'gs-req-search\');
    var catEl = document.getElementById(\'gs-req-category\');
    var sevEl = document.getElementById(\'gs-req-severity\');
    var actEl = document.getElementById(\'gs-req-action\');
    var sinceEl = document.getElementById(\'gs-req-since\');
    var spinner = document.getElementById(\'gs-req-spinner\');
    var reqMsg = document.getElementById(\'gs-req-msg\');
    var ipMsg = document.getElementById(\'gs-ip-msg\');

    function renderRequests(data) {
        if (!data) return;
        var counts = data.counts || {};
        var k24 = document.getElementById(\'gs-req-kpi-24h\');
        var kTot = document.getElementById(\'gs-req-kpi-total\');
        var kAct = document.getElementById(\'gs-req-kpi-actions\');
        var kBans = document.getElementById(\'gs-req-kpi-bans\');
        if (k24) k24.textContent = String(counts.last_24h || 0);
        if (kTot) kTot.textContent = \'Total in log: \' + String(counts.total || 0);
        if (kAct) kAct.textContent = String(counts.blocked || 0) + \' / \' + String(counts.logged || 0);
        if (kBans) kBans.textContent = String(counts.active_bans || 0);

        var topBox = document.getElementById(\'gs-req-top-ips\');
        if (topBox && Array.isArray(data.top_ips)) {
            clearNode(topBox);
            if (!data.top_ips.length) {
                var sp = el(\'span\', \'No suspicious IPs recorded in the last 24 hours.\');
                sp.style.fontSize = \'12px\';
                sp.style.color = \'#646970\';
                topBox.appendChild(sp);
            } else {
                data.top_ips.forEach(function(tip) {
                    var pill = el(\'span\', null, \'gs-pill\');
                    pill.appendChild(el(\'code\', String(tip.ip || \'\')));
                    pill.appendChild(el(\'strong\', \' (\' + String(tip.count || 0) + \')\'));
                    if (tip.blocked) {
                        pill.appendChild(el(\'span\', \'Blocked\', \'gs-badge gs-badge-danger\'));
                    } else {
                        var btn = el(\'button\', \'Block IP\', \'button button-small gs-req-quick-block\');
                        btn.type = \'button\';
                        btn.setAttribute(\'data-ip\', String(tip.ip || \'\'));
                        pill.appendChild(btn);
                    }
                    topBox.appendChild(pill);
                });
            }
        }

        var tbody = document.getElementById(\'gs-requests-body\');
        if (tbody) {
            clearNode(tbody);
            var rows = Array.isArray(data.requests) ? data.requests : [];
            if (!rows.length) {
                var tr = document.createElement(\'tr\');
                var td = el(\'td\', \'No suspicious request records.\');
                td.colSpan = 8;
                td.style.textAlign = \'center\';
                td.style.color = \'#646970\';
                td.style.padding = \'16px\';
                tr.appendChild(td);
                tbody.appendChild(tr);
            } else {
                rows.forEach(function(r) {
                    var tr = document.createElement(\'tr\');
                    var ip = String(r.ip || \'\');
                    var sev = String(r.severity || \'medium\');
                    var act = String(r.action || \'logged\');

                    var tdT = document.createElement(\'td\');
                    var tSpan = el(\'span\', String(r.time || \'\'));
                    tSpan.style.fontSize = \'12px\';
                    tdT.appendChild(tSpan);

                    var tdIp = document.createElement(\'td\');
                    tdIp.appendChild(el(\'code\', ip));

                    var tdUri = document.createElement(\'td\');
                    tdUri.appendChild(el(\'strong\', String(r.method || \'GET\') + \' \'));
                    var uCode = el(\'code\', String(r.uri || \'\'));
                    uCode.style.wordBreak = \'break-all\';
                    tdUri.appendChild(uCode);

                    var tdCat = document.createElement(\'td\');
                    tdCat.appendChild(el(\'code\', String(r.category || \'\')));

                    var tdSev = document.createElement(\'td\');
                    tdSev.appendChild(el(\'span\', sev.toUpperCase(), badgeCls(sev)));

                    var tdAct = document.createElement(\'td\');
                    tdAct.appendChild(el(\'span\', act.toUpperCase(), badgeCls(act)));

                    var tdSnip = document.createElement(\'td\');
                    tdSnip.appendChild(el(\'code\', r.matched_snippet ? String(r.matched_snippet) : \'—\', \'gs-snippet\'));

                    var tdQ = document.createElement(\'td\');
                    tdQ.style.whiteSpace = \'nowrap\';
                    if (ip) {
                        var bBtn = el(\'button\', \'Block IP\', \'button button-small gs-req-quick-block\');
                        bBtn.type = \'button\';
                        bBtn.style.marginRight = \'4px\';
                        bBtn.setAttribute(\'data-ip\', ip);
                        var aBtn = el(\'button\', \'Allow IP\', \'button button-small gs-req-quick-allow\');
                        aBtn.type = \'button\';
                        aBtn.setAttribute(\'data-ip\', ip);
                        tdQ.appendChild(bBtn);
                        tdQ.appendChild(aBtn);
                    }

                    tr.appendChild(tdT);
                    tr.appendChild(tdIp);
                    tr.appendChild(tdUri);
                    tr.appendChild(tdCat);
                    tr.appendChild(tdSev);
                    tr.appendChild(tdAct);
                    tr.appendChild(tdSnip);
                    tr.appendChild(tdQ);
                    tbody.appendChild(tr);
                });
            }
        }

        currentPage = Number(data.page || 1);
        var totPages = Number(data.total_pages || 1);
        var totFilt = Number(data.total_filtered || 0);
        var infoEl = document.getElementById(\'gs-requests-pager-info\');
        var prevBtn = document.getElementById(\'gs-req-prev\');
        var nextBtn = document.getElementById(\'gs-req-next\');
        if (infoEl) infoEl.textContent = \'Page \' + currentPage + \' of \' + totPages + \' (\' + totFilt + \' total)\';
        if (prevBtn) prevBtn.disabled = currentPage <= 1;
        if (nextBtn) nextBtn.disabled = currentPage >= totPages;
    }

    function renderIpTables(rules, bans) {
        var rulesObj = rules || { blocklist: [], allowlist: [] };
        var blocklist = Array.isArray(rulesObj.blocklist) ? rulesObj.blocklist : [];
        var allowlist = Array.isArray(rulesObj.allowlist) ? rulesObj.allowlist : [];
        var bansList = Array.isArray(bans) ? bans : Object.keys(bans || {}).map(function(k) { return bans[k]; });

        var kRules = document.getElementById(\'gs-req-kpi-rules\');
        var kBans = document.getElementById(\'gs-req-kpi-bans\');
        if (kRules) kRules.textContent = blocklist.length + \' blocked / \' + allowlist.length + \' allowed\';
        if (kBans) kBans.textContent = String(bansList.length);

        var bansBody = document.getElementById(\'gs-bans-body\');
        if (bansBody) {
            clearNode(bansBody);
            if (!bansList.length) {
                var tr = document.createElement(\'tr\');
                var td = el(\'td\', \'No active bans.\');
                td.colSpan = 4;
                td.style.textAlign = \'center\';
                td.style.color = \'#646970\';
                tr.appendChild(td);
                bansBody.appendChild(tr);
            } else {
                bansList.forEach(function(b) {
                    var tr = document.createElement(\'tr\');
                    var ip = String(b.ip || \'\');
                    var untilTxt = b.until ? new Date(Number(b.until) * 1000).toISOString().slice(0, 16).replace(\'T\', \' \') : \'\';
                    var tdI = document.createElement(\'td\');
                    tdI.appendChild(el(\'code\', ip));
                    var tdU = document.createElement(\'td\');
                    tdU.appendChild(el(\'span\', untilTxt));
                    var tdR = document.createElement(\'td\');
                    tdR.appendChild(el(\'span\', String(b.reason || \'\')));
                    var tdB = document.createElement(\'td\');
                    var uBtn = el(\'button\', \'Unban\', \'button button-small gs-ip-unban-btn\');
                    uBtn.type = \'button\';
                    uBtn.setAttribute(\'data-ip\', ip);
                    tdB.appendChild(uBtn);
                    tr.appendChild(tdI);
                    tr.appendChild(tdU);
                    tr.appendChild(tdR);
                    tr.appendChild(tdB);
                    bansBody.appendChild(tr);
                });
            }
        }

        var rulesBody = document.getElementById(\'gs-ip-rules-body\');
        if (rulesBody) {
            clearNode(rulesBody);
            if (!blocklist.length && !allowlist.length) {
                var trE = document.createElement(\'tr\');
                var tdE = el(\'td\', \'No manual IP rules.\');
                tdE.colSpan = 4;
                tdE.style.textAlign = \'center\';
                tdE.style.color = \'#646970\';
                trE.appendChild(tdE);
                rulesBody.appendChild(trE);
            } else {
                blocklist.forEach(function(item) {
                    var tr = document.createElement(\'tr\');
                    var ip = String(item.ip || \'\');
                    var tdL = document.createElement(\'td\');
                    tdL.appendChild(el(\'span\', \'BLOCK\', \'gs-badge gs-badge-danger\'));
                    var tdI = document.createElement(\'td\');
                    tdI.appendChild(el(\'code\', ip));
                    var tdN = document.createElement(\'td\');
                    tdN.appendChild(el(\'span\', String(item.note || \'\')));
                    var tdB = document.createElement(\'td\');
                    var rm = el(\'button\', \'Remove\', \'button button-small gs-ip-remove-btn\');
                    rm.type = \'button\';
                    rm.setAttribute(\'data-ip\', ip);
                    rm.setAttribute(\'data-list\', \'blocklist\');
                    tdB.appendChild(rm);
                    tr.appendChild(tdL);
                    tr.appendChild(tdI);
                    tr.appendChild(tdN);
                    tr.appendChild(tdB);
                    rulesBody.appendChild(tr);
                });
                allowlist.forEach(function(item) {
                    var tr = document.createElement(\'tr\');
                    var ip = String(item.ip || \'\');
                    var tdL = document.createElement(\'td\');
                    tdL.appendChild(el(\'span\', \'ALLOW\', \'gs-badge gs-badge-ok\'));
                    var tdI = document.createElement(\'td\');
                    tdI.appendChild(el(\'code\', ip));
                    var tdN = document.createElement(\'td\');
                    tdN.appendChild(el(\'span\', String(item.note || \'\')));
                    var tdB = document.createElement(\'td\');
                    var rm = el(\'button\', \'Remove\', \'button button-small gs-ip-remove-btn\');
                    rm.type = \'button\';
                    rm.setAttribute(\'data-ip\', ip);
                    rm.setAttribute(\'data-list\', \'allowlist\');
                    tdB.appendChild(rm);
                    tr.appendChild(tdL);
                    tr.appendChild(tdI);
                    tr.appendChild(tdN);
                    tr.appendChild(tdB);
                    rulesBody.appendChild(tr);
                });
            }
        }
    }

    function fetchRequests(page) {
        if (spinner) spinner.classList.add(\'is-active\');
        postAjax(\'juslintek_security_requests_query\', {
            search: searchEl ? searchEl.value.trim() : \'\',
            category: catEl ? catEl.value : \'all\',
            severity: sevEl ? sevEl.value : \'all\',
            action_filter: actEl ? actEl.value : \'all\',
            since: sinceEl ? sinceEl.value : \'all\',
            page: String(page || currentPage),
            per_page: String(perPage)
        }).then(function(res) {
            if (res && res.success && res.data) {
                renderRequests(res.data);
            }
        }).finally(function() {
            if (spinner) spinner.classList.remove(\'is-active\');
        });
    }

    function doIpAction(subaction, payload) {
        payload.subaction = subaction;
        postAjax(\'juslintek_security_requests_ip\', payload).then(function(res) {
            if (!res || !res.success || !res.data) {
                var errTxt = (res && res.data && res.data.message) ? res.data.message : \'Action failed.\';
                if (ipMsg) { ipMsg.style.color = \'#d63638\'; ipMsg.textContent = errTxt; }
                return;
            }
            if (res.data.rules || res.data.bans) {
                renderIpTables(res.data.rules, res.data.bans);
            }
            if (ipMsg && res.data.message) {
                ipMsg.style.color = \'#00a32a\';
                ipMsg.textContent = res.data.message;
            }
            if (reqMsg && subaction === \'clear_logs\') {
                reqMsg.style.color = \'#00a32a\';
                reqMsg.textContent = \'Log cleared.\';
            }
            fetchRequests(subaction === \'clear_logs\' ? 1 : currentPage);
        });
    }

    var timer = null;
    if (searchEl) searchEl.addEventListener(\'input\', function() { clearTimeout(timer); timer = setTimeout(function() { fetchRequests(1); }, 250); });
    if (catEl) catEl.addEventListener(\'change\', function() { fetchRequests(1); });
    if (sevEl) sevEl.addEventListener(\'change\', function() { fetchRequests(1); });
    if (actEl) actEl.addEventListener(\'change\', function() { fetchRequests(1); });
    if (sinceEl) sinceEl.addEventListener(\'change\', function() { fetchRequests(1); });

    var refreshBtn = document.getElementById(\'gs-req-refresh-btn\');
    var clearBtn = document.getElementById(\'gs-req-clear-btn\');
    var prevBtn = document.getElementById(\'gs-req-prev\');
    var nextBtn = document.getElementById(\'gs-req-next\');
    if (refreshBtn) refreshBtn.addEventListener(\'click\', function() { fetchRequests(currentPage); });
    if (clearBtn) clearBtn.addEventListener(\'click\', function() {
        if (!confirm(\'Clear the entire requests log?\')) return;
        doIpAction(\'clear_logs\', {});
    });
    if (prevBtn) prevBtn.addEventListener(\'click\', function() { if (currentPage > 1) fetchRequests(currentPage - 1); });
    if (nextBtn) nextBtn.addEventListener(\'click\', function() { fetchRequests(currentPage + 1); });

    var addIpBtn = document.getElementById(\'gs-ip-add-btn\');
    if (addIpBtn) {
        addIpBtn.addEventListener(\'click\', function() {
            var ipInput = document.getElementById(\'gs-ip-input\');
            var listSel = document.getElementById(\'gs-ip-list\');
            var noteInput = document.getElementById(\'gs-ip-note\');
            var ipVal = ipInput ? ipInput.value.trim() : \'\';
            var listVal = listSel ? listSel.value : \'blocklist\';
            if (!ipVal) return;
            doIpAction(listVal === \'allowlist\' ? \'allow\' : \'block\', {
                ip: ipVal,
                note: noteInput ? noteInput.value.trim() : \'\'
            });
            if (ipInput) ipInput.value = \'\';
            if (noteInput) noteInput.value = \'\';
        });
    }

    document.addEventListener(\'click\', function(e) {
        var t = e.target;
        if (!t || !t.closest) return;
        var qb = t.closest(\'.gs-req-quick-block\');
        if (qb) {
            doIpAction(\'block\', { ip: qb.getAttribute(\'data-ip\') || \'\', note: \'Admin quick block\' });
            return;
        }
        var qa = t.closest(\'.gs-req-quick-allow\');
        if (qa) {
            doIpAction(\'allow\', { ip: qa.getAttribute(\'data-ip\') || \'\', note: \'Admin quick allow\' });
            return;
        }
        var ub = t.closest(\'.gs-ip-unban-btn\');
        if (ub) {
            doIpAction(\'unban\', { ip: ub.getAttribute(\'data-ip\') || \'\' });
            return;
        }
        var rm = t.closest(\'.gs-ip-remove-btn\');
        if (rm) {
            doIpAction(\'remove_rule\', {
                ip: rm.getAttribute(\'data-ip\') || \'\',
                list: rm.getAttribute(\'data-list\') || \'blocklist\'
            });
        }
    });
});
', ['{$ajax_url}' => (string) $ajax_url, '{$js_nonce}' => (string) $js_nonce, '{$per_page}' => (string) $per_page]);

        UiHelpers::print_inline_script($js);
    }
}
