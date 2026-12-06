<?php declare(strict_types=1);

namespace Juslintek\Security\Admin;

use Juslintek\Security\ConfigAuditor;
use Juslintek\Security\ThreatIntel;

defined('ABSPATH') || exit;

/**
 * WordPress admin dashboard widget displaying security status and threat news.
 */
final class DashboardWidget {

    /**
     * Register the Juslintek Security widget on the WordPress dashboard.
     */
    public static function register(): void {
        if (!function_exists('current_user_can') || !current_user_can('manage_options')) {
            return;
        }
        if (!function_exists('wp_add_dashboard_widget')) {
            return;
        }

        wp_add_dashboard_widget(
            'juslintek_security_dashboard_widget',
            __('Juslintek Security — Status & Security News', 'juslintek-security'),
            [__CLASS__, 'render']
        );
    }

    /**
     * Render the dashboard widget body.
     */
    public static function render(): void {
        $audit  = ConfigAuditor::run();
        $news   = ThreatIntel::get_news_stream(null, 'all', 8);
        $counts = is_array($audit['counts'] ?? null) ? $audit['counts'] : [];

        $verdict  = (string) ($audit['verdict'] ?? 'action_required');
        $headline = (string) ($audit['headline'] ?? '');
        $good_cnt = (int) ($counts['good'] ?? 0);
        $warn_cnt = (int) ($counts['warn'] ?? 0);
        $fail_cnt = (int) ($counts['fail'] ?? 0);
        $needs    = is_array($audit['needs_improvement'] ?? null) ? $audit['needs_improvement'] : [];

        [$verdict_label, $verdict_cls] = self::verdict_meta($verdict);

        $wizard_url = function_exists('admin_url')
            ? admin_url('options-general.php?page=juslintek-security&tab=wizard')
            : 'options-general.php?page=juslintek-security&tab=wizard';
        $feeds_url  = function_exists('admin_url')
            ? admin_url('options-general.php?page=juslintek-security&tab=feeds')
            : 'options-general.php?page=juslintek-security&tab=feeds';

        self::render_styles();

        echo '<div id="gs-dashboard-widget">';

        // Top status pill row
        echo '<div class="gs-dw-top">';
        echo '<div class="gs-dw-status-row">';
        echo '<span class="gs-dw-badge ' . esc_attr($verdict_cls) . '">' . esc_html($verdict_label) . '</span>';
        echo '<span class="gs-dw-counts">' . esc_html(sprintf('Good: %d | Warn: %d | Fail: %d', $good_cnt, $warn_cnt, $fail_cnt)) . '</span>';
        echo '<a class="gs-dw-link" href="' . esc_url($wizard_url) . '">' . esc_html__('Open Wizard ->', 'juslintek-security') . '</a>';
        echo '</div>';
        if ('' !== $headline) {
            echo '<p class="gs-dw-headline">' . esc_html($headline) . '</p>';
        }
        echo '</div>';

        // Top 3 urgent improvement hints or green confirmation
        if ([] === $needs) {
            echo '<div class="gs-dw-ok-notice">';
            echo '<strong>' . esc_html__('Configuration meets security recommendations', 'juslintek-security') . '</strong>';
            echo '</div>';
        } else {
            echo '<div class="gs-dw-hints">';
            echo '<div class="gs-dw-section-title">' . esc_html__('Priority recommendations:', 'juslintek-security') . '</div>';
            foreach (array_slice($needs, 0, 3) as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $sev   = (string) ($item['severity'] ?? 'warn');
                $label = (string) ($item['label'] ?? '');
                $rec   = (string) ($item['recommendation'] ?? '');
                $b_cls = ('fail' === $sev) ? 'gs-dw-badge-danger' : 'gs-dw-badge-warn';
                $b_txt = ('fail' === $sev) ? 'FAIL' : 'WARN';

                echo '<div class="gs-dw-hint-item">';
                echo '<div class="gs-dw-hint-head">';
                echo '<span class="gs-dw-badge ' . esc_attr($b_cls) . '">' . esc_html($b_txt) . '</span> ';
                echo '<strong>' . esc_html($label) . '</strong>';
                echo '</div>';
                if ('' !== $rec) {
                    echo '<div class="gs-dw-hint-rec">' . esc_html($rec) . '</div>';
                }
                echo '</div>';
            }
            echo '</div>';
        }

        // News feed stream section
        echo '<div class="gs-dw-news-section">';
        echo '<div class="gs-dw-news-header">';
        echo '<span class="gs-dw-section-title">' . esc_html__('Security News & Advisories', 'juslintek-security') . '</span>';
        echo '<div class="gs-dw-filters">';
        $filters = [
            'all'                                                                                     => __('All', 'juslintek-security'),
            'wordpress' /* phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- Category slug. */ => 'WordPress',
            'php'                                                                                     => 'PHP',
            'incident'                                                                                => __('Incidents', 'juslintek-security'),
        ];
        foreach ($filters as $cat_slug => $cat_label) {
            $active_cls = ('all' === $cat_slug) ? ' is-active' : '';
            echo '<button type="button" class="gs-dw-filter' . esc_attr($active_cls) . '" data-category="' . esc_attr($cat_slug) . '">' . esc_html($cat_label) . '</button>';
        }
        echo '</div>';
        echo '</div>';

        if ([] === $news) {
            echo '<p class="gs-dw-empty">';
            echo esc_html__('The news feed is empty. Click "Refresh News" on the plugin ', 'juslintek-security');
            echo '<a href="' . esc_url($wizard_url) . '">' . esc_html__('Setup Wizard page', 'juslintek-security') . '</a>';
            echo esc_html__(' or the ', 'juslintek-security');
            echo '<a href="' . esc_url($feeds_url) . '">' . esc_html__('Signature Feeds tab', 'juslintek-security') . '</a>.';
            echo '</p>';
        } else {
            echo '<div class="gs-dw-news-list">';
            foreach ($news as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $cat      = strtolower(trim((string) ($item['category'] ?? 'incident')));
                $source   = (string) ($item['source'] ?? '');
                $severity = (string) ($item['severity'] ?? 'info');
                $title    = (string) ($item['title'] ?? '');
                $url      = trim((string) ($item['url'] ?? ''));
                $date     = (string) ($item['published_at'] ?? '');
                $summary  = (string) ($item['summary'] ?? '');
                $rec      = (string) ($item['recommendation'] ?? '');

                $sev_cls = self::severity_badge_class($severity);

                echo '<div class="gs-dw-news-item" data-category="' . esc_attr($cat) . '">';
                echo '<div class="gs-dw-news-meta">';
                if ('' !== $source) {
                    echo '<span class="gs-dw-badge gs-dw-badge-muted">' . esc_html($source) . '</span>';
                }
                echo '<span class="gs-dw-badge ' . esc_attr($sev_cls) . '">' . esc_html(strtoupper($severity)) . '</span>';
                if ('' !== $date) {
                    echo '<span class="gs-dw-news-date">' . esc_html($date) . '</span>';
                }
                echo '</div>';

                echo '<div class="gs-dw-news-title">';
                if ('' !== $url && str_starts_with(strtolower($url), 'https://')) {
                    echo '<a href="' . esc_url($url) . '" target="_blank" rel="noopener noreferrer"><strong>' . esc_html('' !== $title ? $title : $url) . '</strong></a>';
                } else {
                    echo '<strong>' . esc_html($title) . '</strong>';
                }
                echo '</div>';

                if ('' !== $summary) {
                    echo '<div class="gs-dw-news-summary">' . esc_html($summary) . '</div>';
                }
                if ('' !== $rec) {
                    echo '<div class="gs-dw-news-rec"><strong>' . esc_html__('Recommendation:', 'juslintek-security') . '</strong> ' . esc_html($rec) . '</div>';
                }
                echo '</div>';
            }
            echo '</div>';
            echo '<p id="gs-dw-news-empty-filter" class="gs-dw-empty" style="display:none;">' . esc_html__('No news items in this category.', 'juslintek-security') . '</p>';
        }

        echo '</div>';
        echo '</div>';

        self::render_js();
    }

    /**
     * Map verdict key to localized status label and CSS badge modifier.
     *
     * @return array{0:string,1:string}
     */
    private static function verdict_meta(string $verdict): array {
        return match ($verdict) {
            'secure'             => [__('SECURE — no action required', 'juslintek-security'), 'gs-dw-badge-ok'],
            'minor_improvements' => [__('RECOMMENDED IMPROVEMENTS', 'juslintek-security'), 'gs-dw-badge-warn'],
            default              => [__('ACTION REQUIRED', 'juslintek-security'), 'gs-dw-badge-danger'],
        };
    }

    /**
     * Map item severity to widget badge CSS class.
     */
    private static function severity_badge_class(string $severity): string {
        return match (strtolower(trim($severity))) {
            'critical', 'high', 'fail' => 'gs-dw-badge-danger',
            'medium', 'warn', 'warning' => 'gs-dw-badge-warn',
            'ok', 'good', 'pass'       => 'gs-dw-badge-ok',
            'info'                     => 'gs-dw-badge-info',
            default                    => 'gs-dw-badge-muted',
        };
    }

    /**
     * Enqueue scoped styles for the WordPress dashboard widget.
     */
    private static function render_styles(): void {
        UiHelpers::render_styles();
    }

    /**
     * Output DOM-only category filter script without raw HTML string injection.
     */
    private static function render_js(): void {
        $js = <<<'JS'
(function() {
    var root = document.getElementById('gs-dashboard-widget');
    if (!root) return;

    var buttons = root.querySelectorAll('.gs-dw-filter');
    var items = root.querySelectorAll('.gs-dw-news-item');
    var emptyNote = document.getElementById('gs-dw-news-empty-filter');

    buttons.forEach(function(btn) {
        btn.addEventListener('click', function() {
            var cat = btn.getAttribute('data-category') || 'all';
            buttons.forEach(function(b) {
                b.classList.toggle('is-active', b === btn);
            });

            var visible = 0;
            items.forEach(function(item) {
                var itemCat = item.getAttribute('data-category') || '';
                var show = (cat === 'all' || itemCat === cat);
                item.style.display = show ? '' : 'none';
                if (show) visible++;
            });

            if (emptyNote) {
                emptyNote.style.display = (items.length > 0 && visible === 0) ? '' : 'none';
            }
        });
    });
})();
JS;

        UiHelpers::print_inline_script($js);
    }
}
