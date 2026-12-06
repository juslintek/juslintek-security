<?php declare(strict_types=1);

namespace Juslintek\Security\Admin;

defined('ABSPATH') || exit;

/**
 * Shared UI helpers, scoped CSS enqueueing, non-overlapping code blocks, and safe JS copy delegation.
 */
final class UiHelpers {

    private static bool $copy_js_rendered = false;

    /**
     * Enqueue scoped CSS styles for all Juslintek Security admin screens.
     */
    public static function render_styles(): void {
        if (function_exists('wp_enqueue_style') && defined('JUSLINTEK_SECURITY_URL')) {
            wp_enqueue_style(
                'juslintek-security-admin',
                JUSLINTEK_SECURITY_URL . 'assets/admin.css',
                [],
                defined('JUSLINTEK_SECURITY_VERSION') ? JUSLINTEK_SECURITY_VERSION : '2.0.0'
            );
        }
    }

    /**
     * Print an inline script via WordPress core's CSP-aware helper.
     */
    public static function print_inline_script(string $js): void {
        if (function_exists('wp_print_inline_script_tag')) {
            wp_print_inline_script_tag($js);
            return;
        }
        if (function_exists('wp_add_inline_script') && function_exists('wp_register_script') && function_exists('wp_enqueue_script')) {
            $handle = 'juslintek-security-inline-' . substr(md5($js), 0, 12);
            wp_register_script($handle, false, [], defined('JUSLINTEK_SECURITY_VERSION') ? JUSLINTEK_SECURITY_VERSION : '2.0.0', true);
            wp_enqueue_script($handle);
            wp_add_inline_script($handle, $js);
        }
    }

    /**
     * Render a code block with a non-overlapping flex header bar and copy button.
     */
    public static function render_code_block(string $title, string $code, string $pre_id = ''): void {
        echo '<div class="gs-code-wrap">';
        echo '<div class="gs-code-head">';
        echo '<span>' . esc_html($title) . '</span>';
        echo '<button type="button" class="button button-small juslintek-copy-btn" data-copy="' . esc_attr($code) . '">' . esc_html__('Copy', 'juslintek-security') . '</button>';
        echo '</div>';
        echo '<pre class="gs-code-pre"' . ('' !== $pre_id ? ' id="' . esc_attr($pre_id) . '"' : '') . '>' . esc_html($code) . '</pre>';
        echo '</div>';
    }

    /**
     * Map status or severity level string to a badge CSS modifier class.
     */
    public static function badge_class(string $level): string {
        return match (strtolower(trim($level))) {
            'ok', 'pass', 'done', 'resolved', 'logged' => 'gs-badge-ok',
            'warn', 'warning', 'medium', 'acknowledged', 'unverifiable', 'manual_verify' => 'gs-badge-warn',
            'critical', 'high', 'fail', 'missing', 'action_needed', 'blocked' => 'gs-badge-danger',
            'info', 'monitor', 'open' => 'gs-badge-info',
            default => 'gs-badge-muted',
        };
    }

    /**
     * Render shared safe click delegation script for `.juslintek-copy-btn` buttons.
     */
    public static function render_copy_helper_js(): void {
        if (self::$copy_js_rendered) {
            return;
        }
        self::$copy_js_rendered = true;

        $copied_label = esc_js(__('Copied!', 'juslintek-security'));
        $copy_label   = esc_js(__('Copy', 'juslintek-security'));

        $js = strtr(
'(function() {
    if (window.__juslintekCopyBound) return;
    window.__juslintekCopyBound = true;

    function fallbackCopy(text) {
        var ta = document.createElement(\'textarea\');
        ta.value = text;
        ta.setAttribute(\'readonly\', \'\');
        ta.style.position = \'fixed\';
        ta.style.left = \'-9999px\';
        document.body.appendChild(ta);
        ta.select();
        try {
            document.execCommand(\'copy\');
        } catch (err) {
            // Ignore copy failure in restricted contexts.
        }
        document.body.removeChild(ta);
    }

    document.addEventListener(\'click\', function(e) {
        var btn = e.target && e.target.closest ? e.target.closest(\'.juslintek-copy-btn\') : null;
        if (!btn) return;

        var text = btn.getAttribute(\'data-copy\');
        if (!text) {
            var wrap = btn.closest(\'.gs-code-wrap\');
            var pre = wrap ? wrap.querySelector(\'.gs-code-pre, pre\') : null;
            text = pre ? pre.textContent : \'\';
        }
        if (!text) return;

        var markCopied = function() {
            var orig = btn.getAttribute(\'data-orig-label\') || btn.textContent;
            btn.setAttribute(\'data-orig-label\', orig);
            btn.textContent = \'{$copied_label}\';
            setTimeout(function() {
                btn.textContent = btn.getAttribute(\'data-orig-label\') || \'{$copy_label}\';
            }, 1500);
        };

        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(markCopied, function() {
                fallbackCopy(text);
                markCopied();
            });
        } else {
            fallbackCopy(text);
            markCopied();
        }
    });
})();
', ['{$copied_label}' => (string) $copied_label, '{$copy_label}' => (string) $copy_label]);

        self::print_inline_script($js);
    }
}
