<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Admin screen and AJAX endpoint.
 */
class SSInfo_Admin {

    const SLUG = 'server-security-info';

    public static function init() {
        add_action('admin_menu', array(__CLASS__, 'menu'));
        add_action('admin_enqueue_scripts', array(__CLASS__, 'assets'));
        add_action('wp_ajax_ssinfo', array(__CLASS__, 'ajax'));
        add_filter('plugin_action_links_' . plugin_basename(SSINFO_FILE), array(__CLASS__, 'action_links'));
    }

    public static function action_links($links) {
        array_unshift($links, '<a href="' . esc_url(admin_url('admin.php?page=' . self::SLUG)) . '">' . esc_html(SSInfo_Helpers::t('Open dashboard')) . '</a>');
        return $links;
    }

    public static function menu() {
        add_menu_page(
            'Server & Security Info',
            'Server & Security',
            'manage_options',
            self::SLUG,
            array(__CLASS__, 'render'),
            'dashicons-shield-alt',
            80
        );
    }

    /* ------------------------------------------------------------------
     * Assets
     * ---------------------------------------------------------------- */

    private static function public_settings() {
        $s = SSInfo_Helpers::settings();
        foreach (self::private_keys() as $k) {
            unset($s[$k]);
        }
        return $s;
    }

    private static function private_keys() {
        $keys = array('alert_email', 'alert_telegram_token', 'alert_telegram_chat', 'alert_webhook');
        $keys = array_merge($keys, array('wpscan_token', 'report_emails', 'report_brand', 'report_client', 'report_footer', 'report_logo', 'monitor_urls', 'maintenance_msg', 'maintenance_ips'));
        return $keys;
    }

    private static function js_i18n() {
        $keys = array(
            'never' => 'Never', 'just_now' => 'just now', 'min_ago' => 'min ago', 'hr_ago' => 'hr ago', 'day_ago' => 'day(s) ago',
            'error' => 'Something went wrong.', 'score' => 'Score', 'last_scan' => 'Last scan',
            'st_good' => 'Good', 'st_warn' => 'Warning', 'st_bad' => 'Problem', 'st_unknown' => 'Could not check', 'st_info' => 'Info',
            'no_scan' => 'No scan yet. Press "Scan now".', 'no_issues' => 'No open problems. Nice work!', 'view' => 'View',
            'nothing_here' => 'Nothing to show for this filter.', 'ignored' => 'Accepted risk', 'why' => 'Why it matters', 'how' => 'How to fix',
            'fix_now' => 'Fix now', 'open_hardening' => 'Open Hardening', 'unignore' => 'Stop ignoring', 'ignore' => 'Accept risk',
            'confirm_fix' => 'Turn this protection on now? You can turn it off again in the Hardening tab.', 'working' => 'Working...',
            'saved' => 'Saved.', 'scan_done' => 'Scan finished.', 'scanning' => 'Scanning',
            'offline' => 'OFFLINE', 'online' => 'ONLINE', 'no_data' => 'No data yet',
            'cron_off' => 'WP-Cron is disabled on this site. The background monitor only works if a real server cron calls wp-cron.php.',
            'cron_overdue' => 'WP-Cron looks overdue. Background checks run only when your site gets visits or a real server cron calls wp-cron.php.',
            'no_incidents' => 'No downtime recorded.', 'minutes' => 'min', 'no_events' => 'No security events recorded.', 'lockout' => 'Login lockout',
            'no_channels' => 'No alert channel is configured.', 'pick_item' => 'Select at least one item.',
            'confirm_cleanup' => 'Delete the selected items permanently? This cannot be undone. Make a backup first.', 'cleaned' => 'Rows removed',
            'none' => 'None', 'checked_at' => 'Checked', 'modified_files' => 'Modified core files', 'missing_files' => 'Missing core files',
            'unknown_files' => 'Unknown files in wp-admin / wp-includes / root', 'core_clean' => 'WordPress core files match the official checksums.',
            'partial' => 'partial scan', 'flagged_files' => 'Files with suspicious code', 'recent_files' => 'Recently modified PHP files', 'days' => 'days',
            'email_sent' => 'Test email sent. Check your inbox (and spam).', 'email_failed' => 'The email could not be sent', 'copied' => 'Copied to clipboard.',
            'kpi_uptime' => 'Uptime (24h)', 'kpi_resp' => 'Average response (24h)', 'kpi_problems' => 'Problems', 'kpi_warnings' => 'Warnings',
            'kpi_updates' => 'Pending updates', 'kpi_disk' => 'Free disk space', 'kpi_db' => 'Database', 'kpi_php' => 'PHP version',
            'checks_word' => 'checks', 'open_issues' => 'open issues', 'to_review' => 'to review', 'core_w' => 'Core', 'plugins_w' => 'Plugins',
            'themes_w' => 'Themes', 'tables_w' => 'tables', 'free_w' => 'free', 'all_good' => 'all clear', 'unknown_w' => 'unknown',
            'score_good' => 'Healthy', 'score_warn' => 'Needs attention', 'score_bad' => 'At risk', 'score_none' => 'Not scanned yet',
            'no_history' => 'The trend appears after a few scans.', 'down_w' => 'Down', 'activity_empty' => 'No activity recorded yet.',
            'log_empty' => 'No error log file was found.', 'confirm_logclear' => 'Empty the log file? This cannot be undone.',
            'log_cleared' => 'Log file emptied.', 'log_lines' => 'last lines', 'unblocked' => 'IP unblocked.', 'no_locks' => 'No IP address is blocked right now.',
            'search_ph' => 'Search checks...', 'by_group' => 'Issues by area', 'ms_unit' => 'ms', 'trend' => 'Score trend',
            'apply_safe_confirm' => 'Turn on all recommended low-risk protections now? You can turn each one off again in the Hardening tab.',
            'applied' => 'Protections turned on', 'nothing_to_apply' => 'All recommended protections are already on.',
            'confirm_baseline' => 'Save the current state of all code files as the clean baseline? Do this only when you trust that the site is clean.',
            'baseline_done' => 'Baseline saved', 'changes_clean' => 'No unexpected changes since the baseline.', 'added_files' => 'New code files',
            'mod_code' => 'Modified code files', 'deleted_files' => 'Deleted code files', 'updated_comp' => 'Updated or installed components (accepted automatically)',
            'new_comp' => 'New plugins / themes detected', 'files_word' => 'files', 'report_sent' => 'The report was emailed.',
            'import_ok' => 'Settings imported.', 'confirm_import' => 'Replace your current settings with the pasted ones? Passwords and tokens are never imported.',
            'no_urls' => 'No extra URLs are monitored. Add some below.', 'kw_missing' => 'text not found', 'export_ready' => 'Copy the text below and keep it safe.',
        );
        $out = array();
        foreach ($keys as $k => $v) {
            $out[$k] = SSInfo_Helpers::t($v);
        }
        return $out;
    }

    public static function assets($hook) {
        if ($hook !== 'toplevel_page_' . self::SLUG) {
            return;
        }
        wp_enqueue_style('ssinfo-style', SSINFO_URL . 'assets/ssi-style.css', array(), SSINFO_VERSION);
        wp_enqueue_script('ssinfo-script', SSINFO_URL . 'assets/ssi-script.js', array(), SSINFO_VERSION, true);
        $data = array(
            'ajax'     => admin_url('admin-ajax.php'),
            'nonce'    => wp_create_nonce('ssinfo_nonce'),
            'site'     => home_url(),
            'version'  => SSINFO_VERSION,
            'settings' => self::public_settings(),
            'data'     => SSInfo_Scanner::export(),
            'stats'    => SSInfo_Monitor::stats(),
            'kpi'      => self::kpi(),
            'history'  => SSInfo_Scanner::history(),
            'activity' => SSInfo_Activity::recent(6),
            'i18n'     => self::js_i18n(),
        );
        wp_add_inline_script('ssinfo-script', 'window.SSINFO = ' . wp_json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) . ';', 'before');
    }

    /* ------------------------------------------------------------------
     * AJAX
     * ---------------------------------------------------------------- */

    private static function fail($msg, $code = 400) {
        wp_send_json_error(array('message' => $msg), $code);
    }

    private static function post_text($key) {
        return isset($_POST[$key]) ? sanitize_text_field(wp_unslash($_POST[$key])) : '';
    }

    public static function ajax() {
        check_ajax_referer('ssinfo_nonce', 'nonce');
        if (!current_user_can('manage_options')) {
            self::fail('Permission denied', 403);
        }
        $op = isset($_POST['op']) ? sanitize_key(wp_unslash($_POST['op'])) : '';
        $h  = 'SSInfo_Helpers';

        switch ($op) {
            case 'scan_group':
                $g = sanitize_key(self::post_text('group'));
                if (!isset(SSInfo_Scanner::groups()[$g])) {
                    self::fail($h::t('Unknown option.'));
                }
                SSInfo_Scanner::run_group($g);
                wp_send_json_success(array('data' => SSInfo_Scanner::export()));
                break;

            case 'ignore':
                $id = sanitize_key(self::post_text('id'));
                SSInfo_Scanner::set_ignored($id, !empty($_POST['on']) && (int) $_POST['on'] === 1);
                wp_send_json_success(array('data' => SSInfo_Scanner::export()));
                break;

            case 'toggle':
                $key = sanitize_key(self::post_text('key'));
                $on  = !empty($_POST['value']) && (int) $_POST['value'] === 1;
                $res = SSInfo_Hardening::set($key, $on);
                if (is_wp_error($res)) {
                    self::fail($res->get_error_message());
                }
                SSInfo_Activity::log($on ? 'hardening_on' : 'hardening_off', array($key));
                wp_send_json_success(array('message' => $on ? $h::t('Protection turned on.') : $h::t('Protection turned off.')));
                break;

            case 'save_settings':
                $new = self::sanitize_settings($_POST);
                $was = (int) SSInfo_Helpers::get('maintenance_on');
                SSInfo_Helpers::save_settings($new);
                if (isset($new['maintenance_on']) && (int) $new['maintenance_on'] !== $was) {
                    SSInfo_Activity::log($new['maintenance_on'] ? 'maintenance_on' : 'maintenance_off');
                }
                SSInfo_Monitor::ensure_schedules();
                wp_send_json_success(array('settings' => self::public_settings_after_save()));
                break;

            case 'ping':
                SSInfo_Monitor::manual();
                wp_send_json_success(array('stats' => SSInfo_Monitor::stats()));
                break;

            case 'alert_test':
                $r = SSInfo_Monitor::alert($h::t('Test alert'), $h::t('This is a test alert from Server & Security Info.'));
                wp_send_json_success(array('result' => $r));
                break;

            case 'cleanup':
                $items = isset($_POST['items']) && is_array($_POST['items']) ? array_map('sanitize_key', wp_unslash($_POST['items'])) : array();
                $items = array_values(array_intersect($items, array_keys(SSInfo_Tools::cleanup_items())));
                if (!$items) {
                    self::fail($h::t('Select at least one item.'));
                }
                wp_send_json_success(SSInfo_Tools::cleanup_run($items));
                break;

            case 'integrity':
                $r = SSInfo_Tools::integrity_core();
                if (is_wp_error($r)) {
                    self::fail($r->get_error_message());
                }
                wp_send_json_success(array('result' => $r));
                break;

            case 'suspicious':
                wp_send_json_success(array('result' => SSInfo_Tools::suspicious_scan((int) self::post_text('days'))));
                break;

            case 'email_test':
                $to = sanitize_email(self::post_text('to'));
                if (!is_email($to)) {
                    $to = get_option('admin_email');
                }
                wp_send_json_success(SSInfo_Tools::email_test($to));
                break;

            case 'apply_safe':
                $done = SSInfo_Hardening::apply_safe();
                wp_send_json_success(array('done' => $done, 'settings' => self::public_settings_after_save()));
                break;

            case 'onboard_done':
                update_user_meta(get_current_user_id(), 'ssinfo_onboarded', 1);
                wp_send_json_success();
                break;

            case 'changes_baseline':
                $m = SSInfo_Changes::baseline();
                SSInfo_Activity::log('baseline_created', array($m['n']));
                wp_send_json_success(array('base' => $m));
                break;

            case 'changes_check':
                $r = SSInfo_Changes::check();
                if (is_wp_error($r)) {
                    self::fail($r->get_error_message());
                }
                wp_send_json_success(array('result' => $r));
                break;

            case 'report_send':
                if (!SSInfo_Report::send()) {
                    self::fail($h::t('The report email could not be sent.'));
                }
                wp_send_json_success();
                break;

            case 'settings_export':
                $s = SSInfo_Helpers::settings();
                foreach (array('alert_telegram_token', 'alert_webhook', 'wpscan_token', 'block_files', 'block_php_uploads', 'maintenance_on') as $k) {
                    unset($s[$k]);
                }
                wp_send_json_success(array('json' => wp_json_encode(array('plugin' => 'server-security-info', 'version' => SSINFO_VERSION, 'settings' => $s), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE)));
                break;

            case 'settings_import':
                $d = isset($_POST['json']) ? json_decode(wp_unslash($_POST['json']), true) : null;
                if (!is_array($d) || empty($d['settings']) || !is_array($d['settings'])) {
                    self::fail($h::t('This is not a valid settings file.'));
                }
                $in  = $d['settings'];
                $new = self::sanitize_settings($in);
                foreach (SSInfo_Hardening::items() as $k => $it) {
                    if ($it['type'] === 'php' && isset($in[$k])) {
                        $new[$k] = ((int) $in[$k] === 1) ? 1 : 0;
                    }
                }
                unset($new['alert_telegram_token'], $new['alert_webhook'], $new['wpscan_token'], $new['maintenance_on']);
                SSInfo_Helpers::save_settings($new);
                SSInfo_Monitor::ensure_schedules();
                SSInfo_Activity::log('settings_imported');
                wp_send_json_success(array('settings' => self::public_settings_after_save()));
                break;

            case 'logtail':
                wp_send_json_success(SSInfo_Tools::log_tail(100));
                break;

            case 'logclear':
                if (!SSInfo_Tools::log_clear()) {
                    self::fail($h::t('The log file could not be emptied.'));
                }
                wp_send_json_success();
                break;

            case 'unlock':
                $ip = self::post_text('ip');
                if ($ip !== '' && !filter_var($ip, FILTER_VALIDATE_IP)) {
                    self::fail($h::t('Unknown option.'));
                }
                wp_send_json_success(array('n' => SSInfo_Hardening::unlock($ip)));
                break;

            case 'lang':
                $l = self::post_text('lang') === 'bn' ? 'bn' : 'en';
                update_user_meta(get_current_user_id(), 'ssinfo_lang', $l);
                wp_send_json_success();
                break;

            case 'theme':
                $t = self::post_text('theme');
                update_user_meta(get_current_user_id(), 'ssinfo_theme', ($t === 'dark') ? 'dark' : 'light');
                wp_send_json_success();
                break;
        }
        self::fail('Unknown operation');
    }

    private static function public_settings_after_save() {
        // Settings are cached statically per request, so rebuild from the option.
        $saved = get_option(SSInfo_Helpers::OPT, array());
        $s     = wp_parse_args(is_array($saved) ? $saved : array(), SSInfo_Helpers::defaults());
        foreach (self::private_keys() as $k) {
            unset($s[$k]);
        }
        return $s;
    }

    private static function kpi() {
        $pct  = null;
        $free = null;
        if (SSInfo_Helpers::fn_ok('disk_total_space') && SSInfo_Helpers::fn_ok('disk_free_space')) {
            $tot = @disk_total_space(ABSPATH);
            $fr  = @disk_free_space(ABSPATH);
            if ($tot > 0 && $fr !== false) {
                $pct  = round($fr / $tot * 100, 1);
                $free = size_format($fr, 1);
            }
        }
        $uc = get_site_transient('update_core');
        $up = get_site_transient('update_plugins');
        $ut = get_site_transient('update_themes');
        $core = ($uc && !empty($uc->updates[0]->response) && $uc->updates[0]->response === 'upgrade') ? 1 : 0;
        $dbi  = SSInfo_Tools::db_info();
        return array(
            'disk_pct'  => $pct,
            'disk_free' => $free,
            'db_size'   => $dbi ? size_format($dbi['size'], 1) : null,
            'db_tables' => $dbi ? $dbi['tables'] : null,
            'upd_known' => (bool) ($uc && $up && $ut),
            'upd_core'  => $core,
            'upd_plug'  => ($up && !empty($up->response)) ? count((array) $up->response) : 0,
            'upd_theme' => ($ut && !empty($ut->response)) ? count((array) $ut->response) : 0,
            'php'       => PHP_VERSION,
            'wp'        => get_bloginfo('version'),
        );
    }

    private static function sanitize_settings($p) {
        $new = array();
        $int = function ($k, $min, $max, $def) use ($p) {
            if (!isset($p[$k])) {
                return null;
            }
            return max($min, min($max, (int) $p[$k] ?: $def));
        };
        $bools = array('monitor_enabled', 'weekly_report', 'admin_bar', 'alert_new_admin', 'domain_check');
        $bools = array_merge($bools, array('files_monitor', 'maintenance_on', 'white_label'));
        foreach ($bools as $k) {
            if (isset($p[$k])) {
                $new[$k] = ((int) $p[$k] === 1) ? 1 : 0;
            }
        }
        if (isset($p['monitor_interval'])) {
            $v = (int) $p['monitor_interval'];
            $new['monitor_interval'] = in_array($v, array(5, 15, 30, 60), true) ? $v : 15;
        }
        foreach (array('login_max' => array(2, 50, 5), 'login_window' => array(1, 1440, 15), 'login_lockout' => array(1, 10080, 15)) as $k => $r) {
            $v = $int($k, $r[0], $r[1], $r[2]);
            if ($v !== null) {
                $new[$k] = $v;
            }
        }
        if (isset($p['trusted_header'])) {
            $v = sanitize_text_field(wp_unslash($p['trusted_header']));
            $new['trusted_header'] = in_array($v, array('', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP'), true) ? $v : '';
        }
        if (isset($p['alert_email'])) {
            $mails = array_filter(array_map('sanitize_email', array_map('trim', explode(',', (string) wp_unslash($p['alert_email'])))));
            $new['alert_email'] = implode(', ', $mails);
        }
        if (isset($p['alert_telegram_token'])) {
            $v = trim(sanitize_text_field(wp_unslash($p['alert_telegram_token'])));
            $new['alert_telegram_token'] = preg_match('/^\d+:[A-Za-z0-9_-]+$/', $v) ? $v : '';
        }
        if (isset($p['alert_telegram_chat'])) {
            $v = trim(sanitize_text_field(wp_unslash($p['alert_telegram_chat'])));
            $new['alert_telegram_chat'] = preg_match('/^(-?\d+|@[A-Za-z0-9_]+)$/', $v) ? $v : '';
        }
        if (isset($p['monitor_urls'])) {
            $keep = array();
            foreach (SSInfo_Helpers::lines(wp_unslash($p['monitor_urls'])) as $l) {
                $parts = array_map('trim', explode('|', $l, 2));
                $u     = esc_url_raw($parts[0]);
                if (!wp_http_validate_url($u)) {
                    continue;
                }
                $kw     = isset($parts[1]) ? sanitize_text_field($parts[1]) : '';
                $keep[] = $kw !== '' ? $u . ' | ' . $kw : $u;
                if (count($keep) >= 5) {
                    break;
                }
            }
            $new['monitor_urls'] = implode("\n", $keep);
        }
        if (isset($p['wpscan_token'])) {
            $new['wpscan_token'] = substr(preg_replace('/[^A-Za-z0-9]/', '', (string) wp_unslash($p['wpscan_token'])), 0, 80);
        }
        foreach (array('report_brand', 'report_client', 'report_footer') as $k) {
            if (isset($p[$k])) {
                $new[$k] = substr(sanitize_text_field(wp_unslash($p[$k])), 0, 200);
            }
        }
        if (isset($p['report_logo'])) {
            $new['report_logo'] = esc_url_raw(trim((string) wp_unslash($p['report_logo'])), array('https'));
        }
        if (isset($p['report_color'])) {
    
        }
        if (isset($p['report_emails'])) {
            $mails = array_filter(array_map('sanitize_email', array_map('trim', explode(',', (string) wp_unslash($p['report_emails'])))));
            $new['report_emails'] = implode(', ', $mails);
        }
        if (isset($p['maintenance_msg'])) {
            $new['maintenance_msg'] = substr(sanitize_textarea_field(wp_unslash($p['maintenance_msg'])), 0, 300);
        }
        if (isset($p['maintenance_ips'])) {
            $ips = array();
            foreach (SSInfo_Helpers::lines(wp_unslash($p['maintenance_ips'])) as $ip) {
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    $ips[] = $ip;
                }
            }
            $new['maintenance_ips'] = implode("\n", $ips);
        }

        if (isset($p['alert_webhook'])) {
            $v = esc_url_raw(trim((string) wp_unslash($p['alert_webhook'])), array('https'));
            $new['alert_webhook'] = $v;
        }
        return $new;
    }

    /* ------------------------------------------------------------------
     * Rendering
     * ---------------------------------------------------------------- */

    private static function e($msgid) {
        echo esc_html(SSInfo_Helpers::t($msgid));
    }

    private static function field_row($label, $input_html) {
        echo '<label class="ssi-field"><span>' . esc_html(SSInfo_Helpers::t($label)) . '</span>' . $input_html . '</label>'; // phpcs:ignore WordPress.Security.EscapeOutput
    }

    private static function icon($name) {
        return '<span class="dashicons dashicons-' . esc_attr($name) . '" aria-hidden="true"></span>';
    }

    private static function card_title($icon, $msgid) {
        echo '<h2 class="ssi-h2">' . self::icon($icon) . '<span>' . esc_html(SSInfo_Helpers::t($msgid)) . '</span></h2>'; // phpcs:ignore WordPress.Security.EscapeOutput
    }

    private static function dev_links($class = '') {
        echo '<span class="ssi-devlinks ' . esc_attr($class) . '">'
            . '<a href="https://github.com/moursalin" target="_blank" rel="noopener noreferrer">' . self::icon('editor-code') . 'github.com/moursalin</a>'
            . '<a href="https://onexusdev.xyz" target="_blank" rel="noopener noreferrer">' . self::icon('admin-site-alt3') . 'onexusdev.xyz</a>'
            . '</span>'; // phpcs:ignore WordPress.Security.EscapeOutput
    }

    public static function render() {
        if (!current_user_can('manage_options')) {
            return;
        }
        $s     = SSInfo_Helpers::settings();
        $lang  = SSInfo_Helpers::lang();
        $theme = SSInfo_Helpers::theme();
        $t     = array('SSInfo_Helpers', 't');
        $host  = SSInfo_Helpers::host();
        ?>
        <div class="wrap ssi-outer">
        <h1 class="screen-reader-text">Server &amp; Security Info</h1>
        <div id="ssi-wrap" class="ssi-wrap" data-theme="<?php echo esc_attr($theme); ?>">

            <header class="ssi-hero">
                <div class="ssi-hero-main">
                    <div class="ssi-logo"><?php echo self::icon('shield-alt'); // phpcs:ignore WordPress.Security.EscapeOutput ?></div>
                    <div class="ssi-hero-text">
                        <div class="ssi-title">Server &amp; Security Info <span class="ssi-ver">v<?php echo esc_html(SSINFO_VERSION); ?></span></div>
                        <div class="ssi-hero-sub"><?php echo esc_html($host); ?> · <?php self::e('Security, performance and uptime in one place.'); ?></div>
                        <?php if (!SSInfo_Helpers::white_label()) : ?>
                        <div class="ssi-hero-dev"><?php self::e('Developed by'); ?> <b>OnexusDev X Moursalin</b> <?php self::dev_links('on-dark'); ?></div>
                        <?php endif; ?>
                    </div>
                </div>
                <div class="ssi-hero-actions">
                    <button type="button" class="ssi-btn ssi-btn-primary" id="ssi-scan-btn"><?php echo self::icon('update'); // phpcs:ignore WordPress.Security.EscapeOutput ?> <?php self::e('Scan now'); ?></button>
                    <div class="ssi-seg" role="group" aria-label="Language">
                        <button type="button" data-lang="en" class="<?php echo $lang === 'en' ? 'active' : ''; ?>">EN</button>
                        <button type="button" data-lang="bn" class="<?php echo $lang === 'bn' ? 'active' : ''; ?>">বাংলা</button>
                    </div>
                    <button type="button" class="ssi-btn ssi-btn-ghost" id="ssi-theme-btn" title="<?php echo esc_attr(SSInfo_Helpers::t('Light / Dark')); ?>"><?php echo self::icon('admin-appearance'); // phpcs:ignore WordPress.Security.EscapeOutput ?></button>
                    <button type="button" class="ssi-btn ssi-btn-ghost" id="ssi-export-btn" title="<?php echo esc_attr(SSInfo_Helpers::t('Export JSON')); ?>"><?php echo self::icon('download'); // phpcs:ignore WordPress.Security.EscapeOutput ?></button>
                    <button type="button" class="ssi-btn ssi-btn-ghost" id="ssi-print-btn" title="<?php echo esc_attr(SSInfo_Helpers::t('Print / PDF')); ?>"><?php echo self::icon('printer'); // phpcs:ignore WordPress.Security.EscapeOutput ?></button>
                </div>
                <div id="ssi-progress" class="ssi-progress"><div class="ssi-progress-track"><div id="ssi-progress-bar"></div></div><small id="ssi-progress-label"></small></div>
            </header>

            <nav class="ssi-nav" role="tablist">
                <?php
                $tabs = array(
                    'overview'  => array('dashboard', 'Overview'),
                    'security'  => array('shield-alt', 'Security'),
                    'server'    => array('cloud', 'Server'),
                    'hardening' => array('lock', 'Hardening'),
                    'monitor'   => array('chart-area', 'Monitor & alerts'),
                    'activity'  => array('list-view', 'Activity'),
                    'inventory' => array('admin-plugins', 'Inventory'),
                    'tools'     => array('admin-tools', 'Tools'),
                );
                foreach ($tabs as $k => $tb) {
                    echo '<button type="button" data-tab="' . esc_attr($k) . '">' . self::icon($tb[0]) . '<span>' . esc_html(SSInfo_Helpers::t($tb[1])) . '</span></button>'; // phpcs:ignore WordPress.Security.EscapeOutput
                }
                ?>
            </nav>

            <div id="ssi-toast" class="ssi-toast" role="status" aria-live="polite"></div>

            <!-- OVERVIEW -->
            <section class="ssi-tab" data-tab="overview">
                <div class="ssi-grid12">
                    <?php if (!get_user_meta(get_current_user_id(), 'ssinfo_onboarded', true)) : ?>
                    <div class="ssi-card c-12 ssi-onboard" id="ssi-onboard">
                        <div class="ssi-onboard-head">
                            <div><strong><?php self::e('Welcome! Get protected in 3 steps'); ?></strong><span><?php self::e('It takes about two minutes. Every protection can be turned off again.'); ?></span></div>
                            <button type="button" class="ssi-link" id="ssi-onboard-close"><?php self::e('Dismiss'); ?></button>
                        </div>
                        <div class="ssi-steps">
                            <div class="ssi-step"><b>1</b><div><strong><?php self::e('Run your first scan'); ?></strong><span><?php self::e('See your score and what needs attention.'); ?></span></div>
                                <button type="button" class="ssi-btn ssi-btn-small" id="ssi-onboard-scan"><?php self::e('Scan now'); ?></button></div>
                            <div class="ssi-step"><b>2</b><div><strong><?php self::e('Turn on recommended protections'); ?></strong><span><?php self::e('Low-risk switches that block common attacks.'); ?></span></div>
                                <button type="button" class="ssi-btn ssi-btn-small ssi-btn-primary ssi-apply-safe"><?php self::e('Turn on'); ?></button></div>
                            <div class="ssi-step"><b>3</b><div><strong><?php self::e('Set up alerts'); ?></strong><span><?php self::e('Get an email or Telegram message when the site goes down.'); ?></span></div>
                                <button type="button" class="ssi-btn ssi-btn-small" data-goto="monitor"><?php self::e('Open alerts'); ?></button></div>
                        </div>
                    </div>
                    <?php endif; ?>
                    <div class="ssi-card c-4 ssi-scorecard">
                        <?php self::card_title('awards', 'Security score'); ?>
                        <div id="ssi-score" class="ssi-score"></div>
                        <div id="ssi-score-label" class="ssi-score-label"></div>
                        <p class="ssi-note" id="ssi-last-scan"></p>
                        <div id="ssi-trend" class="ssi-trend"></div>
                    </div>

                    <div class="c-8"><div class="ssi-kpis" id="ssi-kpis"></div></div>

                    <div class="ssi-card c-8">
                        <?php self::card_title('chart-line', 'Response time'); ?>
                        <div id="ssi-chart" class="ssi-chart"></div>
                        <div id="ssi-strip" class="ssi-strip"></div>
                        <p class="ssi-note"><?php self::e('Checked from your server in the background, every few minutes.'); ?></p>
                    </div>

                    <div class="ssi-card c-4">
                        <?php self::card_title('chart-pie', 'Issues overview'); ?>
                        <div id="ssi-donut" class="ssi-donut"></div>
                        <div id="ssi-groupbars" class="ssi-groupbars"></div>
                    </div>

                    <div class="ssi-card c-8">
                        <?php self::card_title('warning', 'What to fix first'); ?>
                        <div id="ssi-top"></div>
                    </div>

                    <div class="ssi-card c-4">
                        <?php self::card_title('backup', 'Recent activity'); ?>
                        <div id="ssi-recent"></div>
                        <p><button type="button" class="ssi-link" data-goto="activity"><?php self::e('View all activity'); ?> →</button></p>
                    </div>

                    <?php if (!SSInfo_Helpers::white_label()) : ?>
                    <div class="ssi-card c-12 ssi-about">
                        <div class="ssi-about-badge"><?php echo self::icon('shield-alt'); // phpcs:ignore WordPress.Security.EscapeOutput ?></div>
                        <div class="ssi-about-text">
                            <strong>Server &amp; Security Info <span class="ssi-ver">v<?php echo esc_html(SSINFO_VERSION); ?></span></strong>
                            <span><?php self::e('Developed by'); ?> <b>OnexusDev X Moursalin</b></span>
                        </div>
                        <?php self::dev_links(); ?>
                    </div>
                    <?php endif; ?>
                </div>
            </section>

            <!-- SECURITY -->
            <section class="ssi-tab" data-tab="security">
                <div class="ssi-toolbar">
                    <div class="ssi-filter">
                        <button type="button" data-filter="all" class="active"><?php self::e('All'); ?></button>
                        <button type="button" data-filter="bad"><?php self::e('Problems'); ?></button>
                        <button type="button" data-filter="warn"><?php self::e('Warnings'); ?></button>
                        <button type="button" data-filter="good"><?php self::e('Good'); ?></button>
                        <button type="button" data-filter="unknown"><?php self::e('Unchecked'); ?></button>
                        <button type="button" data-filter="ignored"><?php self::e('Accepted risks'); ?></button>
                    </div>
                    <input type="search" id="ssi-search" class="ssi-search" placeholder="<?php echo esc_attr(SSInfo_Helpers::t('Search checks...')); ?>">
                </div>
                <p class="ssi-note"><?php self::e('Results are saved. A full scan also runs automatically once a day.'); ?></p>
                <div id="ssi-checks"></div>
            </section>

            <!-- SERVER -->
            <section class="ssi-tab" data-tab="server">
                <div class="ssi-grid ssi-grid-3">
                <?php foreach (SSInfo_Tools::server_info() as $sec) : ?>
                    <div class="ssi-card">
                        <h2 class="ssi-h2"><span><?php echo esc_html(call_user_func($t, $sec['title'])); ?></span></h2>
                        <ul class="ssi-kv">
                        <?php foreach ($sec['rows'] as $row) :
                            $label = (strpos($row[0], 'ext:') === 0)
                                ? sprintf(SSInfo_Helpers::t('Extension: %s'), substr($row[0], 4))
                                : SSInfo_Helpers::t($row[0]);
                            ?>
                            <li><span><?php echo esc_html($label); ?></span><b><?php echo esc_html($row[1]); ?></b></li>
                        <?php endforeach; ?>
                        </ul>
                    </div>
                <?php endforeach; ?>
                </div>
            </section>

            <!-- HARDENING -->
            <section class="ssi-tab" data-tab="hardening">
                <p class="ssi-lead"><?php self::e('Every switch can be turned off again. Features marked PHP work on any server and never edit your files.'); ?></p>
                <p><button type="button" class="ssi-btn ssi-btn-primary ssi-apply-safe"><?php echo self::icon('yes-alt'); // phpcs:ignore WordPress.Security.EscapeOutput ?> <?php self::e('Turn on all recommended protections'); ?></button></p>
                <div class="ssi-card">
                <?php
                $warns = array(
                    'disable_xmlrpc'    => 'Jetpack, the WordPress mobile app and some remote tools need XML-RPC. Disable it anyway?',
                    'hdr_hsts'          => 'HSTS makes browsers refuse plain HTTP for 6 months. Continue only if your whole site works over HTTPS.',
                    'block_php_uploads' => 'A few plugins keep PHP files in uploads and may stop working. A backup of .htaccess is taken. Continue?',
                    'block_files'       => 'This edits your .htaccess file (backup taken, automatic rollback if the site stops answering). Continue?',
                );
                foreach (SSInfo_Hardening::items() as $key => $it) :
                    $warn = isset($warns[$key]) ? SSInfo_Helpers::t($warns[$key]) : '';
                    ?>
                    <div class="ssi-toggle-row">
                        <label class="ssi-switch">
                            <input type="checkbox" data-toggle="<?php echo esc_attr($key); ?>" data-warn="<?php echo esc_attr($warn); ?>">
                            <span></span>
                        </label>
                        <div class="ssi-toggle-text">
                            <strong><?php echo esc_html(call_user_func($t, $it['title'])); ?></strong>
                            <span class="ssi-pill"><?php echo $it['type'] === 'htaccess' ? '.htaccess' : 'PHP'; ?></span>
                            <p><?php echo esc_html(call_user_func($t, $it['desc'])); ?></p>
                            <?php if ($it['type'] === 'htaccess') : ?>
                                <details><summary><?php self::e('Show the exact rules'); ?></summary>
                                <pre><?php echo esc_html(implode("\n", SSInfo_Hardening::htaccess_rules($key))); ?></pre></details>
                            <?php endif; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
                </div>

                <div class="ssi-grid">
                <div class="ssi-card" id="ssi-form-login">
                    <?php self::card_title('privacy', 'Failed-login limits'); ?>
                    <div class="ssi-form-grid">
                        <?php
                        self::field_row('Failed attempts before lockout', '<input type="number" min="2" max="50" data-setting="login_max" value="' . esc_attr($s['login_max']) . '">');
                        self::field_row('Count attempts within (minutes)', '<input type="number" min="1" max="1440" data-setting="login_window" value="' . esc_attr($s['login_window']) . '">');
                        self::field_row('Lockout length (minutes)', '<input type="number" min="1" max="10080" data-setting="login_lockout" value="' . esc_attr($s['login_lockout']) . '">');
                        $opts = array(
                            ''                      => 'Direct connection (default)',
                            'HTTP_CF_CONNECTING_IP' => 'Behind Cloudflare',
                            'HTTP_X_FORWARDED_FOR'  => 'Behind a proxy (X-Forwarded-For)',
                            'HTTP_X_REAL_IP'        => 'Behind a proxy (X-Real-IP)',
                        );
                        $sel = '<select data-setting="trusted_header">';
                        foreach ($opts as $v => $l) {
                            $sel .= '<option value="' . esc_attr($v) . '"' . selected($s['trusted_header'], $v, false) . '>' . esc_html(SSInfo_Helpers::t($l)) . '</option>';
                        }
                        $sel .= '</select>';
                        self::field_row('Visitor IP source', $sel);
                        ?>
                    </div>
                    <p class="ssi-note"><?php self::e('Only choose a proxy option if your site really is behind it, otherwise visitors could fake their IP.'); ?></p>
                    <button type="button" class="ssi-btn ssi-btn-primary" data-save="ssi-form-login"><?php self::e('Save'); ?></button>
                </div>

                <div class="ssi-card">
                    <?php self::card_title('dismiss', 'Blocked IP addresses'); ?>
                    <div id="ssi-locks">
                    <?php $locks = SSInfo_Hardening::active_locks();
                    if (!$locks) : ?>
                        <p class="ssi-empty"><?php self::e('No IP address is blocked right now.'); ?></p>
                    <?php else : foreach ($locks as $ip => $until) : ?>
                        <div class="ssi-row ssi-lockrow">
                            <span><code><?php echo esc_html($ip); ?></code> · <?php echo esc_html(sprintf(SSInfo_Helpers::t('in %s'), human_time_diff(time(), $until))); ?></span>
                            <button type="button" class="ssi-btn ssi-btn-small" data-unlock="<?php echo esc_attr($ip); ?>"><?php self::e('Unblock'); ?></button>
                        </div>
                    <?php endforeach; ?>
                        <p><button type="button" class="ssi-btn ssi-btn-small" data-unlock=""><?php self::e('Unblock all'); ?></button></p>
                    <?php endif; ?>
                    </div>
                </div>
                </div>

                <div class="ssi-grid">
                    <div class="ssi-card">
                        <?php self::card_title('media-code', 'wp-config.php snippet'); ?>
                        <p class="ssi-note"><?php self::e('This plugin never edits wp-config.php. Copy these lines yourself if you want them.'); ?></p>
                        <textarea id="ssi-wpconfig" class="ssi-code" readonly rows="6"><?php echo esc_textarea(SSInfo_Hardening::wpconfig_snippet()); ?></textarea>
                        <button type="button" class="ssi-btn ssi-btn-small" data-copy="ssi-wpconfig"><?php self::e('Copy'); ?></button>
                    </div>
                    <?php if (SSInfo_Helpers::server_type() === 'nginx') : ?>
                    <div class="ssi-card">
                        <?php self::card_title('media-code', 'Nginx rules'); ?>
                        <p class="ssi-note"><?php self::e('Your server runs Nginx, which ignores .htaccess. Add these rules to your server block.'); ?></p>
                        <textarea id="ssi-nginx" class="ssi-code" readonly rows="8"><?php echo esc_textarea(SSInfo_Hardening::nginx_snippet()); ?></textarea>
                        <button type="button" class="ssi-btn ssi-btn-small" data-copy="ssi-nginx"><?php self::e('Copy'); ?></button>
                    </div>
                    <?php endif; ?>
                </div>
            </section>

            <!-- MONITOR -->
            <section class="ssi-tab" data-tab="monitor">
                <div class="ssi-grid12">
                    <div class="ssi-card c-12">
                        <?php self::card_title('performance', 'Site status'); ?>
                        <div class="ssi-mon-head">
                            <span id="ssi-led" class="ssi-led idle"></span>
                            <strong id="ssi-mon-status" class="ssi-mon-big">-</strong>
                            <button type="button" class="ssi-btn ssi-btn-small" id="ssi-ping-btn"><?php self::e('Check now'); ?></button>
                            <label class="ssi-inline"><input type="checkbox" id="ssi-auto"> <?php self::e('Refresh every 30 s while this tab is open'); ?></label>
                        </div>
                        <div id="ssi-mon-warn" class="ssi-callout" style="display:none"></div>
                        <ul class="ssi-kv ssi-kv-cols">
                            <li><span><?php self::e('HTTP code'); ?></span><b id="ssi-mon-code">-</b></li>
                            <li><span><?php self::e('Response time'); ?></span><b id="ssi-mon-ms">-</b></li>
                            <li><span><?php self::e('Uptime (24h)'); ?></span><b id="ssi-mon-up">-</b></li>
                            <li><span><?php self::e('Average response (24h)'); ?></span><b id="ssi-mon-avg">-</b></li>
                            <li><span><?php self::e('Last check'); ?></span><b id="ssi-mon-time">-</b></li>
                            <li><span><?php self::e('Next background check'); ?></span><b id="ssi-mon-next">-</b></li>
                        </ul>
                        <div id="ssi-chart2" class="ssi-chart"></div>
                        <div id="ssi-strip2" class="ssi-strip"></div>
                        <p class="ssi-note"><?php self::e('The site counts as up when it answers with a code below 500. Two failed checks in a row trigger an alert.'); ?></p>
                    </div>

                    <div class="ssi-card c-12" id="ssi-form-urls">
                        <?php self::card_title('admin-links', 'Extra URLs and keyword checks'); ?>
                        <p class="ssi-note"><?php self::e('Watch up to 5 more addresses (checkout, login, API). One per line. Add " | text" to also require that text on the page, for example: https://example.com/shop | Add to cart'); ?></p>
                        <textarea class="ssi-code" rows="4" data-setting="monitor_urls" placeholder="https://example.com/checkout | Place order"><?php echo esc_textarea($s['monitor_urls']); ?></textarea>
                        <div id="ssi-urls"></div>
                        <p><button type="button" class="ssi-btn ssi-btn-primary" data-save="ssi-form-urls"><?php self::e('Save'); ?></button></p>
                    </div>

                    <div class="ssi-card c-6" id="ssi-form-monitor">
                        <?php self::card_title('clock', 'Background monitor'); ?>
                        <label class="ssi-inline"><input type="checkbox" data-setting="monitor_enabled" <?php checked($s['monitor_enabled'], 1); ?>> <?php self::e('Enable background checks'); ?></label>
                        <?php
                        $iv = '<select data-setting="monitor_interval">';
                        foreach (array(5, 15, 30, 60) as $m) {
                            $iv .= '<option value="' . $m . '"' . selected((int) $s['monitor_interval'], $m, false) . '>' . esc_html(sprintf(SSInfo_Helpers::t('Every %d minutes'), $m)) . '</option>';
                        }
                        $iv .= '</select>';
                        self::field_row('Check interval', $iv);
                        ?>
                        <label class="ssi-inline"><input type="checkbox" data-setting="weekly_report" <?php checked($s['weekly_report'], 1); ?>> <?php self::e('Email a weekly security report'); ?></label>
                        <label class="ssi-inline"><input type="checkbox" data-setting="admin_bar" <?php checked($s['admin_bar'], 1); ?>> <?php self::e('Show the score in the admin bar'); ?></label>
                        <p><button type="button" class="ssi-btn ssi-btn-primary" data-save="ssi-form-monitor"><?php self::e('Save monitor settings'); ?></button></p>
                    </div>

                    <div class="ssi-card c-6" id="ssi-form-alerts">
                        <?php self::card_title('megaphone', 'Alert channels'); ?>
                        <?php
                        self::field_row('Email address(es), comma separated', '<input type="text" data-setting="alert_email" placeholder="' . esc_attr(get_option('admin_email')) . '" value="' . esc_attr($s['alert_email']) . '">');
                        self::field_row('Telegram bot token', '<input type="password" autocomplete="off" data-setting="alert_telegram_token" value="' . esc_attr($s['alert_telegram_token']) . '">');
                        self::field_row('Telegram chat ID', '<input type="text" data-setting="alert_telegram_chat" value="' . esc_attr($s['alert_telegram_chat']) . '">');
                        self::field_row('Webhook URL (Discord / Slack / custom, https only)', '<input type="url" data-setting="alert_webhook" value="' . esc_attr($s['alert_webhook']) . '">');
                        ?>
                        <label class="ssi-inline"><input type="checkbox" data-setting="alert_new_admin" <?php checked($s['alert_new_admin'], 1); ?>> <?php self::e('Alert me instantly when someone becomes an administrator'); ?></label>
                        <p class="ssi-note"><?php self::e('The Telegram token is stored in your database. Use a bot made only for alerts.'); ?></p>
                        <p>
                            <button type="button" class="ssi-btn ssi-btn-primary" data-save="ssi-form-alerts"><?php self::e('Save alert channels'); ?></button>
                            <button type="button" class="ssi-btn" id="ssi-alert-test"><?php self::e('Send test alert'); ?></button>
                        </p>
                    </div>

                    <div class="ssi-card c-6"><?php self::card_title('flag', 'Downtime history'); ?><div id="ssi-incidents"></div></div>
                    <div class="ssi-card c-6"><?php self::card_title('privacy', 'Security events'); ?><div id="ssi-events"></div></div>
                </div>
            </section>

            <!-- ACTIVITY -->
            <section class="ssi-tab" data-tab="activity">
                <div class="ssi-card">
                    <?php self::card_title('list-view', 'Activity log'); ?>
                    <p class="ssi-note"><?php self::e('Changes that matter for security: plugins, themes, users, administrator logins, lockouts and protection switches.'); ?></p>
                    <?php $acts = SSInfo_Activity::recent(100);
                    if (!$acts) : ?>
                        <p class="ssi-empty"><?php self::e('No activity recorded yet.'); ?></p>
                    <?php else : ?>
                    <div class="ssi-table-wrap"><table class="ssi-table">
                        <thead><tr><th><?php self::e('When'); ?></th><th><?php self::e('Event'); ?></th><th><?php self::e('By'); ?></th><th>IP</th></tr></thead>
                        <tbody>
                        <?php foreach ($acts as $a) : ?>
                            <tr>
                                <td title="<?php echo esc_attr(wp_date('Y-m-d H:i:s', $a['t'])); ?>"><?php echo esc_html(SSInfo_Helpers::ago($a['t'])); ?></td>
                                <td><span class="ssi-tone ssi-tone-<?php echo esc_attr($a['tone']); ?>"></span><?php echo esc_html($a['text']); ?></td>
                                <td><?php echo esc_html($a['user'] !== '' ? $a['user'] : '-'); ?></td>
                                <td><code><?php echo esc_html($a['ip']); ?></code></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody></table></div>
                    <?php endif; ?>
                </div>
            </section>

            <!-- INVENTORY -->
            <section class="ssi-tab" data-tab="inventory">
                <div class="ssi-toolbar">
                    <input type="search" id="ssi-inv-filter" class="ssi-search" placeholder="<?php echo esc_attr(SSInfo_Helpers::t('Filter plugins and themes...')); ?>">
                </div>
                <div class="ssi-grid12">
                    <div class="ssi-card c-8">
                        <?php self::card_title('admin-plugins', 'Plugins'); ?>
                        <div class="ssi-table-wrap"><table class="ssi-table ssi-filterable">
                            <thead><tr><th><?php self::e('Name'); ?></th><th><?php self::e('Version'); ?></th><th><?php self::e('Status'); ?></th><th><?php self::e('Update'); ?></th></tr></thead>
                            <tbody>
                            <?php foreach (SSInfo_Tools::inventory_plugins() as $p) : ?>
                                <tr>
                                    <td><strong><?php echo esc_html($p['name']); ?></strong><br><small><?php echo esc_html($p['author']); ?></small></td>
                                    <td><?php echo esc_html($p['version']); ?></td>
                                    <td><span class="ssi-tag <?php echo $p['active'] ? 'ssi-tag-good' : 'ssi-tag-mute'; ?>"><?php echo esc_html($p['active'] ? SSInfo_Helpers::t('Active') : SSInfo_Helpers::t('Inactive')); ?></span></td>
                                    <td><?php echo $p['new'] !== '' ? '<span class="ssi-tag ssi-tag-warn">' . esc_html($p['new']) . '</span>' : '<span class="ssi-muted">-</span>'; // phpcs:ignore WordPress.Security.EscapeOutput ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody></table></div>
                    </div>

                    <div class="ssi-card c-4">
                        <?php self::card_title('admin-appearance', 'Themes'); ?>
                        <div class="ssi-table-wrap"><table class="ssi-table ssi-filterable">
                            <thead><tr><th><?php self::e('Name'); ?></th><th><?php self::e('Status'); ?></th></tr></thead>
                            <tbody>
                            <?php
                            $tl = array('active' => 'Active', 'parent' => 'Parent', 'inactive' => 'Inactive');
                            foreach (SSInfo_Tools::inventory_themes() as $th) : ?>
                                <tr>
                                    <td><strong><?php echo esc_html($th['name']); ?></strong><br><small><?php echo esc_html($th['version']); ?><?php echo $th['new'] !== '' ? ' → ' . esc_html($th['new']) : ''; // phpcs:ignore WordPress.Security.EscapeOutput ?></small></td>
                                    <td><span class="ssi-tag <?php echo $th['status'] === 'inactive' ? 'ssi-tag-mute' : 'ssi-tag-good'; ?>"><?php echo esc_html(SSInfo_Helpers::t($tl[$th['status']])); ?></span></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody></table></div>
                    </div>

                    <div class="ssi-card c-6">
                        <?php self::card_title('database', 'Largest database tables'); ?>
                        <?php $tt = SSInfo_Tools::top_tables(10);
                        if (!$tt) : ?><p class="ssi-empty">N/A</p><?php else : $max = max(1, $tt[0]['size']); ?>
                        <div class="ssi-table-wrap"><table class="ssi-table">
                            <thead><tr><th><?php self::e('Table'); ?></th><th><?php self::e('Rows'); ?></th><th><?php self::e('Size'); ?></th></tr></thead>
                            <tbody>
                            <?php foreach ($tt as $r) : ?>
                                <tr>
                                    <td><code><?php echo esc_html($r['name']); ?></code><div class="ssi-minibar"><i style="width:<?php echo (int) round($r['size'] / $max * 100); ?>%"></i></div></td>
                                    <td><?php echo esc_html(number_format_i18n($r['rows'])); ?></td>
                                    <td><?php echo esc_html(size_format($r['size'], 1)); ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody></table></div>
                        <?php endif; ?>
                    </div>

                    <div class="ssi-card c-6">
                        <?php self::card_title('calendar-alt', 'Scheduled tasks (WP-Cron)'); ?>
                        <div class="ssi-table-wrap"><table class="ssi-table">
                            <thead><tr><th><?php self::e('Task'); ?></th><th><?php self::e('Runs'); ?></th><th><?php self::e('Repeats'); ?></th></tr></thead>
                            <tbody>
                            <?php foreach (SSInfo_Tools::cron_events(20) as $ev) :
                                $late = $ev['ts'] < time() - 300; ?>
                                <tr>
                                    <td><code><?php echo esc_html($ev['hook']); ?></code></td>
                                    <td><?php echo $late
                                        ? '<span class="ssi-tag ssi-tag-bad">' . esc_html(sprintf(SSInfo_Helpers::t('%s late'), human_time_diff($ev['ts'], time()))) . '</span>'
                                        : esc_html(sprintf(SSInfo_Helpers::t('in %s'), human_time_diff(time(), $ev['ts']))); // phpcs:ignore WordPress.Security.EscapeOutput ?></td>
                                    <td><?php echo esc_html($ev['schedule'] !== '' ? $ev['schedule'] : SSInfo_Helpers::t('Once')); ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody></table></div>
                    </div>
                </div>
            </section>

            <!-- TOOLS -->
            <section class="ssi-tab" data-tab="tools">
                <div class="ssi-grid12">
                    <div class="ssi-card c-6">
                        <?php self::card_title('trash', 'Safe cleanup'); ?>
                        <p class="ssi-note"><?php self::e('Deletes data permanently. Make a backup first. Nothing is deleted until you press the button and confirm.'); ?></p>
                        <?php
                        $counts = SSInfo_Tools::cleanup_counts();
                        foreach (SSInfo_Tools::cleanup_items() as $k => $label) : ?>
                            <label class="ssi-inline"><input type="checkbox" name="ssi-clean" value="<?php echo esc_attr($k); ?>">
                                <?php echo esc_html(SSInfo_Helpers::t($label)); ?> (<span id="ssi-cnt-<?php echo esc_attr($k); ?>"><?php echo (int) $counts[$k]; ?></span>)</label>
                        <?php endforeach; ?>
                        <p><button type="button" class="ssi-btn ssi-btn-primary" id="ssi-cleanup-btn"><?php self::e('Clean selected'); ?></button></p>
                    </div>

                    <div class="ssi-card c-6">
                        <?php self::card_title('email-alt', 'Email delivery test'); ?>
                        <p class="ssi-note"><?php self::e('Sends a real test email through WordPress so you can see if orders, forms and password resets can reach inboxes.'); ?></p>
                        <input type="email" id="ssi-email-to" value="<?php echo esc_attr(get_option('admin_email')); ?>">
                        <p><button type="button" class="ssi-btn" id="ssi-email-btn"><?php self::e('Send test email'); ?></button></p>
                    </div>

                    <div class="ssi-card c-12" id="ssi-form-changes">
                        <?php self::card_title('media-code', 'File change monitor'); ?>
                        <p class="ssi-note"><?php self::e('Takes a snapshot of all code files (WordPress core, plugins, themes). Later changes to code that was not updated through a normal plugin, theme or WordPress update are reported, which is how injected malware looks.'); ?></p>
                        <?php $ci = SSInfo_Changes::info(); ?>
                        <p class="ssi-note" id="ssi-ch-meta"><?php echo $ci['base']
                            ? esc_html(sprintf(SSInfo_Helpers::t('Baseline: %1$s ago, %2$s files.'), human_time_diff($ci['base']['t']), number_format_i18n($ci['base']['n'])))
                            : esc_html(SSInfo_Helpers::t('No baseline yet.')); ?></p>
                        <label class="ssi-inline"><input type="checkbox" data-setting="files_monitor" <?php checked($s['files_monitor'], 1); ?>> <?php self::e('Compare daily and alert me about unexpected changes'); ?></label>
                        <p>
                            <button type="button" class="ssi-btn ssi-btn-primary" id="ssi-ch-baseline"><?php self::e('Create / update baseline'); ?></button>
                            <button type="button" class="ssi-btn" id="ssi-ch-check"><?php self::e('Check now'); ?></button>
                            <button type="button" class="ssi-btn" data-save="ssi-form-changes"><?php self::e('Save'); ?></button>
                        </p>
                        <div id="ssi-ch-out"></div>
                    </div>

                    <div class="ssi-card c-6" id="ssi-form-report">
                        <?php self::card_title('media-document', 'Client report'); ?>
                        <p class="ssi-note"><?php self::e('A branded report you can print as PDF, download or email to a client. Add your own name, logo and colour.'); ?></p>
                        <?php
                        self::field_row('Your brand / company name', '<input type="text" data-setting="report_brand" value="' . esc_attr($s['report_brand']) . '">');
                        self::field_row('Prepared for (client name)', '<input type="text" data-setting="report_client" value="' . esc_attr($s['report_client']) . '">');
                        self::field_row('Logo URL (https)', '<input type="url" data-setting="report_logo" value="' . esc_attr($s['report_logo']) . '">');
                        self::field_row('Accent colour', '<input type="color" data-setting="report_color" value="' . esc_attr($s['report_color']) . '">');
                        self::field_row('Footer text', '<input type="text" data-setting="report_footer" value="' . esc_attr($s['report_footer']) . '">');
                        self::field_row('Send reports to (comma separated)', '<input type="text" data-setting="report_emails" placeholder="' . esc_attr(get_option('admin_email')) . '" value="' . esc_attr($s['report_emails']) . '">');
                        ?>
                        <label class="ssi-inline"><input type="checkbox" data-setting="white_label" <?php checked($s['white_label'], 1); ?>> <?php self::e('White label: hide the developer credits in the dashboard and in reports'); ?></label>
                        <p>
                            <button type="button" class="ssi-btn ssi-btn-primary" data-save="ssi-form-report"><?php self::e('Save'); ?></button>
                            <a class="ssi-btn" target="_blank" rel="noopener" href="<?php echo esc_url(SSInfo_Report::url()); ?>"><?php self::e('Open report'); ?></a>
                            <a class="ssi-btn" href="<?php echo esc_url(SSInfo_Report::url(true)); ?>"><?php self::e('Download'); ?></a>
                            <button type="button" class="ssi-btn" id="ssi-report-send"><?php self::e('Email now'); ?></button>
                        </p>
                        <p class="ssi-note"><?php self::e('The weekly email (Monitor tab) uses this report.'); ?></p>
                    </div>

                    <div class="ssi-card c-6" id="ssi-form-vuln">
                        <?php self::card_title('shield', 'Vulnerability database (WPScan)'); ?>
                        <p class="ssi-note"><?php self::e('Checks every plugin and theme against the WPScan vulnerability database. Needs a free API token from wpscan.com (about 25 lookups per day). Results are cached for 3 days and at most 10 new lookups run per scan.'); ?></p>
                        <?php self::field_row('WPScan API token', '<input type="password" autocomplete="off" data-setting="wpscan_token" value="' . esc_attr($s['wpscan_token']) . '">'); ?>
                        <p><button type="button" class="ssi-btn ssi-btn-primary" data-save="ssi-form-vuln"><?php self::e('Save'); ?></button>
                           <a href="https://wpscan.com/api" target="_blank" rel="noopener noreferrer"><?php self::e('Get a free token'); ?> →</a></p>
                        <p class="ssi-note"><?php self::e('Only plugin and theme names and versions are sent to WPScan.'); ?></p>
                    </div>

                    <div class="ssi-card c-6" id="ssi-form-maint">
                        <?php self::card_title('admin-generic', 'Maintenance mode'); ?>
                        <p class="ssi-note"><?php self::e('Visitors see a maintenance page (HTTP 503, search engines wait). Administrators and the IP addresses below still see the real site.'); ?></p>
                        <label class="ssi-inline"><input type="checkbox" data-setting="maintenance_on" <?php checked($s['maintenance_on'], 1); ?>> <?php self::e('Maintenance mode is on'); ?></label>
                        <label class="ssi-field"><span><?php self::e('Message for visitors'); ?></span><textarea class="ssi-code" rows="2" data-setting="maintenance_msg" placeholder="<?php echo esc_attr(SSInfo_Helpers::t('We are doing some scheduled maintenance. Please check back soon.')); ?>"><?php echo esc_textarea($s['maintenance_msg']); ?></textarea></label>
                        <label class="ssi-field"><span><?php echo esc_html(sprintf(SSInfo_Helpers::t('Allowed IP addresses, one per line (your IP: %s)'), SSInfo_Helpers::client_ip())); ?></span><textarea class="ssi-code" rows="2" data-setting="maintenance_ips"><?php echo esc_textarea($s['maintenance_ips']); ?></textarea></label>
                        <p><button type="button" class="ssi-btn ssi-btn-primary" data-save="ssi-form-maint"><?php self::e('Save'); ?></button></p>
                    </div>

                    <div class="ssi-card c-6">
                        <?php self::card_title('backup', 'Settings backup'); ?>
                        <p class="ssi-note"><?php self::e('Export your settings and import them on another site. Passwords, tokens and .htaccess switches are never included.'); ?></p>
                        <textarea id="ssi-set-json" class="ssi-code" rows="6" placeholder="{ }"></textarea>
                        <p><button type="button" class="ssi-btn" id="ssi-set-export"><?php self::e('Export'); ?></button>
                           <button type="button" class="ssi-btn" id="ssi-set-import"><?php self::e('Import'); ?></button></p>
                    </div>

                    <div class="ssi-card c-12">
                        <?php self::card_title('yes-alt', 'Core file integrity'); ?>
                        <p class="ssi-note"><?php self::e('Compares your WordPress core files with the official checksums from wordpress.org (an external request). Themes and plugins are not included.'); ?></p>
                        <button type="button" class="ssi-btn" id="ssi-integrity-btn"><?php self::e('Verify core files'); ?></button>
                        <div id="ssi-integrity-out"></div>
                    </div>

                    <div class="ssi-card c-12">
                        <?php self::card_title('search', 'Suspicious file scan'); ?>
                        <p class="ssi-note"><?php self::e('Lists recently changed PHP files and flags well-known malware patterns. This is a heuristic: a flagged file needs a human review, and a clean result is not a guarantee.'); ?></p>
                        <label class="ssi-inline"><?php self::e('Look back'); ?>
                            <select id="ssi-days"><option value="7">7</option><option value="14" selected>14</option><option value="30">30</option><option value="60">60</option></select> <?php self::e('days'); ?></label>
                        <button type="button" class="ssi-btn" id="ssi-suspicious-btn"><?php self::e('Scan files'); ?></button>
                        <div id="ssi-suspicious-out"></div>
                    </div>

                    <div class="ssi-card c-12">
                        <?php self::card_title('warning', 'Error log viewer'); ?>
                        <p class="ssi-note"><?php self::e('Shows the end of your PHP / WordPress error log. Read it, fix what it mentions, then empty it.'); ?></p>
                        <p>
                            <button type="button" class="ssi-btn" id="ssi-log-btn"><?php self::e('Load log'); ?></button>
                            <button type="button" class="ssi-btn" id="ssi-log-clear"><?php self::e('Empty log'); ?></button>
                            <span class="ssi-note" id="ssi-log-meta"></span>
                        </p>
                        <pre id="ssi-log-out" class="ssi-logbox"></pre>
                    </div>

                    <div class="ssi-card c-6" id="ssi-form-online">
                        <?php self::card_title('cloud', 'Optional online checks'); ?>
                        <p class="ssi-note"><?php self::e('Off by default. When on, the plugin contacts rdap.org (a public domain registration directory) and sends your domain name to read its expiry date. Nothing else is sent.'); ?></p>
                        <label class="ssi-inline"><input type="checkbox" data-setting="domain_check" <?php checked($s['domain_check'], 1); ?>> <?php self::e('Check when my domain registration expires'); ?></label>
                        <p><button type="button" class="ssi-btn ssi-btn-primary" data-save="ssi-form-online"><?php self::e('Save'); ?></button></p>
                    </div>


                    <div class="ssi-card c-12">
                        <?php self::card_title('clipboard', 'System information for support'); ?>
                        <p class="ssi-note"><?php self::e('Copy this and paste it into a support ticket for your host or a plugin author. It contains no passwords.'); ?></p>
                        <textarea id="ssi-sysinfo" class="ssi-code" readonly rows="10"><?php echo esc_textarea(SSInfo_Tools::system_info_text()); ?></textarea>
                        <button type="button" class="ssi-btn" data-copy="ssi-sysinfo"><?php self::e('Copy'); ?></button>
                    </div>
                </div>
            </section>

            <?php if (!SSInfo_Helpers::white_label()) : ?>
            <footer class="ssi-footer">
                <span>Server &amp; Security Info v<?php echo esc_html(SSINFO_VERSION); ?> · <?php self::e('Developed by'); ?> <b>OnexusDev X Moursalin</b></span>
                <?php self::dev_links(); ?>
            </footer>
            <?php endif; ?>
        </div>
        </div>
        <?php
    }
}
