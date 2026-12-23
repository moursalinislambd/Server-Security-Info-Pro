<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Branded, self-contained HTML report (open in browser, print / save as PDF, download, or email to a client).
 */
class SSInfo_Report {

    public static function init() {
        add_action('admin_post_ssinfo_report', array(__CLASS__, 'serve'));
    }

    public static function url($download = false) {
        $u = wp_nonce_url(admin_url('admin-post.php?action=ssinfo_report'), 'ssinfo_report');
        return $download ? $u . '&download=1' : $u;
    }

    public static function serve() {
        if (!current_user_can('manage_options')) {
            wp_die('Permission denied', '', array('response' => 403));
        }
        check_admin_referer('ssinfo_report');
        $html = self::html(false);
        if (!empty($_GET['download'])) {
            header('Content-Disposition: attachment; filename="security-report-' . gmdate('Y-m-d') . '.html"');
        }
        header('Content-Type: text/html; charset=utf-8');
        echo $html; // phpcs:ignore WordPress.Security.EscapeOutput -- every dynamic value is escaped inside html().
        exit;
    }

    public static function recipients() {
        $to = trim((string) SSInfo_Helpers::get('report_emails'));
        if ($to === '') {
            $to = trim((string) SSInfo_Helpers::get('alert_email'));
        }
        if ($to === '') {
            $to = (string) get_option('admin_email');
        }
        return array_values(array_filter(array_map('sanitize_email', array_map('trim', explode(',', $to)))));
    }

    public static function send() {
        $to = self::recipients();
        if (!$to) {
            return false;
        }
        $s     = SSInfo_Helpers::settings();
        $brand = $s['report_brand'] !== '' ? $s['report_brand'] : wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES);
        return (bool) wp_mail($to, '[' . $brand . '] ' . SSInfo_Helpers::t('Security & health report'), self::html(true), array('Content-Type: text/html; charset=UTF-8'));
    }

    private static function tone($status) {
        $m = array('good' => '#16a34a', 'warn' => '#d97706', 'bad' => '#dc2626', 'unknown' => '#64748b', 'info' => '#64748b');
        return isset($m[$status]) ? $m[$status] : '#64748b';
    }

    public static function html($email = false) {
        $t     = array('SSInfo_Helpers', 't');
        $s     = SSInfo_Helpers::settings();
        $brand = $s['report_brand'] !== '' ? $s['report_brand'] : get_bloginfo('name');
        $color = SSInfo_Helpers::hex_color($s['report_color']);
        $sum   = SSInfo_Scanner::summary();
        $score = $sum['score'];
        $lv    = SSInfo_Scanner::status_level($score);
        $exp   = SSInfo_Scanner::export();
        $mon   = SSInfo_Monitor::stats();
        $counts = isset($sum['counts']) ? $sum['counts'] : array();

        $bad  = array();
        $warn = array();
        $good = 0;
        $acc  = array();
        foreach ($exp['checks'] as $c) {
            if ($c['ignored']) {
                $acc[] = $c;
            } elseif ($c['status'] === 'bad') {
                $bad[] = $c;
            } elseif ($c['status'] === 'warn') {
                $warn[] = $c;
            } elseif ($c['status'] === 'good') {
                $good++;
            }
        }

        $e = 'esc_html';
        $h = '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . $e($brand) . ' - ' . $e(call_user_func($t, 'Security & health report')) . '</title>';
        $h .= '<style>body{margin:0;background:#f3f4f8;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#0f172a;line-height:1.5}.w{max-width:820px;margin:0 auto;padding:20px}'
            . '.hd{background:' . $color . ';color:#fff;border-radius:14px;padding:22px 24px}.hd img{max-height:44px;margin-bottom:8px;display:block}.hd h1{margin:0;font-size:22px}.hd p{margin:4px 0 0;opacity:.9}'
            . '.card{background:#fff;border-radius:14px;padding:18px 20px;margin-top:14px;border:1px solid #e2e8f0}.card h2{margin:0 0 10px;font-size:16px}'
            . '.score{display:flex;gap:18px;align-items:center;flex-wrap:wrap}.num{font-size:54px;font-weight:700;line-height:1}.lab{font-weight:600;padding:3px 12px;border-radius:20px;color:#fff;display:inline-block}'
            . '.kv{display:flex;flex-wrap:wrap;gap:10px}.kv div{flex:1 1 140px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:10px}.kv small{display:block;color:#64748b;text-transform:uppercase;font-size:11px;letter-spacing:.04em}.kv b{font-size:18px}'
            . '.it{border-left:4px solid #94a3b8;padding:8px 12px;margin:8px 0;background:#f8fafc;border-radius:0 8px 8px 0}.it b{display:block}.it span{color:#475569;font-size:13px;display:block}.it em{font-style:normal;font-size:13px}'
            . '.ft{text-align:center;color:#64748b;font-size:12px;margin:18px 0}.btn{background:' . $color . ';color:#fff;border:0;border-radius:8px;padding:8px 16px;cursor:pointer;font-size:14px}'
            . '@media print{body{background:#fff}.np{display:none}.card,.hd{break-inside:avoid}}</style></head><body><div class="w">';

        $h .= '<div class="hd">';
        if ($s['report_logo'] !== '') {
            $h .= '<img src="' . esc_url($s['report_logo']) . '" alt="">';
        }
        $h .= '<h1>' . $e(call_user_func($t, 'Security & health report')) . '</h1><p>' . $e($brand) . ' · ' . $e(home_url()) . '</p>';
        if ($s['report_client'] !== '') {
            $h .= '<p>' . $e(call_user_func($t, 'Prepared for')) . ': <b>' . $e($s['report_client']) . '</b></p>';
        }
        $h .= '<p>' . $e(wp_date('Y-m-d H:i')) . '</p></div>';
        if (!$email) {
            $h .= '<p class="np" style="text-align:right"><button class="btn" onclick="window.print()">' . $e(call_user_func($t, 'Print / PDF')) . '</button></p>';
        }

        $label = $lv === 'good' ? 'Healthy' : ($lv === 'warn' ? 'Needs attention' : ($lv === 'bad' ? 'At risk' : 'Not scanned yet'));
        $h .= '<div class="card"><h2>' . $e(call_user_func($t, 'Security score')) . '</h2><div class="score"><div class="num" style="color:' . $e(self::tone($lv)) . '">' . $e($score === null ? '?' : (int) $score) . '<small style="font-size:16px;color:#64748b"> / 100</small></div>'
            . '<div><span class="lab" style="background:' . $e(self::tone($lv)) . '">' . $e(call_user_func($t, $label)) . '</span><p style="margin:8px 0 0;color:#475569">'
            . $e(sprintf(call_user_func($t, '%1$s problem(s), %2$s warning(s). Last scan: %3$s.'), isset($counts['bad']) ? $counts['bad'] : 0, isset($counts['warn']) ? $counts['warn'] : 0, $sum['time'] ? SSInfo_Helpers::ago($sum['time']) : call_user_func($t, 'Never')))
            . '</p></div></div></div>';

        $disk = '-';
        if (SSInfo_Helpers::fn_ok('disk_total_space') && SSInfo_Helpers::fn_ok('disk_free_space')) {
            $tot = @disk_total_space(ABSPATH);
            $fr  = @disk_free_space(ABSPATH);
            if ($tot > 0 && $fr !== false) {
                $disk = round($fr / $tot * 100, 1) . '%';
            }
        }
        $h .= '<div class="card"><h2>' . $e(call_user_func($t, 'Site health at a glance')) . '</h2><div class="kv">'
            . '<div><small>' . $e(call_user_func($t, 'Uptime (24h)')) . '</small><b>' . $e($mon['up_pct'] === null ? '-' : $mon['up_pct'] . '%') . '</b></div>'
            . '<div><small>' . $e(call_user_func($t, 'Average response (24h)')) . '</small><b>' . $e($mon['avg_ms'] === null ? '-' : $mon['avg_ms'] . ' ms') . '</b></div>'
            . '<div><small>PHP</small><b>' . $e(PHP_VERSION) . '</b></div>'
            . '<div><small>WordPress</small><b>' . $e(get_bloginfo('version')) . '</b></div>'
            . '<div><small>' . $e(call_user_func($t, 'Free disk space')) . '</small><b>' . $e($disk) . '</b></div></div></div>';

        foreach (array(array('bad', $bad, 'Problems to fix'), array('warn', $warn, 'Warnings to review')) as $grp) {
            if (!$grp[1]) {
                continue;
            }
            $h .= '<div class="card"><h2>' . $e(call_user_func($t, $grp[2])) . ' (' . count($grp[1]) . ')</h2>';
            foreach ($grp[1] as $c) {
                $h .= '<div class="it" style="border-left-color:' . $e(self::tone($grp[0])) . '"><b>' . $e($c['title']) . '</b>';
                if ($c['detail'] !== '') {
                    $h .= '<span>' . $e($c['detail']) . '</span>';
                }
                if ($c['how'] !== '') {
                    $h .= '<em><b style="display:inline">' . $e(call_user_func($t, 'How to fix')) . ':</b> ' . $e($c['how']) . '</em>';
                }
                $h .= '</div>';
            }
            $h .= '</div>';
        }
        if (!$bad && !$warn) {
            $h .= '<div class="card"><p style="margin:0;color:#16a34a;font-weight:600">' . $e(call_user_func($t, 'No open problems.')) . '</p></div>';
        }
        $h .= '<div class="card"><h2>' . $e(call_user_func($t, 'Summary')) . '</h2><p style="margin:0">' . $e(sprintf(call_user_func($t, '%s checks passed.'), $good)) . '</p>';
        if ($acc) {
            $names = array();
            foreach ($acc as $c) {
                $names[] = $c['title'];
            }
            $h .= '<p style="margin:8px 0 0;color:#475569">' . $e(call_user_func($t, 'Accepted risks')) . ': ' . $e(implode(', ', $names)) . '</p>';
        }
        $h .= '</div>';

        $h .= '<div class="ft">';
        if ($s['report_footer'] !== '') {
            $h .= '<p>' . $e($s['report_footer']) . '</p>';
        }
        if (!SSInfo_Helpers::white_label()) {
            $h .= '<p>Server &amp; Security Info v' . $e(SSINFO_VERSION) . ' · OnexusDev X Moursalin · onexusdev.xyz</p>';
        }
        $h .= '</div></div></body></html>';
        return $h;
    }
}
