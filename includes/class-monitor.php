<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Background uptime monitor (WP-Cron), alerts (email / Telegram / webhook),
 * daily scan and weekly report, resource trend.
 */
class SSInfo_Monitor {

    const LOG   = 'ssinfo_monitor_log';
    const STATE = 'ssinfo_monitor_state';
    const INC   = 'ssinfo_incidents';
    const TREND = 'ssinfo_trend';
    const URLS  = 'ssinfo_url_state';

    public static function init() {
        add_filter('cron_schedules', array(__CLASS__, 'schedules'));
        add_action('ssinfo_monitor_tick', array(__CLASS__, 'tick'));
        add_action('ssinfo_daily', array(__CLASS__, 'daily'));
        add_action('ssinfo_weekly', array(__CLASS__, 'weekly'));
        add_action('init', array(__CLASS__, 'ensure_schedules'), 20);
    }

    public static function schedules($s) {
        $s['ssinfo_5min']  = array('interval' => 300, 'display' => 'Every 5 minutes (Server & Security Info)');
        $s['ssinfo_15min'] = array('interval' => 900, 'display' => 'Every 15 minutes (Server & Security Info)');
        $s['ssinfo_30min'] = array('interval' => 1800, 'display' => 'Every 30 minutes (Server & Security Info)');
        return $s;
    }

    private static function schedule_name($min) {
        $min = (int) $min;
        if ($min <= 5) {
            return 'ssinfo_5min';
        }
        if ($min <= 15) {
            return 'ssinfo_15min';
        }
        if ($min <= 30) {
            return 'ssinfo_30min';
        }
        return 'hourly';
    }

    public static function ensure_schedules() {
        $s    = SSInfo_Helpers::settings();
        $want = !empty($s['monitor_enabled']) ? self::schedule_name($s['monitor_interval']) : '';
        $cur  = wp_get_schedule('ssinfo_monitor_tick');
        if ($want === '' && $cur) {
            wp_clear_scheduled_hook('ssinfo_monitor_tick');
        } elseif ($want !== '' && $cur !== $want) {
            wp_clear_scheduled_hook('ssinfo_monitor_tick');
            wp_schedule_event(time() + 60, $want, 'ssinfo_monitor_tick');
        }
        if (!wp_next_scheduled('ssinfo_daily')) {
            wp_schedule_event(time() + 600, 'daily', 'ssinfo_daily');
        }
        $has_weekly = wp_next_scheduled('ssinfo_weekly');
        if (!empty($s['weekly_report']) && !$has_weekly) {
            wp_schedule_event(time() + 3600, 'weekly', 'ssinfo_weekly');
        } elseif (empty($s['weekly_report']) && $has_weekly) {
            wp_clear_scheduled_hook('ssinfo_weekly');
        }
    }

    public static function activate() {
        add_option(SSInfo_Helpers::OPT, SSInfo_Helpers::defaults(), '', 'yes');
        self::ensure_schedules();
        SSInfo_Hardening::reapply_htaccess_blocks();
    }

    public static function deactivate() {
        wp_clear_scheduled_hook('ssinfo_monitor_tick');
        wp_clear_scheduled_hook('ssinfo_daily');
        wp_clear_scheduled_hook('ssinfo_weekly');
        SSInfo_Hardening::remove_htaccess_blocks();
    }

    /* ------------------------------------------------------------------
     * Probe & state machine
     * ---------------------------------------------------------------- */

    public static function probe() {
        $r  = SSInfo_Helpers::http_one(home_url('/'), array('type' => 'HEAD', 'timeout' => 10, 'follow' => true));
        $up = ($r['code'] > 0 && $r['code'] < 500);
        return array('t' => time(), 'c' => $r['code'], 'ms' => $r['ms'], 'up' => $up ? 1 : 0);
    }

    public static function tick() {
        if (!SSInfo_Helpers::get('monitor_enabled')) {
            return;
        }
        if (SSInfo_Helpers::get('maintenance_on')) {
            return;
        }
        $p = self::probe();
        SSInfo_Helpers::push_log(self::LOG, $p, 288);
        self::transition($p);
        self::check_urls();
    }

    /* ------------------------------------------------------------------
     * Extra URLs (checkout, API, landing pages) with optional keyword
     * ---------------------------------------------------------------- */

    public static function extra_urls() {
        $out = array();
        foreach (SSInfo_Helpers::lines(SSInfo_Helpers::get('monitor_urls')) as $l) {
            $parts = array_map('trim', explode('|', $l, 2));
            if (!wp_http_validate_url($parts[0])) {
                continue;
            }
            $out[] = array('url' => esc_url_raw($parts[0]), 'kw' => isset($parts[1]) ? $parts[1] : '');
            if (count($out) >= 5) {
                break;
            }
        }
        return $out;
    }

    public static function check_urls() {
        $items = self::extra_urls();
        $state = get_option(self::URLS, array());
        $state = is_array($state) ? $state : array();
        $keep  = array();
        foreach ($items as $it) {
            $key = md5($it['url']);
            $kw  = $it['kw'] !== '';
            $r   = SSInfo_Helpers::http_one($it['url'], array('type' => $kw ? 'GET' : 'HEAD', 'timeout' => 10, 'follow' => true, 'max_bytes' => $kw ? 300000 : 0));
            $kok = !$kw || stripos($r['body'], $it['kw']) !== false;
            $up  = ($r['code'] > 0 && $r['code'] < 500 && $kok);
            $st  = isset($state[$key]) ? $state[$key] : array('status' => 'up', 'fails' => 0, 'down_since' => 0);
            $now = time();
            if ($up) {
                if ($st['status'] === 'down') {
                    self::alert(SSInfo_Helpers::t('Monitored URL is back online'), $it['url']);
                }
                $st['status'] = 'up';
                $st['fails']  = 0;
            } else {
                $st['fails'] = (int) $st['fails'] + 1;
                if ($st['fails'] === 1) {
                    $st['down_since'] = $now;
                }
                if ($st['fails'] >= 2 && $st['status'] !== 'down') {
                    $st['status'] = 'down';
                    $why          = ($r['code'] > 0 && $r['code'] < 500 && !$kok)
                        ? sprintf(SSInfo_Helpers::t('The text "%s" was not found on the page.'), $it['kw'])
                        : sprintf(SSInfo_Helpers::t('HTTP code %s'), $r['code']);
                    self::alert(SSInfo_Helpers::t('Monitored URL is DOWN'), $it['url'] . "\n" . $why);
                }
            }
            $st['last']    = array('t' => $now, 'c' => $r['code'], 'ms' => $r['ms'], 'up' => $up ? 1 : 0, 'kw' => $kok ? 1 : 0);
            $keep[$key]    = $st;
        }
        update_option(self::URLS, $keep, false);
    }

    /** Manual probe from the dashboard. */
    public static function manual() {
        $p = self::probe();
        SSInfo_Helpers::push_log(self::LOG, $p, 288);
        if (SSInfo_Helpers::get('monitor_enabled')) {
            self::transition($p);
        }
        return $p;
    }

    private static function transition($p) {
        $st = get_option(self::STATE, array());
        $st = wp_parse_args(is_array($st) ? $st : array(), array('status' => 'up', 'fails' => 0, 'down_since' => 0));
        if ($p['up']) {
            if ($st['status'] === 'down') {
                $dur = max(0, $p['t'] - (int) $st['down_since']);
                SSInfo_Helpers::push_log(self::INC, array('start' => (int) $st['down_since'], 'end' => $p['t'], 'dur' => $dur), 30);
                self::alert(
                    SSInfo_Helpers::t('Site is back online'),
                    sprintf(SSInfo_Helpers::t('Your site responded again after about %s of downtime.'), human_time_diff((int) $st['down_since'], $p['t']))
                );
            }
            $st = array('status' => 'up', 'fails' => 0, 'down_since' => 0);
        } else {
            $st['fails'] = (int) $st['fails'] + 1;
            if ($st['fails'] === 1) {
                $st['down_since'] = $p['t'];
            }
            if ($st['fails'] >= 2 && $st['status'] !== 'down') {
                $st['status'] = 'down';
                self::alert(
                    SSInfo_Helpers::t('Site is DOWN'),
                    sprintf(SSInfo_Helpers::t('Your site did not respond correctly (HTTP code %s) on two checks in a row.'), $p['c'])
                );
            }
        }
        update_option(self::STATE, $st, false);
    }

    /* ------------------------------------------------------------------
     * Alerts
     * ---------------------------------------------------------------- */

    /** Returns array channel => true|string(error) for channels that are configured. */
    public static function alert($subject, $message) {
        $s      = SSInfo_Helpers::settings();
        $site   = wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES);
        $full   = '[' . $site . '] ' . $subject;
        $text   = $full . "\n" . $message . "\n" . home_url();
        $result = array();

        $to     = trim((string) $s['alert_email']) !== '' ? $s['alert_email'] : get_option('admin_email');
        $emails = array_filter(array_map('sanitize_email', array_map('trim', explode(',', (string) $to))));
        if ($emails) {
            $result['email'] = (bool) wp_mail($emails, $full, $message . "\n\n" . home_url());
        }
        if (!empty($s['alert_telegram_token']) && !empty($s['alert_telegram_chat'])) {
            $resp = wp_remote_post('https://api.telegram.org/bot' . $s['alert_telegram_token'] . '/sendMessage', array(
                'timeout' => 8,
                'body'    => array('chat_id' => $s['alert_telegram_chat'], 'text' => $text),
            ));
            if (is_wp_error($resp)) {
                $result['telegram'] = $resp->get_error_message();
            } else {
                $code = (int) wp_remote_retrieve_response_code($resp);
                $result['telegram'] = ($code === 200) ? true : 'HTTP ' . $code;
            }
        }
        if (!empty($s['alert_webhook'])) {
            $resp = wp_safe_remote_post($s['alert_webhook'], array(
                'timeout' => 8,
                'headers' => array('Content-Type' => 'application/json'),
                'body'    => wp_json_encode(array('content' => $text, 'text' => $text)),
            ));
            if (is_wp_error($resp)) {
                $result['webhook'] = $resp->get_error_message();
            } else {
                $code = (int) wp_remote_retrieve_response_code($resp);
                $result['webhook'] = ($code >= 200 && $code < 300) ? true : 'HTTP ' . $code;
            }
        }
        return $result;
    }

    /* ------------------------------------------------------------------
     * Daily & weekly
     * ---------------------------------------------------------------- */

    public static function daily() {
        $prev = get_option('ssinfo_prev_bad', array());
        $prev = is_array($prev) ? $prev : array();
        SSInfo_Scanner::run_all();
        $ign = SSInfo_Scanner::ignored();
        $bad = array();
        $ttl = array();
        foreach (SSInfo_Scanner::raw_checks() as $c) {
            if ($c['status'] === 'bad' && !in_array($c['id'], $ign, true)) {
                $bad[]           = $c['id'];
                $ttl[$c['id']]   = SSInfo_Helpers::fmt($c['title'], isset($c['title_args']) ? $c['title_args'] : array());
            }
        }
        $new = array_diff($bad, $prev);
        update_option('ssinfo_prev_bad', $bad, false);
        if ($new) {
            $lines = array();
            foreach ($new as $id) {
                $lines[] = '- ' . $ttl[$id];
            }
            self::alert(SSInfo_Helpers::t('New security problems found'), implode("\n", $lines) . "\n\n" . admin_url('admin.php?page=server-security-info'));
        }
        self::sample_trend();
        SSInfo_Changes::daily();
    }

    public static function weekly() {
        if (!SSInfo_Helpers::get('weekly_report')) {
            return;
        }
        SSInfo_Report::send();
    }

    private static function sample_trend() {
        $free = SSInfo_Helpers::fn_ok('disk_free_space') ? @disk_free_space(ABSPATH) : 0;
        $up   = get_option('ssinfo_uploads', array());
        SSInfo_Helpers::push_log(self::TREND, array(
            't'    => time(),
            'free' => $free ? (float) $free : 0,
            'db'   => (float) SSInfo_Tools::db_size(true),
            'up'   => isset($up['size']) ? (float) $up['size'] : 0,
        ), 120);
    }

    /** Days until the server disk is full at the recent rate, or null. */
    public static function disk_forecast() {
        $t = get_option(self::TREND, array());
        if (!is_array($t) || count($t) < 4) {
            return null;
        }
        $first = $t[0];
        $last  = end($t);
        $days  = ($last['t'] - $first['t']) / DAY_IN_SECONDS;
        if ($days < 2 || $first['free'] <= 0 || $last['free'] <= 0) {
            return null;
        }
        $used = $first['free'] - $last['free'];
        if ($used <= 0) {
            return null;
        }
        return (int) floor($last['free'] / ($used / $days));
    }

    /* ------------------------------------------------------------------
     * Stats for the UI
     * ---------------------------------------------------------------- */

    public static function stats() {
        $log = get_option(self::LOG, array());
        $log = is_array($log) ? $log : array();
        $now = time();
        $up  = 0;
        $tot = 0;
        $ms  = 0;
        foreach ($log as $p) {
            if ($p['t'] >= $now - DAY_IN_SECONDS) {
                $tot++;
                $up += (int) $p['up'];
                $ms += (int) $p['ms'];
            }
        }
        $series = array();
        foreach (array_slice($log, -60) as $p) {
            $series[] = array('t' => (int) $p['t'], 'ms' => (int) $p['ms'], 'up' => (int) $p['up'], 'c' => (int) $p['c']);
        }
        $state = get_option(self::STATE, array());
        $inc   = get_option(self::INC, array());
        $inc   = is_array($inc) ? array_reverse(array_slice($inc, -8)) : array();
        $ev    = get_option('ssinfo_events', array());
        $ev    = is_array($ev) ? array_reverse(array_slice($ev, -10)) : array();
        $next  = wp_next_scheduled('ssinfo_monitor_tick');
        $ust   = get_option(self::URLS, array());
        $urls  = array();
        foreach (self::extra_urls() as $it) {
            $k   = md5($it['url']);
            $l   = (is_array($ust) && isset($ust[$k]['last'])) ? $ust[$k]['last'] : null;
            $urls[] = array('url' => $it['url'], 'kw' => $it['kw'], 'last' => $l);
        }
        return array(
            'urls'      => $urls,
            'up_pct'    => $tot ? round(($up / $tot) * 100, 2) : null,
            'samples'   => $tot,
            'avg_ms'    => $tot ? (int) round($ms / $tot) : null,
            'last'      => $log ? end($log) : null,
            'series'    => $series,
            'status'    => (is_array($state) && !empty($state['status'])) ? $state['status'] : 'up',
            'incidents' => $inc,
            'events'    => $ev,
            'next'      => $next ? (int) $next : 0,
            'overdue'   => ($next && $next < time() - 1800),
            'cron_off'  => (defined('DISABLE_WP_CRON') && DISABLE_WP_CRON),
        );
    }
}
