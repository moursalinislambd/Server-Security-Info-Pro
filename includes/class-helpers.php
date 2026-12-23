<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Shared helpers: settings, translation, HTTP, filesystem walking.
 */
class SSInfo_Helpers {

    const OPT = 'ssinfo_settings';

    /* ------------------------------------------------------------------
     * Settings
     * ---------------------------------------------------------------- */

    public static function defaults() {
        return array(
            // Hardening toggles (all opt-in).
            'block_author_enum'    => 0,
            'disable_xmlrpc'       => 0,
            'hide_version'         => 0,
            'generic_login_errors' => 0,
            'file_edit'            => 0,
            'hdr_basic'            => 0,
            'hdr_hsts'             => 0,
            'hdr_permissions'      => 0,
            'block_files'          => 0,
            'block_php_uploads'    => 0,
            'login_limit'          => 0,
            // Login limiter options.
            'login_max'            => 5,
            'login_window'         => 15,
            'login_lockout'        => 15,
            'trusted_header'       => '',
            // Monitor & alerts.
            'monitor_enabled'      => 1,
            'monitor_interval'     => 15,
            'alert_email'          => '',
            'alert_telegram_token' => '',
            'alert_telegram_chat'  => '',
            'alert_webhook'        => '',
            'weekly_report'        => 0,
            'alert_new_admin'      => 1,
            'admin_bar'            => 0,
            'domain_check'         => 0,
            'white_label'          => 0,
            'files_monitor'        => 1,
            'monitor_urls'         => '',
            'wpscan_token'         => '',
            'report_brand'         => '',
            'report_logo'          => '',
            'report_color'         => '#4f46e5',
            'report_footer'        => '',
            'report_client'        => '',
            'report_emails'        => '',
            'maintenance_on'       => 0,
            'maintenance_msg'      => '',
            'maintenance_ips'      => '',
            'auto_update_plugins'  => 0,
            'auto_update_themes'   => 0,
        );
    }

    private static $cache = null;

    public static function settings() {
        if (self::$cache === null) {
            $saved       = get_option(self::OPT, array());
            self::$cache = wp_parse_args(is_array($saved) ? $saved : array(), self::defaults());
        }
        return self::$cache;
    }

    public static function get($key, $default = null) {
        $s = self::settings();
        return array_key_exists($key, $s) ? $s[$key] : $default;
    }

    public static function save_settings($new) {
        $current = get_option(self::OPT, array());
        $current = wp_parse_args(is_array($current) ? $current : array(), self::defaults());
        $merged  = array_merge($current, $new);
        update_option(self::OPT, $merged, true);
        self::$cache = null;
        return $merged;
    }

    /* ------------------------------------------------------------------
     * Language (EN / BN) and theme
     * ---------------------------------------------------------------- */

    public static function lang() {
        static $lang = null;
        if ($lang !== null) {
            return $lang;
        }
        $uid  = function_exists('get_current_user_id') ? get_current_user_id() : 0;
        $meta = $uid ? get_user_meta($uid, 'ssinfo_lang', true) : '';
        if ($meta !== 'en' && $meta !== 'bn') {
            $loc  = function_exists('determine_locale') ? determine_locale() : get_locale();
            $meta = (strpos((string) $loc, 'bn') === 0) ? 'bn' : 'en';
        }
        $lang = $meta;
        return $lang;
    }

    public static function t($text) {
        static $bn = null;
        if (self::lang() === 'bn') {
            if ($bn === null) {
                $bn = include SSINFO_PATH . 'languages/bn.php';
                if (!is_array($bn)) {
                    $bn = array();
                }
            }
            if (isset($bn[$text])) {
                return $bn[$text];
            }
        }
        // phpcs:ignore WordPress.WP.I18n.NonSingularStringLiteralText
        return __($text, 'server-security-info');
    }

    /** Translate a message id and fill its %s placeholders. */
    public static function fmt($msgid, $args = array()) {
        $text = self::t($msgid);
        if (!empty($args)) {
            $args = array_map('strval', array_values((array) $args));
            $n    = substr_count(str_replace('%%', '', $text), '%');
            if ($n > 0) {
                $args = array_pad($args, $n, '');
                $text = vsprintf($text, array_slice($args, 0, $n));
            }
        }
        return $text;
    }

    public static function theme() {
        $uid = get_current_user_id();
        $t   = $uid ? get_user_meta($uid, 'ssinfo_theme', true) : '';
        return ($t === 'dark' || $t === 'light') ? $t : 'auto';
    }

    /* ------------------------------------------------------------------
     * Environment
     * ---------------------------------------------------------------- */

    public static function server_type() {
        $s = isset($_SERVER['SERVER_SOFTWARE']) ? strtolower((string) wp_unslash($_SERVER['SERVER_SOFTWARE'])) : '';
        if (strpos($s, 'litespeed') !== false) {
            return 'litespeed';
        }
        if (strpos($s, 'apache') !== false) {
            return 'apache';
        }
        if (strpos($s, 'nginx') !== false || strpos($s, 'openresty') !== false) {
            return 'nginx';
        }
        if (strpos($s, 'microsoft-iis') !== false) {
            return 'iis';
        }
        return 'unknown';
    }

    public static function server_label() {
        $s = isset($_SERVER['SERVER_SOFTWARE']) ? (string) wp_unslash($_SERVER['SERVER_SOFTWARE']) : '';
        return $s !== '' ? $s : 'N/A';
    }

    public static function client_ip() {
        $ip  = isset($_SERVER['REMOTE_ADDR']) ? (string) wp_unslash($_SERVER['REMOTE_ADDR']) : '';
        $hdr = (string) self::get('trusted_header', '');
        $ok  = array('HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP');
        if ($hdr !== '' && in_array($hdr, $ok, true) && !empty($_SERVER[$hdr])) {
            $parts = explode(',', (string) wp_unslash($_SERVER[$hdr]));
            $cand  = trim($parts[0]);
            if (filter_var($cand, FILTER_VALIDATE_IP)) {
                $ip = $cand;
            }
        }
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
    }

    /** Non-empty trimmed lines of a textarea value. */
    public static function lines($text) {
        $out = array();
        foreach (preg_split('/\r?\n/', (string) $text) as $l) {
            $l = trim($l);
            if ($l !== '') {
                $out[] = $l;
            }
        }
        return $out;
    }

    /** True when the administrator hid the developer credits (Pro only). */
    public static function white_label() {
        return (bool) self::get('white_label');
    }

    /** #rgb / #rrggbb or the default. */
    public static function hex_color($value, $default = '#4f46e5') {
        $value = trim((string) $value);
        return preg_match('/^#([A-Fa-f0-9]{3}|[A-Fa-f0-9]{6})$/', $value) ? $value : $default;
    }

    public static function host() {
        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        return $host ? strtolower($host) : '';
    }

    public static function is_ip_or_local($host) {
        return $host === '' || $host === 'localhost' || filter_var($host, FILTER_VALIDATE_IP) || substr($host, -6) === '.local' || substr($host, -5) === '.test';
    }

    public static function fn_ok($name) {
        if (!function_exists($name)) {
            return false;
        }
        $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));
        return !in_array($name, $disabled, true);
    }

    public static function ago($ts) {
        return sprintf(self::t('%s ago'), human_time_diff((int) $ts, time()));
    }

    public static function bytes($n) {
        return ($n === null || $n === false) ? 'N/A' : size_format((float) $n, 2);
    }

    public static function mask_perms($path) {
        $p = @fileperms($path);
        return $p ? substr(sprintf('%o', $p), -4) : '----';
    }

    /* ------------------------------------------------------------------
     * Events & logs (small ring buffers stored as non-autoload options)
     * ---------------------------------------------------------------- */

    public static function push_log($option, $row, $max) {
        $log = get_option($option, array());
        if (!is_array($log)) {
            $log = array();
        }
        $log[] = $row;
        if (count($log) > $max) {
            $log = array_slice($log, -$max);
        }
        update_option($option, $log, false);
    }

    /* ------------------------------------------------------------------
     * HTTP
     * ---------------------------------------------------------------- */

    public static function sslverify() {
        return (bool) apply_filters('ssinfo_sslverify', true);
    }

    public static function ua() {
        return 'ServerSecurityInfo/' . SSINFO_VERSION . '; ' . home_url();
    }

    private static function norm_headers($h) {
        $out = array();
        if (is_object($h)) {
            if (method_exists($h, 'getAll')) {
                $h = $h->getAll();
            } elseif (method_exists($h, 'getIterator')) {
                $h = iterator_to_array($h->getIterator());
            } else {
                $h = (array) $h;
            }
        }
        if (!is_array($h)) {
            return $out;
        }
        foreach ($h as $k => $v) {
            $out[strtolower((string) $k)] = is_array($v) ? implode(', ', $v) : (string) $v;
        }
        return $out;
    }

    /**
     * Single HTTP request. Always returns array(code, headers, body, error, ms).
     */
    public static function http_one($url, $args = array()) {
        $a = wp_parse_args($args, array(
            'type'      => 'GET',
            'timeout'   => 6,
            'follow'    => false,
            'headers'   => array(),
            'data'      => null,
            'max_bytes' => 0,
        ));
        $req = array(
            'method'      => $a['type'],
            'timeout'     => $a['timeout'],
            'redirection' => $a['follow'] ? 3 : 0,
            'sslverify'   => self::sslverify(),
            'headers'     => $a['headers'],
            'user-agent'  => self::ua(),
        );
        if ($a['data'] !== null) {
            $req['body'] = $a['data'];
        }
        if (!empty($a['max_bytes'])) {
            $req['limit_response_size'] = (int) $a['max_bytes'];
        }
        $t    = microtime(true);
        $resp = wp_remote_request($url, $req);
        $ms   = (int) round((microtime(true) - $t) * 1000);
        if (is_wp_error($resp)) {
            return array('code' => 0, 'headers' => array(), 'body' => '', 'error' => $resp->get_error_message(), 'ms' => $ms);
        }
        return array(
            'code'    => (int) wp_remote_retrieve_response_code($resp),
            'headers' => self::norm_headers(wp_remote_retrieve_headers($resp)),
            'body'    => (string) wp_remote_retrieve_body($resp),
            'error'   => '',
            'ms'      => $ms,
        );
    }

    /**
     * Several HTTP requests with limited concurrency (default 4, so we never flood PHP workers).
     * $reqs: key => array(url, type, headers, data, max_bytes, follow)
     */
    public static function http_multi($reqs, $timeout = 6, $concurrency = 4) {
        $out = array();
        if (empty($reqs)) {
            return $out;
        }
        $cls = class_exists('WpOrg\Requests\Requests') ? 'WpOrg\Requests\Requests' : (class_exists('Requests') ? 'Requests' : '');
        if ($cls !== '' && count($reqs) > 1) {
            foreach (array_chunk($reqs, max(1, (int) $concurrency), true) as $chunk) {
                $res = self::multi_chunk($cls, $chunk, $timeout);
                if ($res === null) {
                    $out = array();
                    break;
                }
                $out = array_merge($out, $res);
            }
            if (!empty($out)) {
                // If everything failed, double check with the regular WP HTTP API (the fast path may be unsupported).
                $any = false;
                foreach ($out as $r) {
                    if ($r['code'] > 0) {
                        $any = true;
                        break;
                    }
                }
                if ($any) {
                    return $out;
                }
                $keys  = array_keys($reqs);
                $first = $reqs[$keys[0]];
                $probe = self::one_from_req($first, $timeout);
                if ($probe['code'] === 0) {
                    return $out; // Really unreachable.
                }
            }
            $out = array();
        }
        foreach ($reqs as $k => $r) {
            $out[$k] = self::one_from_req($r, $timeout);
        }
        return $out;
    }

    private static function one_from_req($r, $timeout) {
        return self::http_one($r['url'], array(
            'type'      => isset($r['type']) ? $r['type'] : 'GET',
            'timeout'   => $timeout,
            'follow'    => !empty($r['follow']),
            'headers'   => isset($r['headers']) ? $r['headers'] : array(),
            'data'      => isset($r['data']) ? $r['data'] : null,
            'max_bytes' => isset($r['max_bytes']) ? $r['max_bytes'] : 0,
        ));
    }

    private static function multi_chunk($cls, $chunk, $timeout) {
        $verify = self::sslverify();
        $batch  = array();
        foreach ($chunk as $k => $r) {
            $opt = array(
                'timeout'         => $timeout,
                'connect_timeout' => $timeout,
                'follow_redirects' => !empty($r['follow']),
                'redirects'       => 3,
                'useragent'       => self::ua(),
                'verify'          => $verify ? ABSPATH . WPINC . '/certificates/ca-bundle.crt' : false,
                'verifyname'      => $verify,
            );
            if (!empty($r['max_bytes'])) {
                $opt['max_bytes'] = (int) $r['max_bytes'];
            }
            $batch[$k] = array(
                'url'     => $r['url'],
                'headers' => isset($r['headers']) ? $r['headers'] : array(),
                'data'    => isset($r['data']) ? $r['data'] : array(),
                'type'    => isset($r['type']) ? $r['type'] : 'GET',
                'options' => $opt,
            );
        }
        $t0 = microtime(true);
        try {
            $res = call_user_func(array($cls, 'request_multiple'), $batch, array());
        } catch (\Throwable $e) {
            return null;
        }
        $ms  = (int) round((microtime(true) - $t0) * 1000);
        $out = array();
        foreach ($batch as $k => $_unused) {
            $r = isset($res[$k]) ? $res[$k] : null;
            if (is_object($r) && isset($r->status_code)) {
                $out[$k] = array(
                    'code'    => (int) $r->status_code,
                    'headers' => self::norm_headers($r->headers),
                    'body'    => (string) $r->body,
                    'error'   => '',
                    'ms'      => $ms,
                );
            } else {
                $out[$k] = array(
                    'code'    => 0,
                    'headers' => array(),
                    'body'    => '',
                    'error'   => (is_object($r) && method_exists($r, 'getMessage')) ? $r->getMessage() : 'request failed',
                    'ms'      => $ms,
                );
            }
        }
        return $out;
    }

    /* ------------------------------------------------------------------
     * Filesystem
     * ---------------------------------------------------------------- */

    /**
     * Walk a directory with a time and file budget. Callback receives SplFileInfo.
     */
    public static function walk($dir, $callback, $seconds = 8, $max_files = 60000) {
        $start    = microtime(true);
        $n        = 0;
        $complete = true;
        if (!is_dir($dir)) {
            return array('complete' => true, 'count' => 0);
        }
        try {
            $it = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::LEAVES_ONLY,
                RecursiveIteratorIterator::CATCH_GET_CHILD
            );
            foreach ($it as $f) {
                $n++;
                if ($n > $max_files || (microtime(true) - $start) > $seconds) {
                    $complete = false;
                    break;
                }
                if ($f->isFile()) {
                    call_user_func($callback, $f);
                }
            }
        } catch (\Exception $e) {
            $complete = false;
        }
        return array('complete' => $complete, 'count' => $n);
    }
}
