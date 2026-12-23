<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Known-vulnerability lookup using the WPScan API (free token from wpscan.com, about 25 requests/day).
 * Results are cached per plugin/theme for 3 days, at most 10 new requests are made per scan.
 */
class SSInfo_Vuln {

    public static function token() {
        return trim((string) SSInfo_Helpers::get('wpscan_token', ''));
    }

    private static function items() {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $out = array();
        foreach (get_plugins() as $file => $d) {
            $slug = (strpos($file, '/') !== false) ? dirname($file) : basename($file, '.php');
            $out[] = array('type' => 'plugins', 'slug' => $slug, 'name' => $d['Name'], 'version' => $d['Version']);
        }
        foreach (wp_get_themes() as $slug => $t) {
            $out[] = array('type' => 'themes', 'slug' => $slug, 'name' => $t->get('Name'), 'version' => $t->get('Version'));
        }
        return $out;
    }

    private static function fetch($type, $slug, $token) {
        $resp = wp_remote_get('https://wpscan.com/api/v3/' . $type . '/' . rawurlencode($slug), array(
            'timeout' => 12,
            'headers' => array('Authorization' => 'Token token=' . $token),
        ));
        if (is_wp_error($resp)) {
            return array('status' => 'error');
        }
        $code = (int) wp_remote_retrieve_response_code($resp);
        if ($code === 404) {
            return array('status' => 'ok', 'vulns' => array());
        }
        if ($code === 401 || $code === 403) {
            return array('status' => 'auth');
        }
        if ($code === 429) {
            return array('status' => 'quota');
        }
        if ($code !== 200) {
            return array('status' => 'error');
        }
        $json  = json_decode(wp_remote_retrieve_body($resp), true);
        $vulns = array();
        if (is_array($json) && isset($json[$slug]['vulnerabilities']) && is_array($json[$slug]['vulnerabilities'])) {
            foreach ($json[$slug]['vulnerabilities'] as $v) {
                $vulns[] = array(
                    'title' => isset($v['title']) ? (string) $v['title'] : '',
                    'fixed' => isset($v['fixed_in']) ? (string) $v['fixed_in'] : '',
                    'intro' => isset($v['introduced_in']) ? (string) $v['introduced_in'] : '',
                );
            }
        }
        return array('status' => 'ok', 'vulns' => $vulns);
    }

    /** @return array(found => list, checked => int, pending => int, error => ''|'auth'|'quota') */
    public static function run($max_requests = 10) {
        $token   = self::token();
        $found   = array();
        $checked = 0;
        $pending = 0;
        $error   = '';
        $reqs    = 0;
        foreach (self::items() as $it) {
            $key    = 'ssinfo_v_' . md5($it['type'] . $it['slug']);
            $cached = get_transient($key);
            if (!is_array($cached)) {
                if ($error !== '' || $reqs >= $max_requests) {
                    $pending++;
                    continue;
                }
                $reqs++;
                $r = self::fetch($it['type'], $it['slug'], $token);
                if ($r['status'] === 'auth' || $r['status'] === 'quota') {
                    $error = $r['status'];
                    $pending++;
                    continue;
                }
                if ($r['status'] !== 'ok') {
                    $pending++;
                    continue;
                }
                $cached = $r['vulns'];
                set_transient($key, $cached, 3 * DAY_IN_SECONDS);
            }
            $checked++;
            foreach ($cached as $v) {
                $vulnerable = ($v['fixed'] === '' || version_compare($it['version'], $v['fixed'], '<'));
                if ($vulnerable && $v['intro'] !== '' && version_compare($it['version'], $v['intro'], '<')) {
                    $vulnerable = false;
                }
                if ($vulnerable) {
                    $found[] = $it['name'] . ' ' . $it['version'] . ': ' . $v['title'] . ($v['fixed'] !== '' ? ' (' . sprintf(SSInfo_Helpers::t('fixed in %s'), $v['fixed']) . ')' : ' (' . SSInfo_Helpers::t('no fix yet') . ')');
                }
            }
        }
        return array('found' => $found, 'checked' => $checked, 'pending' => $pending, 'error' => $error);
    }
}
