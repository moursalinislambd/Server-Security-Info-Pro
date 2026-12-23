<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * File change monitor. A baseline snapshot of core, plugin, theme and mu-plugin code files is compared
 * against the current state. Components whose version changed (normal updates / installs) are accepted
 * silently; changes in components whose version did NOT change are reported (that is how hacks look).
 */
class SSInfo_Changes {

    const BASE = 'ssinfo_baseline';
    const RES  = 'ssinfo_changes';

    private static function encode($a) {
        $j = wp_json_encode($a);
        return function_exists('gzcompress') ? base64_encode(gzcompress($j, 6)) : base64_encode($j);
    }

    private static function decode($s) {
        $raw = base64_decode((string) $s, true);
        if ($raw === false) {
            return array();
        }
        $j = (isset($raw[0]) && $raw[0] === '{') ? $raw : (function_exists('gzuncompress') ? @gzuncompress($raw) : false);
        $a = is_string($j) ? json_decode($j, true) : null;
        return is_array($a) ? $a : array();
    }

    public static function rel($path) {
        $p   = wp_normalize_path($path);
        $abs = wp_normalize_path(ABSPATH);
        if (strpos($p, $abs) === 0) {
            return substr($p, strlen($abs));
        }
        $wc = wp_normalize_path(WP_CONTENT_DIR) . '/';
        if (strpos($p, $wc) === 0) {
            return 'wp-content/' . substr($p, strlen($wc));
        }
        return basename($p);
    }

    public static function component($rel) {
        if (strpos($rel, 'wp-content/plugins/') === 0) {
            $p = explode('/', substr($rel, 19));
            return 'plugin:' . $p[0];
        }
        if (strpos($rel, 'wp-content/themes/') === 0) {
            $p = explode('/', substr($rel, 18));
            return 'theme:' . $p[0];
        }
        if (strpos($rel, 'wp-content/mu-plugins/') === 0) {
            return 'mu';
        }
        return 'core';
    }

    private static function versions() {
        global $wp_version;
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $v = array('core' => (string) $wp_version, 'mu' => '');
        foreach (get_plugins() as $file => $d) {
            $key              = (strpos($file, '/') !== false) ? dirname($file) : $file;
            $v['plugin:' . $key] = (string) $d['Version'];
        }
        foreach (wp_get_themes() as $slug => $t) {
            $v['theme:' . $slug] = (string) $t->get('Version');
        }
        return $v;
    }

    public static function add_file(&$files, $path, $size, $mtime) {
        $files[self::rel($path)] = array((int) $size, (int) $mtime, ((int) $size <= 1048576) ? (string) @md5_file($path) : '');
    }

    public static function snapshot() {
        if (function_exists('set_time_limit')) {
            @set_time_limit(240);
        }
        $files    = array();
        $complete = true;
        $cb       = function ($f) use (&$files) {
            if (!preg_match('/\.(php\d?|phtml|phar|js|ini)$|^\.htaccess$/i', $f->getFilename())) {
                return;
            }
            $p = wp_normalize_path($f->getPathname());
            if (preg_match('#/(node_modules|\.git)/#', $p)) {
                return;
            }
            SSInfo_Changes::add_file($files, $f->getPathname(), $f->getSize(), $f->getMTime());
        };
        $dirs = array(ABSPATH . 'wp-admin', ABSPATH . 'wp-includes', WP_CONTENT_DIR . '/plugins', WP_CONTENT_DIR . '/themes', WP_CONTENT_DIR . '/mu-plugins');
        foreach ($dirs as $d) {
            $w = SSInfo_Helpers::walk($d, $cb, 25, 200000);
            if (!$w['complete']) {
                $complete = false;
            }
        }
        foreach ((array) glob(ABSPATH . '*.php') as $p) {
            self::add_file($files, $p, filesize($p), filemtime($p));
        }
        if (file_exists(ABSPATH . '.htaccess')) {
            self::add_file($files, ABSPATH . '.htaccess', filesize(ABSPATH . '.htaccess'), filemtime(ABSPATH . '.htaccess'));
        }
        return array('files' => $files, 'complete' => $complete);
    }

    public static function has_baseline() {
        $b = get_option(self::BASE);
        return is_array($b) && !empty($b['data']);
    }

    public static function baseline() {
        $snap = self::snapshot();
        $meta = array('t' => time(), 'n' => count($snap['files']), 'complete' => $snap['complete']);
        update_option(self::BASE, array_merge($meta, array('ver' => self::versions(), 'data' => self::encode($snap['files']))), false);
        delete_option(self::RES);
        update_option('ssinfo_changes_sig', '', false);
        return $meta;
    }

    public static function info() {
        $b   = get_option(self::BASE);
        $r   = get_option(self::RES);
        $out = array('base' => null, 'result' => is_array($r) ? $r : null);
        if (is_array($b) && !empty($b['data'])) {
            $out['base'] = array('t' => (int) $b['t'], 'n' => (int) $b['n'], 'complete' => !empty($b['complete']));
        }
        return $out;
    }

    public static function check() {
        $base = get_option(self::BASE);
        if (!is_array($base) || empty($base['data'])) {
            return new WP_Error('nobase', SSInfo_Helpers::t('Create a baseline first.'));
        }
        $old  = self::decode($base['data']);
        $oldv = isset($base['ver']) && is_array($base['ver']) ? $base['ver'] : array();
        $snap = self::snapshot();
        $new  = $snap['files'];
        $newv = self::versions();

        $changed = array();
        foreach (array_unique(array_merge(array_keys($oldv), array_keys($newv))) as $c) {
            $a = isset($oldv[$c]) ? $oldv[$c] : null;
            $b = isset($newv[$c]) ? $newv[$c] : null;
            if ($a !== $b) {
                $changed[$c] = true;
            }
        }
        $added = array();
        $mod   = array();
        $del   = array();
        foreach ($new as $f => $m) {
            if (isset($changed[self::component($f)])) {
                continue;
            }
            if (!isset($old[$f])) {
                $added[] = $f;
            } elseif ($old[$f][0] !== $m[0] || $old[$f][2] !== $m[2]) {
                $mod[] = $f;
            }
        }
        if ($snap['complete']) {
            foreach ($old as $f => $m) {
                if (!isset($changed[self::component($f)]) && !isset($new[$f])) {
                    $del[] = $f;
                }
            }
        }
        $newcomp = array();
        foreach (array_keys($changed) as $c) {
            if (!isset($oldv[$c]) && isset($newv[$c]) && $c !== 'core') {
                $newcomp[] = $c;
            }
        }

        // Accept updated / installed components into the baseline.
        if ($changed && $snap['complete']) {
            $merged = array();
            foreach ($old as $f => $m) {
                if (!isset($changed[self::component($f)])) {
                    $merged[$f] = $m;
                }
            }
            foreach ($new as $f => $m) {
                if (isset($changed[self::component($f)])) {
                    $merged[$f] = $m;
                }
            }
            $ver = $oldv;
            foreach (array_keys($changed) as $c) {
                if (isset($newv[$c])) {
                    $ver[$c] = $newv[$c];
                } else {
                    unset($ver[$c]);
                }
            }
            $base['ver']  = $ver;
            $base['n']    = count($merged);
            $base['data'] = self::encode($merged);
            update_option(self::BASE, $base, false);
        }

        $res = array(
            't'        => time(),
            'added'    => array_slice($added, 0, 200),
            'modified' => array_slice($mod, 0, 200),
            'deleted'  => array_slice($del, 0, 200),
            'counts'   => array(count($added), count($mod), count($del)),
            'updated'  => array_slice(array_keys($changed), 0, 50),
            'new'      => array_slice($newcomp, 0, 20),
            'complete' => $snap['complete'],
        );
        update_option(self::RES, $res, false);
        return $res;
    }

    /** Called by the daily job. Alerts only when the set of changes differs from the last alert. */
    public static function daily() {
        if (!SSInfo_Helpers::get('files_monitor') || !self::has_baseline()) {
            return;
        }
        $r = self::check();
        if (is_wp_error($r)) {
            return;
        }
        $total = array_sum($r['counts']);
        if ($total === 0 && !$r['new']) {
            update_option('ssinfo_changes_sig', '', false);
            return;
        }
        $sig = md5(wp_json_encode(array($r['added'], $r['modified'], $r['deleted'], $r['new'])));
        if ($sig === get_option('ssinfo_changes_sig')) {
            return;
        }
        update_option('ssinfo_changes_sig', $sig, false);
        $lines = array(sprintf(SSInfo_Helpers::t('%1$s new, %2$s modified, %3$s deleted code file(s) since the baseline.'), $r['counts'][0], $r['counts'][1], $r['counts'][2]));
        foreach (array_slice(array_merge($r['modified'], $r['added'], $r['deleted']), 0, 10) as $f) {
            $lines[] = '- ' . $f;
        }
        if ($r['new']) {
            $lines[] = SSInfo_Helpers::t('New plugin/theme detected:') . ' ' . implode(', ', $r['new']);
        }
        $lines[] = admin_url('admin.php?page=server-security-info#tools');
        SSInfo_Monitor::alert(SSInfo_Helpers::t('Code files changed on your site'), implode("\n", $lines));
    }
}
