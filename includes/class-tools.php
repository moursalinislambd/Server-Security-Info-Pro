<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Server information, safe cleanup, integrity / suspicious file scan, email test, system info text.
 */
class SSInfo_Tools {

    /* ------------------------------------------------------------------
     * Database / CPU helpers
     * ---------------------------------------------------------------- */

    public static function db_info($force = false) {
        global $wpdb;
        if (!$force) {
            $c = get_transient('ssinfo_dbinfo');
            if (is_array($c)) {
                return $c;
            }
        }
        $row = $wpdb->get_row($wpdb->prepare(
            'SELECT SUM(data_length + index_length) AS s, COUNT(*) AS t FROM information_schema.TABLES WHERE table_schema = %s AND table_name LIKE %s',
            DB_NAME,
            $wpdb->esc_like($wpdb->base_prefix) . '%'
        ));
        if (!$row || $row->s === null) {
            return null;
        }
        $info = array('size' => (float) $row->s, 'tables' => (int) $row->t);
        set_transient('ssinfo_dbinfo', $info, HOUR_IN_SECONDS);
        return $info;
    }

    public static function db_size($force = false) {
        $i = self::db_info($force);
        return $i ? $i['size'] : null;
    }

    public static function cpu_cores() {
        if (@is_readable('/proc/cpuinfo')) {
            $c = @file_get_contents('/proc/cpuinfo');
            if (is_string($c) && preg_match_all('/^processor\s*:/m', $c, $m)) {
                return count($m[0]);
            }
        }
        return null;
    }

    public static function cpu_load_text() {
        if (!SSInfo_Helpers::fn_ok('sys_getloadavg')) {
            return 'N/A';
        }
        $l = @sys_getloadavg();
        if (!is_array($l)) {
            return 'N/A';
        }
        $txt   = sprintf('%.2f / %.2f / %.2f', $l[0], $l[1], $l[2]);
        $cores = self::cpu_cores();
        return $cores ? $txt . ' (' . $cores . ' cores)' : $txt;
    }

    /* ------------------------------------------------------------------
     * Server information (cheap, rendered directly)
     * ---------------------------------------------------------------- */

    public static function server_info() {
        global $wpdb;
        $yes = SSInfo_Helpers::t('Yes');
        $no  = SSInfo_Helpers::t('No');
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $s = array();

        $s[] = array('title' => ssinfo_n('Server'), 'rows' => array(
            array(ssinfo_n('PHP version'), PHP_VERSION . ' (' . PHP_SAPI . ')'),
            array(ssinfo_n('Web server'), SSInfo_Helpers::server_label()),
            array(ssinfo_n('Operating system'), defined('PHP_OS_FAMILY') ? PHP_OS_FAMILY : PHP_OS),
            array(ssinfo_n('WordPress version'), get_bloginfo('version')),
            array(ssinfo_n('Environment type'), function_exists('wp_get_environment_type') ? wp_get_environment_type() : 'N/A'),
            array(ssinfo_n('Multisite'), is_multisite() ? $yes : $no),
            array(ssinfo_n('Site address'), home_url()),
            array(ssinfo_n('Time zone'), function_exists('wp_timezone_string') ? wp_timezone_string() : get_option('timezone_string')),
            array(ssinfo_n('Locale'), get_locale()),
            array(ssinfo_n('CPU load (1 / 5 / 15 min)'), self::cpu_load_text()),
        ));

        $ext_rows = array();
        foreach (array('curl', 'mbstring', 'openssl', 'json', 'xml', 'gd', 'imagick', 'zip', 'intl', 'exif') as $e) {
            $ext_rows[] = array('ext:' . $e, extension_loaded($e) ? $yes : $no);
        }
        $oc  = extension_loaded('Zend OPcache') && (bool) ini_get('opcache.enable');
        $php = array(
            array(ssinfo_n('memory_limit'), (string) ini_get('memory_limit')),
            array(ssinfo_n('WP_MEMORY_LIMIT'), defined('WP_MEMORY_LIMIT') ? WP_MEMORY_LIMIT : 'N/A'),
            array(ssinfo_n('WP_MAX_MEMORY_LIMIT'), defined('WP_MAX_MEMORY_LIMIT') ? WP_MAX_MEMORY_LIMIT : 'N/A'),
            array(ssinfo_n('Memory used by this page'), size_format(memory_get_usage(true))),
            array(ssinfo_n('max_execution_time'), (string) ini_get('max_execution_time')),
            array(ssinfo_n('upload_max_filesize'), (string) ini_get('upload_max_filesize')),
            array(ssinfo_n('post_max_size'), (string) ini_get('post_max_size')),
            array(ssinfo_n('max_input_vars'), (string) ini_get('max_input_vars')),
            array(ssinfo_n('display_errors'), (string) ini_get('display_errors') === '' ? 'Off' : (string) ini_get('display_errors')),
            array(ssinfo_n('OPcache'), $oc ? $yes : $no),
        );
        $s[] = array('title' => ssinfo_n('PHP configuration'), 'rows' => array_merge($php, $ext_rows));

        $dbi  = self::db_info();
        $info = method_exists($wpdb, 'db_server_info') ? (string) $wpdb->db_server_info() : '';
        $s[]  = array('title' => ssinfo_n('Database'), 'rows' => array(
            array(ssinfo_n('Database server'), (stripos($info, 'mariadb') !== false ? 'MariaDB ' : 'MySQL ') . $wpdb->db_version()),
            array(ssinfo_n('Database size (WordPress tables)'), $dbi ? size_format($dbi['size'], 2) : 'N/A'),
            array(ssinfo_n('WordPress tables'), $dbi ? (string) $dbi['tables'] : 'N/A'),
            array(ssinfo_n('Charset / collation'), $wpdb->charset . ' / ' . ($wpdb->collate ? $wpdb->collate : 'default')),
            array(ssinfo_n('Persistent object cache'), (function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache()) ? $yes : $no),
        ));

        $rows = array();
        if (SSInfo_Helpers::fn_ok('disk_total_space') && SSInfo_Helpers::fn_ok('disk_free_space')) {
            $tot  = @disk_total_space(ABSPATH);
            $free = @disk_free_space(ABSPATH);
            if ($tot > 0 && $free !== false) {
                $rows[] = array(ssinfo_n('Server disk total (shared by all sites on it)'), size_format($tot, 2));
                $rows[] = array(ssinfo_n('Server disk free'), size_format($free, 2) . ' (' . round($free / $tot * 100, 1) . '%)');
            }
        }
        $up = get_option('ssinfo_uploads', array());
        if (!empty($up['time'])) {
            $rows[] = array(ssinfo_n('Uploads folder (this site)'), size_format((float) $up['size'], 2) . ' / ' . (int) $up['files'] . ' ' . SSInfo_Helpers::t('files') . (empty($up['complete']) ? ' (' . SSInfo_Helpers::t('partial') . ')' : ''));
        } else {
            $rows[] = array(ssinfo_n('Uploads folder (this site)'), SSInfo_Helpers::t('Run a scan to measure it.'));
        }
        $days = SSInfo_Monitor::disk_forecast();
        if ($days !== null) {
            $rows[] = array(ssinfo_n('Disk forecast'), sprintf(SSInfo_Helpers::t('about %s day(s) until the server disk is full at the current rate'), $days));
        }
        $s[] = array('title' => ssinfo_n('Storage'), 'rows' => $rows);

        $pc = wp_count_posts();
        $pg = wp_count_posts('page');
        $cm = wp_count_comments();
        $uc = get_transient('ssinfo_ucount');
        if (!is_array($uc)) {
            $uc = count_users();
            set_transient('ssinfo_ucount', array('total_users' => isset($uc['total_users']) ? $uc['total_users'] : 0), HOUR_IN_SECONDS);
        }
        $am = wp_count_posts('attachment');
        $s[] = array('title' => ssinfo_n('Content'), 'rows' => array(
            array(ssinfo_n('Published posts'), (string) (isset($pc->publish) ? $pc->publish : 0)),
            array(ssinfo_n('Published pages'), (string) (isset($pg->publish) ? $pg->publish : 0)),
            array(ssinfo_n('Approved comments'), (string) (isset($cm->approved) ? $cm->approved : 0)),
            array(ssinfo_n('Media files'), (string) (isset($am->inherit) ? $am->inherit : 0)),
            array(ssinfo_n('Users'), (string) (isset($uc['total_users']) ? $uc['total_users'] : 0)),
        ));

        $all    = get_plugins();
        $active = (array) get_option('active_plugins', array());
        if (is_multisite()) {
            $active = array_merge($active, array_keys((array) get_site_option('active_sitewide_plugins', array())));
        }
        $th = wp_get_theme();
        $s[] = array('title' => ssinfo_n('Plugins & theme'), 'rows' => array(
            array(ssinfo_n('Installed plugins'), (string) count($all)),
            array(ssinfo_n('Active plugins'), (string) count(array_intersect(array_keys($all), $active))),
            array(ssinfo_n('Inactive plugins'), (string) count(array_diff(array_keys($all), $active))),
            array(ssinfo_n('Active theme'), $th->get('Name') . ' ' . $th->get('Version')),
            array(ssinfo_n('Parent theme'), $th->parent() ? $th->parent()->get('Name') : '-'),
        ));

        $next = wp_next_scheduled('ssinfo_monitor_tick');
        $s[]  = array('title' => ssinfo_n('Scheduled tasks'), 'rows' => array(
            array(ssinfo_n('DISABLE_WP_CRON'), (defined('DISABLE_WP_CRON') && DISABLE_WP_CRON) ? $yes : $no),
            array(ssinfo_n('Next monitor check'), $next ? sprintf(SSInfo_Helpers::t('in %s'), human_time_diff(time(), $next)) : '-'),
        ));

        return $s;
    }

    public static function system_info_text() {
        $lines = array('### Server & Security Info ' . SSINFO_VERSION . ' - ' . gmdate('Y-m-d H:i') . ' UTC', '');
        foreach (self::server_info() as $sec) {
            $lines[] = '== ' . SSInfo_Helpers::t($sec['title']) . ' ==';
            foreach ($sec['rows'] as $r) {
                $label = (strpos($r[0], 'ext:') === 0) ? 'PHP ext ' . substr($r[0], 4) : SSInfo_Helpers::t($r[0]);
                $lines[] = $label . ': ' . $r[1];
            }
            $lines[] = '';
        }
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $active = (array) get_option('active_plugins', array());
        $all    = get_plugins();
        $lines[] = '== Active plugins ==';
        foreach ($active as $f) {
            if (isset($all[$f])) {
                $lines[] = $all[$f]['Name'] . ' ' . $all[$f]['Version'];
            }
        }
        $sum = SSInfo_Scanner::summary();
        $lines[] = '';
        $lines[] = 'Security score: ' . ($sum['score'] === null ? 'not scanned' : $sum['score'] . '/100');
        return implode("\n", $lines);
    }

    /* ------------------------------------------------------------------
     * Cleanup
     * ---------------------------------------------------------------- */

    public static function cleanup_items() {
        return array(
            'revisions'   => ssinfo_n('Post revisions'),
            'spam'        => ssinfo_n('Spam comments'),
            'trash_comm'  => ssinfo_n('Trashed comments'),
            'autodrafts'  => ssinfo_n('Auto-drafts older than 7 days'),
            'transients'  => ssinfo_n('Expired transients'),
            'orphan_meta' => ssinfo_n('Orphaned post meta'),
        );
    }

    public static function cleanup_counts($force = false) {
        global $wpdb;
        if (!$force) {
            $cached = get_transient('ssinfo_cleanup_counts');
            if (is_array($cached)) {
                return $cached;
            }
        }
        $cut = gmdate('Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS);
        $res = array(
            'revisions'   => (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = 'revision'"),
            'spam'        => (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->comments} WHERE comment_approved = 'spam'"),
            'trash_comm'  => (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->comments} WHERE comment_approved = 'trash'"),
            'autodrafts'  => (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_status = 'auto-draft' AND post_modified_gmt < %s", $cut)),
            'transients'  => (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d", $wpdb->esc_like('_transient_timeout_') . '%', time())),
            'orphan_meta' => (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->postmeta} pm LEFT JOIN {$wpdb->posts} p ON p.ID = pm.post_id WHERE p.ID IS NULL"),
        );
        set_transient('ssinfo_cleanup_counts', $res, 10 * MINUTE_IN_SECONDS);
        return $res;
    }

    public static function cleanup_run($items) {
        global $wpdb;
        $before = self::cleanup_counts(true);
        $done   = array();
        $cut    = gmdate('Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS);
        foreach ($items as $it) {
            switch ($it) {
                case 'revisions':
                    $wpdb->query("DELETE pm FROM {$wpdb->postmeta} pm INNER JOIN {$wpdb->posts} p ON pm.post_id = p.ID WHERE p.post_type = 'revision'");
                    $done[$it] = (int) $wpdb->query("DELETE FROM {$wpdb->posts} WHERE post_type = 'revision'");
                    break;
                case 'spam':
                case 'trash_comm':
                    $status = ($it === 'spam') ? 'spam' : 'trash';
                    $wpdb->query($wpdb->prepare("DELETE cm FROM {$wpdb->commentmeta} cm INNER JOIN {$wpdb->comments} c ON cm.comment_id = c.comment_ID WHERE c.comment_approved = %s", $status));
                    $done[$it] = (int) $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->comments} WHERE comment_approved = %s", $status));
                    break;
                case 'autodrafts':
                    $wpdb->query($wpdb->prepare("DELETE pm FROM {$wpdb->postmeta} pm INNER JOIN {$wpdb->posts} p ON pm.post_id = p.ID WHERE p.post_status = 'auto-draft' AND p.post_modified_gmt < %s", $cut));
                    $done[$it] = (int) $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->posts} WHERE post_status = 'auto-draft' AND post_modified_gmt < %s", $cut));
                    break;
                case 'transients':
                    if (function_exists('delete_expired_transients')) {
                        delete_expired_transients(true);
                    }
                    $done[$it] = $before['transients'];
                    break;
                case 'orphan_meta':
                    $done[$it] = (int) $wpdb->query("DELETE pm FROM {$wpdb->postmeta} pm LEFT JOIN {$wpdb->posts} p ON p.ID = pm.post_id WHERE p.ID IS NULL");
                    break;
            }
        }
        delete_transient('ssinfo_dbinfo');
        return array('done' => $done, 'counts' => self::cleanup_counts(true));
    }

    /* ------------------------------------------------------------------
     * Integrity & suspicious files
     * ---------------------------------------------------------------- */

    public static function integrity_core() {
        global $wp_version;
        if (function_exists('set_time_limit')) {
            @set_time_limit(120);
        }
        if (!function_exists('get_core_checksums')) {
            require_once ABSPATH . 'wp-admin/includes/update.php';
        }
        $sums = get_core_checksums($wp_version, get_locale());
        if (!is_array($sums)) {
            $sums = get_core_checksums($wp_version, 'en_US');
        }
        if (!is_array($sums)) {
            return new WP_Error('nosums', SSInfo_Helpers::t('Could not download the official checksums from wordpress.org.'));
        }
        $mod  = array();
        $miss = array();
        foreach ($sums as $file => $md5) {
            if (strpos($file, 'wp-content/') === 0) {
                continue;
            }
            $path = ABSPATH . $file;
            if (!file_exists($path)) {
                $miss[] = $file;
                continue;
            }
            if (md5_file($path) !== $md5) {
                $mod[] = $file;
            }
        }
        $extra = array();
        foreach (array('wp-admin', 'wp-includes') as $d) {
            SSInfo_Helpers::walk(ABSPATH . $d, function ($f) use (&$extra, $sums) {
                $rel = str_replace('\\', '/', substr($f->getPathname(), strlen(ABSPATH)));
                if (!isset($sums[$rel]) && count($extra) < 50) {
                    $extra[] = $rel;
                }
            }, 15, 30000);
        }
        $root = glob(ABSPATH . '*.php');
        foreach ((array) $root as $p) {
            $rel = basename($p);
            if (!isset($sums[$rel]) && $rel !== 'wp-config.php' && count($extra) < 50) {
                $extra[] = $rel;
            }
        }
        $res = array(
            'time'     => time(),
            'modified' => array_slice($mod, 0, 100),
            'missing'  => array_slice($miss, 0, 100),
            'extra'    => $extra,
            'version'  => $wp_version,
        );
        update_option('ssinfo_integrity', $res, false);
        return $res;
    }

    public static function suspicious_patterns() {
        return array(
            'eval + decode'         => '/eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i',
            'eval of request data'  => '/eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',
            'command from request'  => '/(assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',
            'decode of request data' => '/base64_decode\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',
        );
    }

    public static function suspicious_scan($days = 14) {
        if (function_exists('set_time_limit')) {
            @set_time_limit(120);
        }
        $days    = max(1, min(90, (int) $days));
        $cut     = time() - $days * DAY_IN_SECONDS;
        $pat     = self::suspicious_patterns();
        $recent  = array();
        $flagged = array();
        $own     = wp_normalize_path(SSINFO_PATH);
        $up      = wp_upload_dir();
        $dirs    = array(
            WP_CONTENT_DIR . '/plugins'    => false,
            WP_CONTENT_DIR . '/themes'     => false,
            WP_CONTENT_DIR . '/mu-plugins' => false,
            $up['basedir']                 => true,
        );
        $complete = true;
        foreach ($dirs as $dir => $is_uploads) {
            $w = SSInfo_Helpers::walk($dir, function ($f) use (&$recent, &$flagged, $cut, $pat, $own, $is_uploads) {
                if (!preg_match('/\.(php\d?|phtml|phar)$/i', $f->getFilename())) {
                    return;
                }
                $path = wp_normalize_path($f->getPathname());
                if (strpos($path, $own) === 0) {
                    return;
                }
                $mt     = (int) $f->getMTime();
                $is_new = $mt >= $cut;
                if (!$is_new && !$is_uploads) {
                    return;
                }
                $rel = str_replace(wp_normalize_path(WP_CONTENT_DIR) . '/', '', $path);
                if ($is_new && count($recent) < 200) {
                    $recent[] = array('f' => $rel, 't' => $mt);
                }
                if ($f->getSize() > 600000) {
                    return;
                }
                $c = @file_get_contents($f->getPathname());
                if (!is_string($c)) {
                    return;
                }
                foreach ($pat as $label => $re) {
                    if (preg_match($re, $c)) {
                        $flagged[] = array('f' => $rel, 't' => $mt, 'p' => $label);
                        break;
                    }
                }
            }, 12, 40000);
            if (!$w['complete']) {
                $complete = false;
            }
        }
        usort($recent, function ($a, $b) {
            return $b['t'] - $a['t'];
        });
        $res = array(
            'time'     => time(),
            'days'     => $days,
            'recent'   => array_slice($recent, 0, 60),
            'recent_n' => count($recent),
            'flagged'  => array_slice($flagged, 0, 50),
            'complete' => $complete,
        );
        update_option('ssinfo_suspicious', $res, false);
        return $res;
    }

    /* ------------------------------------------------------------------
     * Inventory: plugins, themes, largest tables, cron events
     * ---------------------------------------------------------------- */

    public static function inventory_plugins() {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $all    = get_plugins();
        $up     = get_site_transient('update_plugins');
        $active = (array) get_option('active_plugins', array());
        if (is_multisite()) {
            $active = array_merge($active, array_keys((array) get_site_option('active_sitewide_plugins', array())));
        }
        $rows = array();
        foreach ($all as $file => $d) {
            $new = '';
            if ($up && !empty($up->response[$file]->new_version)) {
                $new = $up->response[$file]->new_version;
            }
            $rows[] = array(
                'name'    => $d['Name'],
                'version' => $d['Version'],
                'author'  => wp_strip_all_tags(isset($d['AuthorName']) ? $d['AuthorName'] : ''),
                'active'  => in_array($file, $active, true),
                'new'     => $new,
            );
        }
        usort($rows, function ($a, $b) {
            if (($a['new'] !== '') !== ($b['new'] !== '')) {
                return $a['new'] !== '' ? -1 : 1;
            }
            if ($a['active'] !== $b['active']) {
                return $a['active'] ? -1 : 1;
            }
            return strcasecmp($a['name'], $b['name']);
        });
        return $rows;
    }

    public static function inventory_themes() {
        $cur    = wp_get_theme();
        $parent = $cur->parent() ? $cur->parent()->get_stylesheet() : '';
        $up     = get_site_transient('update_themes');
        $rows   = array();
        foreach (wp_get_themes() as $slug => $t) {
            $new = '';
            if ($up && !empty($up->response[$slug]['new_version'])) {
                $new = $up->response[$slug]['new_version'];
            }
            $status = ($slug === $cur->get_stylesheet()) ? 'active' : ($slug === $parent ? 'parent' : 'inactive');
            $rows[] = array('name' => $t->get('Name'), 'version' => $t->get('Version'), 'status' => $status, 'new' => $new);
        }
        return $rows;
    }

    public static function top_tables($limit = 10) {
        global $wpdb;
        $c = get_transient('ssinfo_toptables');
        if (is_array($c)) {
            return $c;
        }
        $rows = $wpdb->get_results($wpdb->prepare(
            'SELECT table_name AS n, engine AS e, table_rows AS r, (data_length + index_length) AS s FROM information_schema.TABLES WHERE table_schema = %s AND table_name LIKE %s ORDER BY (data_length + index_length) DESC LIMIT %d',
            DB_NAME,
            $wpdb->esc_like($wpdb->base_prefix) . '%',
            (int) $limit
        ));
        $out = array();
        foreach ((array) $rows as $r) {
            $out[] = array('name' => $r->n, 'engine' => (string) $r->e, 'rows' => (int) $r->r, 'size' => (float) $r->s);
        }
        set_transient('ssinfo_toptables', $out, HOUR_IN_SECONDS);
        return $out;
    }

    public static function cron_events($limit = 20) {
        $cron = function_exists('_get_cron_array') ? _get_cron_array() : array();
        $out  = array();
        if (!is_array($cron)) {
            return $out;
        }
        $scheds = wp_get_schedules();
        foreach ($cron as $ts => $hooks) {
            foreach ((array) $hooks as $hook => $events) {
                foreach ((array) $events as $ev) {
                    $s     = isset($ev['schedule']) ? $ev['schedule'] : false;
                    $out[] = array(
                        'hook'     => $hook,
                        'ts'       => (int) $ts,
                        'schedule' => $s && isset($scheds[$s]['display']) ? $scheds[$s]['display'] : ($s ? $s : ''),
                    );
                }
            }
        }
        usort($out, function ($a, $b) {
            return $a['ts'] - $b['ts'];
        });
        return array_slice($out, 0, $limit);
    }

    /* ------------------------------------------------------------------
     * Error log viewer
     * ---------------------------------------------------------------- */

    public static function log_paths() {
        $c = array();
        if (defined('WP_DEBUG_LOG') && is_string(WP_DEBUG_LOG) && WP_DEBUG_LOG !== '') {
            $c[] = WP_DEBUG_LOG;
        }
        $c[] = WP_CONTENT_DIR . '/debug.log';
        $c[] = ABSPATH . 'error_log';
        $c[] = WP_CONTENT_DIR . '/error_log';
        $ini = (string) ini_get('error_log');
        if ($ini !== '' && $ini !== 'syslog') {
            $c[] = $ini;
        }
        $found = array();
        foreach ($c as $p) {
            if (@is_file($p) && @is_readable($p) && !in_array($p, $found, true)) {
                $found[] = $p;
            }
        }
        return $found;
    }

    private static function log_label($p) {
        $abs = wp_normalize_path(ABSPATH);
        $n   = wp_normalize_path($p);
        return (strpos($n, $abs) === 0) ? substr($n, strlen($abs)) : basename($p);
    }

    public static function log_tail($lines = 80) {
        $paths = self::log_paths();
        if (!$paths) {
            return array('exists' => false);
        }
        $p    = $paths[0];
        $size = (int) @filesize($p);
        $fp   = @fopen($p, 'rb');
        if (!$fp) {
            return array('exists' => false);
        }
        $read = min($size, 65536);
        if ($read > 0) {
            fseek($fp, -$read, SEEK_END);
            $data = (string) fread($fp, $read);
        } else {
            $data = '';
        }
        fclose($fp);
        $arr = preg_split('/\r?\n/', $data);
        if ($size > $read) {
            array_shift($arr);
        }
        $arr = array_values(array_filter($arr, function ($l) {
            return trim($l) !== '';
        }));
        return array('exists' => true, 'label' => self::log_label($p), 'size' => size_format($size), 'lines' => array_slice($arr, -max(1, (int) $lines)));
    }

    public static function log_clear() {
        $paths = self::log_paths();
        if (!$paths || !is_writable($paths[0])) {
            return false;
        }
        return @file_put_contents($paths[0], '') !== false;
    }

    /* ------------------------------------------------------------------
     * Email test
     * ---------------------------------------------------------------- */

    public static function email_test($to) {
        $err = '';
        $cb  = function ($e) use (&$err) {
            $err = $e->get_error_message();
        };
        add_action('wp_mail_failed', $cb);
        $ok = wp_mail($to, '[' . wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES) . '] ' . SSInfo_Helpers::t('Test email'), SSInfo_Helpers::t('This is a test email from Server & Security Info. If you can read it, your site can send email.'));
        remove_action('wp_mail_failed', $cb);
        return array('ok' => (bool) $ok, 'error' => $err);
    }
}
