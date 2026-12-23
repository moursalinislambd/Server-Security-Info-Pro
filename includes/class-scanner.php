<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Security / health scanner. Checks are grouped, run on demand (AJAX / cron / WP-CLI)
 * and cached. A check never reports "good" when the underlying request failed:
 * it reports "unknown" instead.
 */
class SSInfo_Scanner {

    const OPT_CACHE   = 'ssinfo_scan';
    const OPT_SUMMARY = 'ssinfo_summary';
    const OPT_IGNORED = 'ssinfo_ignored';

    public static function groups() {
        return array(
            'core'     => ssinfo_n('WordPress & updates'),
            'perf'     => ssinfo_n('Performance & resources'),
            'exposure' => ssinfo_n('Exposure & enumeration'),
            'headers'  => ssinfo_n('Headers & delivery'),
            'files'    => ssinfo_n('Files & permissions'),
            'accounts' => ssinfo_n('Accounts & protection'),
            'vuln'     => ssinfo_n('Known vulnerabilities'),
            'dns'      => ssinfo_n('SSL & email DNS'),
        );
    }

    /* ------------------------------------------------------------------
     * Running & caching
     * ---------------------------------------------------------------- */

    public static function run_group($group) {
        $groups = self::groups();
        if (!isset($groups[$group])) {
            return array();
        }
        if (function_exists('set_time_limit')) {
            @set_time_limit(90);
        }
        $method = 'g_' . $group;
        try {
            $checks = self::$method();
        } catch (\Throwable $e) {
            $checks = array(self::c($group . '_error', 'unknown', ssinfo_n('Scan error'), ssinfo_n('This group could not be scanned: %s'), array($e->getMessage())));
        }
        $cache         = get_option(self::OPT_CACHE, array());
        $cache         = is_array($cache) ? $cache : array();
        $cache[$group] = array('time' => time(), 'checks' => $checks);
        update_option(self::OPT_CACHE, $cache, false);
        self::update_summary();
        return $checks;
    }

    public static function run_all() {
        foreach (array_keys(self::groups()) as $g) {
            self::run_group($g);
        }
        return self::summary();
    }

    public static function ignored() {
        $i = get_option(self::OPT_IGNORED, array());
        return is_array($i) ? $i : array();
    }

    public static function set_ignored($id, $on) {
        $list = self::ignored();
        $list = array_values(array_diff($list, array($id)));
        if ($on) {
            $list[] = $id;
        }
        update_option(self::OPT_IGNORED, array_values(array_unique($list)), false);
        self::update_summary();
    }

    public static function calc($cache, $ign) {
        $n    = array('bad' => 0, 'warn' => 0, 'good' => 0, 'unknown' => 0, 'info' => 0, 'ignored' => 0);
        $loss = 0;
        $time = 0;
        $done = 0;
        foreach (array_keys(self::groups()) as $g) {
            if (!isset($cache[$g])) {
                continue;
            }
            $done++;
            $time = max($time, (int) $cache[$g]['time']);
            foreach ($cache[$g]['checks'] as $c) {
                if (in_array($c['id'], $ign, true)) {
                    $n['ignored']++;
                    continue;
                }
                $st = $c['status'];
                $n[$st] = isset($n[$st]) ? $n[$st] + 1 : 1;
                $w      = isset($c['weight']) && $c['weight'] !== null ? (int) $c['weight'] : 8;
                if ($st === 'bad') {
                    $loss += $w;
                } elseif ($st === 'warn') {
                    $loss += (int) round($w * 0.4);
                }
            }
        }
        return array(
            'score'    => $done ? max(0, 100 - $loss) : null,
            'counts'   => $n,
            'time'     => $time,
            'complete' => ($done === count(self::groups())),
        );
    }

    public static function update_summary() {
        $cache = get_option(self::OPT_CACHE, array());
        $sum   = self::calc(is_array($cache) ? $cache : array(), self::ignored());
        update_option(self::OPT_SUMMARY, $sum, true);
        if (!empty($sum['complete']) && $sum['score'] !== null) {
            self::push_history((int) $sum['score']);
        }
        return $sum;
    }

    private static function push_history($score) {
        $h    = get_option('ssinfo_score_history', array());
        $h    = is_array($h) ? $h : array();
        $last = $h ? end($h) : null;
        if (!$last || (int) $last[1] !== $score || time() - (int) $last[0] > 6 * HOUR_IN_SECONDS) {
            $h[] = array(time(), $score);
            if (count($h) > 90) {
                $h = array_slice($h, -90);
            }
            update_option('ssinfo_score_history', $h, false);
        }
    }

    public static function history() {
        $h = get_option('ssinfo_score_history', array());
        return is_array($h) ? $h : array();
    }

    public static function summary() {
        $s = get_option(self::OPT_SUMMARY, array());
        return is_array($s) && isset($s['score']) ? $s : array('score' => null, 'counts' => array(), 'time' => 0, 'complete' => false);
    }

    public static function raw_checks() {
        $cache = get_option(self::OPT_CACHE, array());
        $all   = array();
        if (is_array($cache)) {
            foreach (array_keys(self::groups()) as $g) {
                if (isset($cache[$g])) {
                    foreach ($cache[$g]['checks'] as $c) {
                        $c['group'] = $g;
                        $all[]      = $c;
                    }
                }
            }
        }
        return $all;
    }

    public static function status_level($score) {
        if ($score === null) {
            return 'unknown';
        }
        return $score >= 85 ? 'good' : ($score >= 60 ? 'warn' : 'bad');
    }

    /** Translate one stored check for output. */
    public static function export_check($c, $ign = null) {
        $ign = $ign === null ? self::ignored() : $ign;
        return array(
            'id'      => $c['id'],
            'group'   => isset($c['group']) ? $c['group'] : '',
            'status'  => $c['status'],
            'title'   => SSInfo_Helpers::fmt($c['title'], isset($c['title_args']) ? $c['title_args'] : array()),
            'detail'  => $c['detail'] !== '' ? SSInfo_Helpers::fmt($c['detail'], $c['args']) : '',
            'why'     => $c['why'] !== '' ? SSInfo_Helpers::t($c['why']) : '',
            'how'     => $c['how'] !== '' ? SSInfo_Helpers::t($c['how']) : '',
            'fix'     => $c['fix'],
            'weight'  => $c['weight'],
            'ignored' => in_array($c['id'], $ign, true),
        );
    }

    public static function export() {
        $cache = get_option(self::OPT_CACHE, array());
        $cache = is_array($cache) ? $cache : array();
        $ign   = self::ignored();
        $out   = array();
        $times = array();
        foreach (self::raw_checks() as $c) {
            $out[] = self::export_check($c, $ign);
        }
        foreach ($cache as $g => $d) {
            $times[$g] = (int) $d['time'];
        }
        $labels = array();
        foreach (self::groups() as $g => $l) {
            $labels[$g] = SSInfo_Helpers::t($l);
        }
        return array(
            'checks'  => $out,
            'times'   => $times,
            'groups'  => $labels,
            'summary' => self::calc($cache, $ign),
        );
    }

    /* ------------------------------------------------------------------
     * Check factory
     * ---------------------------------------------------------------- */

    private static function c($id, $status, $title, $detail = '', $args = array(), $o = array()) {
        $d = array(
            'id'         => $id,
            'status'     => $status, // good | warn | bad | unknown | info
            'title'      => $title,
            'title_args' => array(),
            'detail'     => $detail,
            'args'       => $args,
            'why'        => '',
            'how'        => '',
            'fix'        => '',
            'weight'     => null,
        );
        return array_merge($d, $o);
    }

    private static function plugin_dirs_active() {
        $active = (array) get_option('active_plugins', array());
        if (is_multisite()) {
            $active = array_merge($active, array_keys((array) get_site_option('active_sitewide_plugins', array())));
        }
        $dirs = array();
        foreach ($active as $file) {
            $dirs[] = strpos($file, '/') !== false ? dirname($file) : basename($file, '.php');
        }
        return $dirs;
    }

    private static function plugin_names($files, $all) {
        $names = array();
        foreach ($files as $f) {
            $names[] = isset($all[$f]['Name']) ? $all[$f]['Name'] : $f;
        }
        return $names;
    }

    private static function list_short($items, $max = 5) {
        $items = array_values($items);
        $txt   = implode(', ', array_slice($items, 0, $max));
        if (count($items) > $max) {
            $txt .= ' +' . (count($items) - $max);
        }
        return $txt;
    }

    /* ------------------------------------------------------------------
     * GROUP: core
     * ---------------------------------------------------------------- */

    private static function g_core() {
        global $wpdb;
        $o = array();
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        // PHP version.
        if (!function_exists('wp_check_php_version')) {
            require_once ABSPATH . 'wp-admin/includes/misc.php';
        }
        $res = function_exists('wp_check_php_version') ? wp_check_php_version() : false;
        if (is_array($res)) {
            $st = empty($res['is_secure']) ? 'bad' : (empty($res['is_supported']) ? 'warn' : 'good');
        } else {
            $st = version_compare(PHP_VERSION, '8.1', '<') ? 'warn' : 'good';
        }
        $o[] = self::c('php_version', $st, ssinfo_n('PHP version'),
            $st === 'good' ? ssinfo_n('PHP %s is supported.') : ssinfo_n('PHP %s is old or no longer receives security updates.'),
            array(PHP_VERSION),
            array(
                'weight' => 12,
                'why'    => ssinfo_n('Old PHP versions no longer get security fixes and are slower.'),
                'how'    => ssinfo_n('Ask your host to switch to a currently supported PHP version (cPanel: MultiPHP Manager), then test your site.'),
            )
        );

        // WordPress core update.
        $uc  = get_site_transient('update_core');
        $new = '';
        if ($uc && !empty($uc->updates[0]) && isset($uc->updates[0]->response) && $uc->updates[0]->response === 'upgrade') {
            $new = isset($uc->updates[0]->current) ? $uc->updates[0]->current : '?';
        }
        if (!$uc) {
            $o[] = self::c('wp_core', 'unknown', ssinfo_n('WordPress core'), ssinfo_n('Update information is not available yet. Open Dashboard → Updates once.'));
        } else {
            $o[] = self::c('wp_core', $new ? 'bad' : 'good', ssinfo_n('WordPress core'),
                $new ? ssinfo_n('WordPress %s is available (you run %s).') : ssinfo_n('WordPress %s is up to date.'),
                $new ? array($new, get_bloginfo('version')) : array(get_bloginfo('version')),
                array(
                    'weight' => 8,
                    'why'    => ssinfo_n('Updates fix security holes that attackers actively exploit.'),
                    'how'    => ssinfo_n('Take a backup, then update from Dashboard → Updates.'),
                )
            );
        }

        // Plugin updates.
        $up   = get_site_transient('update_plugins');
        $all  = get_plugins();
        if (!$up) {
            $o[] = self::c('plugin_updates', 'unknown', ssinfo_n('Plugin updates'), ssinfo_n('Update information is not available yet. Open Dashboard → Updates once.'));
        } else {
            $files = !empty($up->response) ? array_keys((array) $up->response) : array();
            $cnt   = count($files);
            $st    = $cnt === 0 ? 'good' : ($cnt >= 5 ? 'bad' : 'warn');
            $o[]   = self::c('plugin_updates', $st, ssinfo_n('Plugin updates'),
                $cnt ? ssinfo_n('%s plugin update(s) pending: %s') : ssinfo_n('All plugins are up to date.'),
                $cnt ? array($cnt, self::list_short(self::plugin_names($files, $all))) : array(),
                array(
                    'weight' => 6,
                    'why'    => ssinfo_n('Outdated plugins are the most common way WordPress sites get hacked.'),
                    'how'    => ssinfo_n('Take a backup, then update from Dashboard → Updates.'),
                )
            );
        }

        // Theme updates.
        $ut = get_site_transient('update_themes');
        if (!$ut) {
            $o[] = self::c('theme_updates', 'unknown', ssinfo_n('Theme updates'), ssinfo_n('Update information is not available yet. Open Dashboard → Updates once.'));
        } else {
            $cnt = !empty($ut->response) ? count((array) $ut->response) : 0;
            $o[] = self::c('theme_updates', $cnt ? 'warn' : 'good', ssinfo_n('Theme updates'),
                $cnt ? ssinfo_n('%s theme update(s) pending.') : ssinfo_n('All themes are up to date.'),
                $cnt ? array($cnt) : array(),
                array(
                    'weight' => 5,
                    'why'    => ssinfo_n('Outdated themes can contain known vulnerabilities.'),
                    'how'    => ssinfo_n('Take a backup, then update from Dashboard → Updates.'),
                )
            );
        }

        // Inactive plugins.
        $active   = (array) get_option('active_plugins', array());
        if (is_multisite()) {
            $active = array_merge($active, array_keys((array) get_site_option('active_sitewide_plugins', array())));
        }
        $inactive = array_diff(array_keys($all), $active);
        $o[]      = self::c('inactive_plugins', count($inactive) ? 'warn' : 'good', ssinfo_n('Inactive plugins'),
            count($inactive) ? ssinfo_n('%s inactive plugin(s) installed: %s') : ssinfo_n('No inactive plugins.'),
            count($inactive) ? array(count($inactive), self::list_short(self::plugin_names($inactive, $all))) : array(),
            array(
                'weight' => 4,
                'why'    => ssinfo_n('Deactivated plugins can still contain code that attackers can reach.'),
                'how'    => ssinfo_n('Delete plugins you do not use (Plugins → Installed Plugins → Delete).'),
            )
        );

        // HTTPS.
        $https = (strpos(home_url(), 'https://') === 0);
        $o[]   = self::c('https', $https ? 'good' : 'bad', ssinfo_n('HTTPS'),
            $https ? ssinfo_n('Your site address uses HTTPS.') : ssinfo_n('Your site address does not use HTTPS.'),
            array(),
            array(
                'weight' => 12,
                'why'    => ssinfo_n('Without HTTPS, logins and form data travel in plain text and browsers show a warning.'),
                'how'    => ssinfo_n('Install an SSL certificate (many hosts include a free one), then set both addresses to https:// in Settings → General.'),
            )
        );

        // Debug.
        $dbg     = defined('WP_DEBUG') && WP_DEBUG;
        $display = !defined('WP_DEBUG_DISPLAY') || WP_DEBUG_DISPLAY;
        $prod    = function_exists('wp_get_environment_type') ? (wp_get_environment_type() === 'production') : true;
        if ($dbg && $display) {
            $o[] = self::c('wp_debug', $prod ? 'bad' : 'warn', ssinfo_n('Debug mode'), ssinfo_n('WP_DEBUG is on and errors are shown on screen.'), array(), array(
                'weight' => 8,
                'why'    => ssinfo_n('Visible errors can reveal file paths and database details to visitors.'),
                'how'    => ssinfo_n('In wp-config.php set WP_DEBUG_DISPLAY to false (and WP_DEBUG to false on a live site).'),
            ));
        } elseif ($dbg) {
            $o[] = self::c('wp_debug', 'warn', ssinfo_n('Debug mode'), ssinfo_n('WP_DEBUG is on, but errors are hidden from visitors.'), array(), array(
                'weight' => 3,
                'why'    => ssinfo_n('Debug logging slows the site and the log file can grow very large.'),
                'how'    => ssinfo_n('Turn WP_DEBUG off when you finish troubleshooting.'),
            ));
        } else {
            $o[] = self::c('wp_debug', 'good', ssinfo_n('Debug mode'), ssinfo_n('WP_DEBUG is off.'));
        }

        // PHP display_errors.
        $de = strtolower((string) ini_get('display_errors'));
        $on = in_array($de, array('1', 'on', 'true', 'yes', 'stdout'), true);
        $o[] = self::c('display_errors', ($on && $prod) ? 'warn' : 'good', ssinfo_n('PHP display_errors'),
            ($on && $prod) ? ssinfo_n('PHP is set to print errors on screen.') : ssinfo_n('PHP does not print errors on screen.'),
            array(),
            array(
                'weight' => 5,
                'why'    => ssinfo_n('Visible errors can reveal file paths and database details to visitors.'),
                'how'    => ssinfo_n('Set display_errors = Off in php.ini or in your hosting PHP settings.'),
            )
        );

        // File editor.
        $fe  = defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT;
        $o[] = self::c('file_edit', $fe ? 'good' : 'warn', ssinfo_n('Theme & plugin file editor'),
            $fe ? ssinfo_n('The built-in file editor is disabled.') : ssinfo_n('The built-in file editor is enabled.'),
            array(),
            array(
                'weight' => 6,
                'fix'    => 'file_edit',
                'why'    => ssinfo_n('If an attacker gets an admin login, the editor lets them inject code in seconds.'),
                'how'    => ssinfo_n('Turn on "Disable file editor" in the Hardening tab.'),
            )
        );

        // Database prefix.
        $o[] = self::c('db_prefix', $wpdb->base_prefix === 'wp_' ? 'warn' : 'good', ssinfo_n('Database table prefix'),
            $wpdb->base_prefix === 'wp_' ? ssinfo_n('The default prefix wp_ is used.') : ssinfo_n('A custom prefix is used.'),
            array(),
            array(
                'weight' => 2,
                'why'    => ssinfo_n('A default prefix makes some automated SQL attacks slightly easier.'),
                'how'    => ssinfo_n('Use a custom prefix on new installs. Changing it on a live site needs a full backup and care.'),
            )
        );

        // Database server version.
        $ver   = $wpdb->db_version();
        $info  = method_exists($wpdb, 'db_server_info') ? (string) $wpdb->db_server_info() : '';
        $maria = stripos($info, 'mariadb') !== false;
        $old   = $maria ? version_compare($ver, '10.3', '<') : version_compare($ver, '5.7', '<');
        $o[]   = self::c('db_version', $old ? 'warn' : 'good', ssinfo_n('Database server'),
            $old ? ssinfo_n('%s %s is outdated.') : ssinfo_n('%s %s is fine.'),
            array($maria ? 'MariaDB' : 'MySQL', $ver),
            array(
                'weight' => 4,
                'why'    => ssinfo_n('Old database versions miss security and performance fixes.'),
                'how'    => ssinfo_n('Ask your host to upgrade the database server.'),
            )
        );

        return $o;
    }

    /* ------------------------------------------------------------------
     * GROUP: perf
     * ---------------------------------------------------------------- */

    private static function g_perf() {
        global $wpdb;
        $o = array();

        // Memory limit.
        $lim   = (string) ini_get('memory_limit');
        $bytes = wp_convert_hr_to_bytes($lim);
        $st    = ($bytes === -1 || $bytes >= 256 * MB_IN_BYTES) ? 'good' : ($bytes >= 128 * MB_IN_BYTES ? 'good' : ($bytes >= 64 * MB_IN_BYTES ? 'warn' : 'bad'));
        $o[]   = self::c('memory_limit', $st, ssinfo_n('PHP memory limit'),
            $st === 'good' ? ssinfo_n('Memory limit is %s.') : ssinfo_n('Memory limit is only %s.'),
            array($lim),
            array(
                'weight' => 5,
                'why'    => ssinfo_n('Low memory causes white screens and failed updates with larger plugins.'),
                'how'    => ssinfo_n('Raise memory_limit to at least 128M (256M for WooCommerce/page builders) in your hosting PHP settings.'),
            )
        );

        // max_input_vars.
        $miv = (int) ini_get('max_input_vars');
        $o[] = self::c('max_input_vars', $miv >= 3000 ? 'good' : 'warn', ssinfo_n('PHP max_input_vars'),
            ssinfo_n('max_input_vars is %s.'), array($miv),
            array(
                'weight' => 3,
                'why'    => ssinfo_n('A low value silently drops fields when saving large menus or builder pages.'),
                'how'    => ssinfo_n('Set max_input_vars to 3000 or more in your hosting PHP settings.'),
            )
        );

        // Extensions.
        $required = array('curl', 'mbstring', 'openssl', 'json', 'xml');
        $suggest  = array('zip', 'intl', 'exif');
        $missing_r = array();
        $missing_s = array();
        foreach ($required as $e) {
            if (!extension_loaded($e)) {
                $missing_r[] = $e;
            }
        }
        foreach ($suggest as $e) {
            if (!extension_loaded($e)) {
                $missing_s[] = $e;
            }
        }
        if (!extension_loaded('gd') && !extension_loaded('imagick')) {
            $missing_s[] = 'gd/imagick';
        }
        $miss = array_merge($missing_r, $missing_s);
        $o[]  = self::c('php_ext', $missing_r ? 'bad' : ($missing_s ? 'warn' : 'good'), ssinfo_n('PHP extensions'),
            $miss ? ssinfo_n('Missing: %s') : ssinfo_n('All important extensions are loaded.'),
            $miss ? array(implode(', ', $miss)) : array(),
            array(
                'weight' => 6,
                'why'    => ssinfo_n('Missing extensions break updates, image editing, translations or backups.'),
                'how'    => ssinfo_n('Enable the missing extensions in your hosting PHP settings (cPanel: Select PHP Version → Extensions).'),
            )
        );

        // OPcache.
        $oc  = extension_loaded('Zend OPcache') && (bool) ini_get('opcache.enable');
        $o[] = self::c('opcache', $oc ? 'good' : 'warn', ssinfo_n('OPcache'),
            $oc ? ssinfo_n('OPcache is enabled.') : ssinfo_n('OPcache does not look enabled.'),
            array(),
            array(
                'weight' => 4,
                'why'    => ssinfo_n('OPcache keeps compiled PHP in memory and makes WordPress noticeably faster.'),
                'how'    => ssinfo_n('Enable OPcache in your hosting PHP settings.'),
            )
        );

        // Object cache.
        $ext = function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache();
        $o[] = self::c('object_cache', $ext ? 'good' : 'info', ssinfo_n('Persistent object cache'),
            $ext ? ssinfo_n('A persistent object cache (Redis/Memcached) is active.') : ssinfo_n('No persistent object cache detected. Helpful for busy or WooCommerce sites.'));

        // Autoloaded options.
        $vals = function_exists('wp_autoload_values_to_autoload') ? wp_autoload_values_to_autoload() : array('yes');
        $ph   = implode(',', array_fill(0, count($vals), '%s'));
        $size = $wpdb->get_var($wpdb->prepare("SELECT SUM(LENGTH(option_value)) FROM {$wpdb->options} WHERE autoload IN ($ph)", $vals));
        if ($size === null) {
            $o[] = self::c('autoload', 'unknown', ssinfo_n('Autoloaded options'), ssinfo_n('Could not read the options table.'));
        } else {
            $size = (int) $size;
            $st   = $size < 800000 ? 'good' : ($size < 3000000 ? 'warn' : 'bad');
            $top  = array();
            if ($st !== 'good') {
                $rows = $wpdb->get_results($wpdb->prepare("SELECT option_name, LENGTH(option_value) AS s FROM {$wpdb->options} WHERE autoload IN ($ph) ORDER BY s DESC LIMIT 3", $vals));
                foreach ((array) $rows as $r) {
                    $top[] = $r->option_name . ' (' . size_format((int) $r->s) . ')';
                }
            }
            $o[] = self::c('autoload', $st, ssinfo_n('Autoloaded options'),
                $top ? ssinfo_n('Autoloaded data is %s. Largest: %s') : ssinfo_n('Autoloaded data is %s.'),
                $top ? array(size_format($size), implode(', ', $top)) : array(size_format($size)),
                array(
                    'weight' => 5,
                    'why'    => ssinfo_n('Autoloaded options are loaded on every page view. Large data slows every request.'),
                    'how'    => ssinfo_n('Remove leftovers of deleted plugins (the largest options are listed) or ask the plugin author to stop autoloading them.'),
                )
            );
        }

        // WP-Cron.
        $cron = function_exists('_get_cron_array') ? _get_cron_array() : array();
        $over = 0;
        if (is_array($cron)) {
            foreach ($cron as $ts => $hooks) {
                if ((int) $ts < time() - 900) {
                    $over += count($hooks);
                }
            }
        }
        $dis = defined('DISABLE_WP_CRON') && DISABLE_WP_CRON;
        $o[] = self::c('wp_cron', $over > 5 ? 'warn' : 'good', ssinfo_n('WP-Cron'),
            $over > 5 ? ssinfo_n('%s scheduled tasks are overdue.') : ssinfo_n('Scheduled tasks are running on time.'),
            $over > 5 ? array($over) : array(),
            array(
                'weight' => 4,
                'why'    => ssinfo_n('Overdue tasks mean backups, updates, scheduled posts and this plugin monitor may not run.'),
                'how'    => $dis ? ssinfo_n('DISABLE_WP_CRON is on: make sure a real server cron calls wp-cron.php every few minutes.') : ssinfo_n('Visit the site regularly or add a real server cron job that calls wp-cron.php every 5 minutes.'),
            )
        );

        // Disk space (server partition).
        if (SSInfo_Helpers::fn_ok('disk_free_space') && SSInfo_Helpers::fn_ok('disk_total_space')) {
            $tot  = @disk_total_space(ABSPATH);
            $free = @disk_free_space(ABSPATH);
            if ($tot > 0 && $free !== false) {
                $pct = round(($free / $tot) * 100, 1);
                $st  = $pct < 5 ? 'bad' : ($pct < 15 ? 'warn' : 'good');
                $o[] = self::c('disk_free', $st, ssinfo_n('Free disk space'), ssinfo_n('%s free on the server disk (%s%%).'), array(size_format($free), $pct), array(
                    'weight' => 8,
                    'why'    => ssinfo_n('A full disk breaks uploads, backups, caching and can corrupt the database.'),
                    'how'    => ssinfo_n('Delete old backups/logs and unused media, or upgrade your hosting plan.'),
                ));
            }
        }

        return $o;
    }

    /* ------------------------------------------------------------------
     * GROUP: exposure (HTTP checks, parallel but throttled)
     * ---------------------------------------------------------------- */

    private static function sensitive_paths() {
        return array(
            '/.env'                => 'env',
            '/.git/HEAD'           => 'git',
            '/wp-config.php.bak'   => 'php',
            '/wp-config.php.old'   => 'php',
            '/wp-config.php~'      => 'php',
            '/backup.sql'          => 'sql',
            '/db.sql'              => 'sql',
            '/database.sql'        => 'sql',
            '/backup.zip'          => 'zip',
            '/site.zip'            => 'zip',
            '/phpinfo.php'         => 'info',
            '/info.php'            => 'info',
            '/error_log'           => 'log',
        );
    }

    private static function validate_sensitive($type, $body) {
        switch ($type) {
            case 'env':
                return (bool) preg_match('/^[A-Z][A-Z0-9_]+\s*=/m', $body);
            case 'git':
                return strpos(ltrim($body), 'ref:') === 0;
            case 'php':
                return stripos($body, '<?php') !== false || stripos($body, 'DB_PASSWORD') !== false;
            case 'sql':
                return stripos($body, 'CREATE TABLE') !== false || stripos($body, 'INSERT INTO') !== false || stripos($body, 'MySQL dump') !== false;
            case 'zip':
                return substr($body, 0, 2) === 'PK';
            case 'info':
                return stripos($body, 'phpinfo()') !== false || stripos($body, 'PHP Version') !== false;
            case 'log':
                return stripos($body, '<html') === false && (stripos($body, 'PHP ') !== false || stripos($body, 'Stack trace') !== false);
        }
        return false;
    }

    private static function g_exposure() {
        $o    = array();
        $home = home_url('/');
        $reqs = array();

        $reqs['rest']  = array('url' => home_url('/wp-json/wp/v2/users'), 'max_bytes' => 100000);
        $reqs['rest2'] = array('url' => add_query_arg('rest_route', '/wp/v2/users', $home), 'max_bytes' => 100000);
        $reqs['smap']  = array('url' => home_url('/wp-sitemap-users-1.xml'), 'max_bytes' => 2048);
        $ids           = get_users(array('fields' => 'ID', 'number' => 3, 'orderby' => 'ID'));
        foreach ((array) $ids as $id) {
            $reqs['author_' . $id] = array('url' => add_query_arg('author', (int) $id, $home), 'type' => 'HEAD');
        }
        $reqs['xmlrpc'] = array(
            'url'     => site_url('/xmlrpc.php'),
            'type'    => 'POST',
            'headers' => array('Content-Type' => 'text/xml'),
            'data'    => '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>',
            'max_bytes' => 20000,
        );
        $up = wp_upload_dir();
        $reqs['dir_uploads'] = array('url' => trailingslashit($up['baseurl']), 'max_bytes' => 8192);
        $reqs['dir_plugins'] = array('url' => trailingslashit(plugins_url()), 'max_bytes' => 8192);
        $reqs['dir_themes']  = array('url' => trailingslashit(get_theme_root_uri()), 'max_bytes' => 8192);
        $reqs['baseline']    = array('url' => untrailingslashit(home_url()) . '/ssinfo-' . wp_generate_password(8, false, false) . '-missing.txt', 'max_bytes' => 2048);
        $sens                = self::sensitive_paths();
        foreach ($sens as $p => $t) {
            $reqs['s:' . $p] = array('url' => untrailingslashit(home_url()) . $p, 'max_bytes' => 4096);
        }
        $log_exists = file_exists(WP_CONTENT_DIR . '/debug.log');
        if ($log_exists) {
            $reqs['debuglog'] = array('url' => content_url('/debug.log'), 'max_bytes' => 2048);
        }
        $reqs['readme'] = array('url' => home_url('/readme.html'), 'max_bytes' => 4096);

        $r = SSInfo_Helpers::http_multi($reqs, 6, 4);

        // --- Author archives redirect (/?author=N).
        $users   = array();
        $reached = false;
        $vuln    = false;
        foreach ((array) $ids as $id) {
            $x = $r['author_' . $id];
            if ($x['code'] > 0) {
                $reached = true;
            }
            $loc = isset($x['headers']['location']) ? $x['headers']['location'] : '';
            if ($loc && preg_match('#/author/([^/?]+)#i', $loc, $m)) {
                $vuln    = true;
                $users[] = rawurldecode($m[1]);
            }
        }
        $st = $vuln ? 'bad' : ($reached ? 'good' : 'unknown');
        $o[] = self::c('enum_author', $st, ssinfo_n('Username leak: /?author=N'),
            $vuln ? ssinfo_n('Usernames can be discovered: %s') : ($reached ? ssinfo_n('Author ID redirects do not reveal usernames.') : ssinfo_n('Could not check (the site did not answer its own requests).')),
            $vuln ? array(implode(', ', array_unique($users))) : array(),
            array(
                'weight' => 8,
                'fix'    => 'block_author_enum',
                'why'    => ssinfo_n('Knowing real usernames halves the work of a password-guessing attack.'),
                'how'    => ssinfo_n('Turn on "Block username enumeration" in the Hardening tab.'),
            )
        );

        // --- REST users endpoint.
        $found = array();
        $rest_reached = false;
        foreach (array('rest', 'rest2') as $k) {
            $x = $r[$k];
            if ($x['code'] > 0) {
                $rest_reached = true;
            }
            if ($x['code'] === 200) {
                $json = json_decode($x['body'], true);
                if (is_array($json)) {
                    foreach ($json as $u) {
                        if (is_array($u) && !empty($u['slug'])) {
                            $found[] = $u['slug'];
                        }
                    }
                }
            }
        }
        $found = array_values(array_unique($found));
        $o[]   = self::c('enum_rest', $found ? 'bad' : ($rest_reached ? 'good' : 'unknown'), ssinfo_n('Username leak: REST API users'),
            $found ? ssinfo_n('The REST API lists %s user(s): %s') : ($rest_reached ? ssinfo_n('The REST API does not list users to visitors.') : ssinfo_n('Could not check (the site did not answer its own requests).')),
            $found ? array(count($found), self::list_short($found, 8)) : array(),
            array(
                'weight' => 8,
                'fix'    => 'block_author_enum',
                'why'    => ssinfo_n('Knowing real usernames halves the work of a password-guessing attack.'),
                'how'    => ssinfo_n('Turn on "Block username enumeration" in the Hardening tab.'),
            )
        );

        // --- Sitemap users.
        $x   = $r['smap'];
        $sm  = ($x['code'] === 200 && (stripos($x['body'], '<urlset') !== false || stripos(isset($x['headers']['content-type']) ? $x['headers']['content-type'] : '', 'xml') !== false));
        $o[] = self::c('enum_sitemap', $sm ? 'warn' : ($x['code'] > 0 ? 'good' : 'unknown'), ssinfo_n('Username leak: user sitemap'),
            $sm ? ssinfo_n('wp-sitemap-users-1.xml is public and lists author pages.') : ($x['code'] > 0 ? ssinfo_n('The user sitemap is not public.') : ssinfo_n('Could not check (the site did not answer its own requests).')),
            array(),
            array(
                'weight' => 4,
                'fix'    => 'block_author_enum',
                'why'    => ssinfo_n('Author page URLs contain usernames.'),
                'how'    => ssinfo_n('Turn on "Block username enumeration" in the Hardening tab.'),
            )
        );

        // --- XML-RPC.
        $x   = $r['xmlrpc'];
        $en  = ($x['code'] === 200 && stripos($x['body'], '<fault>') === false && stripos($x['body'], 'wp.getUsersBlogs') !== false);
        $o[] = self::c('xmlrpc', $en ? 'warn' : ($x['code'] > 0 ? 'good' : 'unknown'), ssinfo_n('XML-RPC'),
            $en ? ssinfo_n('xmlrpc.php is active. It is a common target for brute-force attacks.') : ($x['code'] > 0 ? ssinfo_n('XML-RPC is disabled or blocked.') : ssinfo_n('Could not check (the site did not answer its own requests).')),
            array(),
            array(
                'weight' => 5,
                'fix'    => 'disable_xmlrpc',
                'why'    => ssinfo_n('XML-RPC allows many password guesses in one request. Most sites do not need it.'),
                'how'    => ssinfo_n('Turn on "Disable XML-RPC" in the Hardening tab. Keep it on only if you use Jetpack, the WordPress mobile app or remote publishing.'),
            )
        );

        // --- Directory listing.
        $exposed = array();
        $dr      = false;
        foreach (array('uploads', 'plugins', 'themes') as $d) {
            $x = $r['dir_' . $d];
            if ($x['code'] > 0) {
                $dr = true;
            }
            if ($x['code'] === 200 && (stripos($x['body'], 'Index of') !== false || stripos($x['body'], 'Directory listing for') !== false)) {
                $exposed[] = $d;
            }
        }
        $o[] = self::c('dir_listing', $exposed ? 'bad' : ($dr ? 'good' : 'unknown'), ssinfo_n('Directory listing'),
            $exposed ? ssinfo_n('Folder contents are public: %s') : ($dr ? ssinfo_n('Folder listing is off for uploads, plugins and themes.') : ssinfo_n('Could not check (the site did not answer its own requests).')),
            $exposed ? array(implode(', ', $exposed)) : array(),
            array(
                'weight' => 10,
                'fix'    => 'block_files',
                'why'    => ssinfo_n('Anyone can browse and download every file in an exposed folder.'),
                'how'    => ssinfo_n('Turn on "Protect sensitive files and folders" in the Hardening tab (Apache/LiteSpeed), or add autoindex off in Nginx.'),
            )
        );

        // --- Sensitive files.
        if ($r['baseline']['code'] === 200) {
            $o[] = self::c('sensitive_files', 'unknown', ssinfo_n('Sensitive files'), ssinfo_n('Skipped: the server answers 200 for missing URLs, so results would be unreliable.'));
        } elseif ($r['baseline']['code'] === 0) {
            $o[] = self::c('sensitive_files', 'unknown', ssinfo_n('Sensitive files'), ssinfo_n('Could not check (the site did not answer its own requests).'));
        } else {
            $hit = array();
            foreach ($sens as $p => $t) {
                $x = $r['s:' . $p];
                if ($x['code'] === 200 && self::validate_sensitive($t, $x['body'])) {
                    $hit[] = $p;
                }
            }
            $o[] = self::c('sensitive_files', $hit ? 'bad' : 'good', ssinfo_n('Sensitive files'),
                $hit ? ssinfo_n('Publicly downloadable: %s') : ssinfo_n('No backups, .env, .git or phpinfo files found at common locations.'),
                $hit ? array(implode(', ', $hit)) : array(),
                array(
                    'weight' => 15,
                    'fix'    => 'block_files',
                    'why'    => ssinfo_n('These files can contain passwords, database dumps or your full source code.'),
                    'how'    => ssinfo_n('Delete the listed files from the server now. Then turn on "Protect sensitive files and folders" in the Hardening tab.'),
                )
            );
        }

        // --- debug.log.
        if ($log_exists) {
            $x   = $r['debuglog'];
            $pub = ($x['code'] === 200);
            $o[] = self::c('debug_log', $pub ? 'bad' : ($x['code'] > 0 ? 'good' : 'unknown'), ssinfo_n('debug.log file'),
                $pub ? ssinfo_n('wp-content/debug.log is publicly downloadable.') : ($x['code'] > 0 ? ssinfo_n('debug.log exists but is not public.') : ssinfo_n('Could not check (the site did not answer its own requests).')),
                array(),
                array(
                    'weight' => 12,
                    'fix'    => 'block_files',
                    'why'    => ssinfo_n('Logs can reveal file paths, plugin errors and sometimes personal data.'),
                    'how'    => ssinfo_n('Delete debug.log and turn on "Protect sensitive files and folders" in the Hardening tab.'),
                )
            );
        } else {
            $o[] = self::c('debug_log', 'good', ssinfo_n('debug.log file'), ssinfo_n('No debug.log file found.'));
        }

        // --- readme.html version disclosure.
        $x   = $r['readme'];
        $dis = ($x['code'] === 200 && stripos($x['body'], 'WordPress') !== false);
        $o[] = self::c('readme_html', $dis ? 'warn' : ($x['code'] > 0 ? 'good' : 'unknown'), ssinfo_n('readme.html'),
            $dis ? ssinfo_n('readme.html is public and reveals your WordPress version.') : ($x['code'] > 0 ? ssinfo_n('readme.html is not public.') : ssinfo_n('Could not check (the site did not answer its own requests).')),
            array(),
            array(
                'weight' => 2,
                'fix'    => 'block_files',
                'why'    => ssinfo_n('Attackers scan for the exact WordPress version to pick a matching exploit.'),
                'how'    => ssinfo_n('Turn on "Protect sensitive files and folders" in the Hardening tab.'),
            )
        );

        return $o;
    }

    /* ------------------------------------------------------------------
     * GROUP: headers
     * ---------------------------------------------------------------- */

    private static function g_headers() {
        $o = array();
        $r = SSInfo_Helpers::http_one(home_url('/'), array('follow' => true, 'timeout' => 12));
        if ($r['code'] === 0) {
            $o[] = self::c('home_request', 'unknown', ssinfo_n('Home page request'), ssinfo_n('Could not check (the site did not answer its own requests).'));
            return $o;
        }
        $h     = $r['headers'];
        $https = (strpos(home_url(), 'https://') === 0);

        $nosniff = isset($h['x-content-type-options']) && stripos($h['x-content-type-options'], 'nosniff') !== false;
        $o[]     = self::c('hdr_nosniff', $nosniff ? 'good' : 'warn', ssinfo_n('Header: X-Content-Type-Options'),
            $nosniff ? ssinfo_n('Header is present.') : ssinfo_n('Header is missing.'), array(),
            array('weight' => 4, 'fix' => 'hdr_basic',
                'why' => ssinfo_n('Stops browsers from guessing file types, which blocks some upload-based attacks.'),
                'how' => ssinfo_n('Turn on "Basic security headers" in the Hardening tab.'))
        );

        $frame = isset($h['x-frame-options']) || (isset($h['content-security-policy']) && stripos($h['content-security-policy'], 'frame-ancestors') !== false);
        $o[]   = self::c('hdr_frame', $frame ? 'good' : 'warn', ssinfo_n('Header: clickjacking protection'),
            $frame ? ssinfo_n('Header is present.') : ssinfo_n('Header is missing.'), array(),
            array('weight' => 4, 'fix' => 'hdr_basic',
                'why' => ssinfo_n('Prevents other sites from embedding yours in a hidden frame to trick your visitors.'),
                'how' => ssinfo_n('Turn on "Basic security headers" in the Hardening tab.'))
        );

        $ref = isset($h['referrer-policy']);
        $o[] = self::c('hdr_referrer', $ref ? 'good' : 'warn', ssinfo_n('Header: Referrer-Policy'),
            $ref ? ssinfo_n('Header is present.') : ssinfo_n('Header is missing.'), array(),
            array('weight' => 2, 'fix' => 'hdr_basic',
                'why' => ssinfo_n('Controls how much of your URLs is shared with other sites.'),
                'how' => ssinfo_n('Turn on "Basic security headers" in the Hardening tab.'))
        );

        if ($https) {
            $hsts = isset($h['strict-transport-security']);
            $o[]  = self::c('hdr_hsts', $hsts ? 'good' : 'warn', ssinfo_n('Header: HSTS'),
                $hsts ? ssinfo_n('Header is present.') : ssinfo_n('Header is missing.'), array(),
                array('weight' => 4, 'fix' => 'hdr_hsts',
                    'why' => ssinfo_n('Forces browsers to always use HTTPS for your site.'),
                    'how' => ssinfo_n('Turn on "HSTS" in the Hardening tab once HTTPS works everywhere on your site.'))
            );
        }

        $pp  = isset($h['permissions-policy']);
        $o[] = self::c('hdr_permissions', $pp ? 'good' : 'info', ssinfo_n('Header: Permissions-Policy'),
            $pp ? ssinfo_n('Header is present.') : ssinfo_n('Header is missing.'), array(),
            array('fix' => 'hdr_permissions',
                'why' => ssinfo_n('Limits which browser features (camera, microphone) embedded content may use.'),
                'how' => ssinfo_n('Optional: turn on "Permissions-Policy" in the Hardening tab.'))
        );

        $xp  = isset($h['x-powered-by']) ? $h['x-powered-by'] : '';
        $o[] = self::c('hdr_powered', $xp ? 'warn' : 'good', ssinfo_n('Server technology disclosure'),
            $xp ? ssinfo_n('X-Powered-By reveals: %s') : ssinfo_n('X-Powered-By is not sent.'),
            $xp ? array($xp) : array(),
            array('weight' => 2, 'fix' => 'hide_version',
                'why' => ssinfo_n('Attackers scan for exact software versions to pick matching exploits.'),
                'how' => ssinfo_n('Turn on "Hide WordPress version" in the Hardening tab, or set expose_php = Off.'))
        );

        $gen = (stripos($r['body'], 'name="generator" content="WordPress') !== false) || (stripos($r['body'], "name='generator' content='WordPress") !== false);
        $o[] = self::c('wp_generator', $gen ? 'warn' : 'good', ssinfo_n('WordPress version in page source'),
            $gen ? ssinfo_n('The generator meta tag reveals your WordPress version.') : ssinfo_n('No generator tag found.'), array(),
            array('weight' => 2, 'fix' => 'hide_version',
                'why' => ssinfo_n('Attackers scan for the exact WordPress version to pick a matching exploit.'),
                'how' => ssinfo_n('Turn on "Hide WordPress version" in the Hardening tab.'))
        );

        $ms  = (int) $r['ms'];
        $st  = $ms < 800 ? 'good' : ($ms < 2000 ? 'warn' : 'bad');
        $o[] = self::c('ttfb', $st, ssinfo_n('Home page response time'),
            ssinfo_n('The home page answered in %s ms (measured from the server itself).'), array($ms),
            array('weight' => 4,
                'why' => ssinfo_n('Slow pages lose visitors and rank lower in search.'),
                'how' => ssinfo_n('Use a page cache plugin, enable OPcache, remove heavy plugins and check your hosting plan.'))
        );

        $enc = isset($h['content-encoding']) ? $h['content-encoding'] : '';
        $o[] = self::c('compression', $enc ? 'good' : 'warn', ssinfo_n('Compression'),
            $enc ? ssinfo_n('Responses are compressed (%s).') : ssinfo_n('No Gzip/Brotli compression detected.'),
            $enc ? array($enc) : array(),
            array('weight' => 3,
                'why' => ssinfo_n('Compression makes pages download several times faster.'),
                'how' => ssinfo_n('Enable Gzip/Brotli in your hosting panel or through a cache plugin. If you use Cloudflare, it may compress at the edge.'))
        );

        $sig = array();
        if (isset($h['cf-ray']) || (isset($h['server']) && stripos($h['server'], 'cloudflare') !== false)) {
            $sig[] = 'Cloudflare';
        }
        if (isset($h['x-litespeed-cache']) || isset($h['x-litespeed-cache-control'])) {
            $sig[] = 'LiteSpeed Cache';
        }
        if (isset($h['x-wp-rocket']) || stripos($r['body'], 'WP Rocket') !== false) {
            $sig[] = 'WP Rocket';
        }
        if (isset($h['x-cache']) || isset($h['x-varnish'])) {
            $sig[] = 'Proxy/CDN cache';
        }
        if (isset($h['x-fastcgi-cache'])) {
            $sig[] = 'FastCGI cache';
        }
        $o[] = self::c('cache_cdn', 'info', ssinfo_n('Page cache / CDN'),
            $sig ? ssinfo_n('Detected: %s') : ssinfo_n('No page cache or CDN signature detected.'),
            $sig ? array(implode(', ', $sig)) : array());

        return $o;
    }

    /* ------------------------------------------------------------------
     * GROUP: files
     * ---------------------------------------------------------------- */

    public static function is_silence_file($path, $size) {
        if ($size > 200) {
            return false;
        }
        $c = @file_get_contents($path);
        if (!is_string($c)) {
            return false;
        }
        return trim($c) === '<?php' || (bool) preg_match('/^\s*<\?php\s*(\/\/|\/\*|#)?\s*silence is golden/i', $c);
    }

    private static function g_files() {
        $o = array();

        // Permissions.
        if (DIRECTORY_SEPARATOR === '\\') {
            $o[] = self::c('perms', 'unknown', ssinfo_n('File permissions'), ssinfo_n('Permission checks are not reliable on Windows servers.'));
        } else {
            $cfg = ABSPATH . 'wp-config.php';
            if (!file_exists($cfg) && file_exists(dirname(ABSPATH) . '/wp-config.php')) {
                $cfg = dirname(ABSPATH) . '/wp-config.php';
            }
            $up    = wp_upload_dir();
            $paths = array($cfg, ABSPATH . '.htaccess', WP_CONTENT_DIR, $up['basedir']);
            $bad   = array();
            foreach ($paths as $p) {
                if (file_exists($p)) {
                    $perm = @fileperms($p);
                    if ($perm && ($perm & 0002)) {
                        $bad[] = basename($p) . ' (' . SSInfo_Helpers::mask_perms($p) . ')';
                    }
                }
            }
            $o[] = self::c('perms', $bad ? 'bad' : 'good', ssinfo_n('File permissions'),
                $bad ? ssinfo_n('Writable by everyone on the server: %s') : ssinfo_n('wp-config.php, .htaccess and key folders are not world-writable (wp-config.php is %s).'),
                $bad ? array(implode(', ', $bad)) : array(SSInfo_Helpers::mask_perms($cfg)),
                array(
                    'weight' => 12,
                    'why'    => ssinfo_n('World-writable files let any account on a shared server (or any exploited site) modify your site.'),
                    'how'    => ssinfo_n('Set files to 644 (or 640) and folders to 755 in your file manager. wp-config.php can be 600/640 on most hosts.'),
                )
            );
        }

        // Uploads: PHP files + size (single time-boxed walk).
        $up    = wp_upload_dir();
        $php   = array();
        $size  = 0;
        $count = 0;
        $walk  = SSInfo_Helpers::walk($up['basedir'], function ($f) use (&$php, &$size, &$count) {
            $count++;
            $sz    = (int) $f->getSize();
            $size += $sz;
            $name  = $f->getFilename();
            if (preg_match('/\.(php\d?|phtml|phar)$/i', $name) && !SSInfo_Scanner::is_silence_file($f->getPathname(), $sz)) {
                if (count($php) < 10) {
                    $php[] = str_replace($up['basedir'], 'uploads', $f->getPathname());
                }
            }
        }, 8, 60000);
        update_option('ssinfo_uploads', array('size' => $size, 'files' => $count, 'complete' => $walk['complete'], 'time' => time()), false);

        if ($php) {
            $st = 'bad';
        } elseif (!$walk['complete']) {
            $st = 'warn';
        } else {
            $st = 'good';
        }
        $o[] = self::c('uploads_php', $st, ssinfo_n('PHP files in uploads'),
            $php ? ssinfo_n('Executable files found in uploads: %s') : ($walk['complete'] ? ssinfo_n('No PHP files in the uploads folder.') : ssinfo_n('No PHP files found, but the folder is large so only part of it was scanned.')),
            $php ? array(implode(', ', $php)) : array(),
            array(
                'weight' => 15,
                'fix'    => 'block_php_uploads',
                'why'    => ssinfo_n('The uploads folder should only contain media. PHP files there are a classic sign of a hacked site (backdoor).'),
                'how'    => ssinfo_n('Inspect and delete these files, change all passwords, and turn on "Block PHP execution in uploads" in the Hardening tab.'),
            )
        );

        // File change monitor (reads the last result, never scans by itself).
        $fi = SSInfo_Changes::info();
        if (!$fi['base']) {
            $o[] = self::c('file_changes', 'info', ssinfo_n('File change monitor'), ssinfo_n('No baseline yet. Create one in the Tools tab to detect tampered or injected code files.'), array(), array(
                'why' => ssinfo_n('Hacks almost always add or modify code files. A baseline lets this plugin notice that.'),
                'how' => ssinfo_n('Open Tools → File change monitor → Create baseline (do it when you know the site is clean).'),
            ));
        } elseif (!$fi['result']) {
            $o[] = self::c('file_changes', 'info', ssinfo_n('File change monitor'), ssinfo_n('Baseline made %s. No comparison has run yet (it runs daily).'), array(SSInfo_Helpers::ago($fi['base']['t'])));
        } else {
            $c    = $fi['result']['counts'];
            $st   = ($c[0] + $c[1] > 0) ? 'bad' : ($c[2] > 0 ? 'warn' : 'good');
            $o[]  = self::c('file_changes', $st, ssinfo_n('File change monitor'),
                $st === 'good' ? ssinfo_n('No unexpected code changes since the baseline (checked %s).') : ssinfo_n('%1$s new, %2$s modified, %3$s deleted code file(s) since the baseline.'),
                $st === 'good' ? array(SSInfo_Helpers::ago($fi['result']['t'])) : array($c[0], $c[1], $c[2]),
                array(
                    'weight' => 14,
                    'why'    => ssinfo_n('Code that changed without a plugin, theme or WordPress update is a classic sign of a hack.'),
                    'how'    => ssinfo_n('Open Tools → File change monitor, review the listed files, restore clean copies if needed, then accept the current state.'),
                )
            );
        }

        return $o;
    }

    /* ------------------------------------------------------------------
     * GROUP: accounts
     * ---------------------------------------------------------------- */

    private static function g_accounts() {
        $o = array();

        // "admin" username.
        $u   = get_user_by('login', 'admin');
        $has = $u && user_can($u, 'manage_options');
        $o[] = self::c('admin_user', $has ? 'bad' : 'good', ssinfo_n('Username "admin"'),
            $has ? ssinfo_n('An administrator account is named admin, the first name attackers try.') : ssinfo_n('No administrator is named admin.'), array(),
            array(
                'weight' => 6,
                'why'    => ssinfo_n('Attackers try the username admin first in every password-guessing attack.'),
                'how'    => ssinfo_n('Create a new administrator with a different username, log in with it, then delete the old admin account and assign its content to the new one.'),
            )
        );

        // Administrator count.
        $admins = get_users(array('role' => 'administrator', 'number' => 50, 'fields' => array('ID', 'user_login')));
        $list   = array();
        foreach ($admins as $a) {
            $ll     = get_user_meta($a->ID, 'ssinfo_last_login', true);
            $list[] = $a->user_login . ($ll ? ' (' . SSInfo_Helpers::ago($ll) . ')' : '');
        }
        $o[] = self::c('admin_count', count($admins) > 3 ? 'warn' : 'good', ssinfo_n('Administrator accounts'),
            ssinfo_n('%s administrator(s): %s'), array(count($admins), self::list_short($list, 6)),
            array(
                'weight' => 4,
                'why'    => ssinfo_n('Every administrator account is a way in. Unused ones are rarely watched.'),
                'how'    => ssinfo_n('Give people the lowest role they need and remove old administrator accounts. Last login times appear once users log in again.'),
            )
        );

        // 2FA plugin.
        $dirs = self::plugin_dirs_active();
        $twofa = array('two-factor', 'wp-2fa', 'wordfence', 'wordfence-login-security', 'better-wp-security', 'ithemes-security-pro', 'solid-security', 'wp-cerber', 'miniorange-2-factor-authentication', 'google-authenticator', 'duo-wordpress', 'all-in-one-wp-security-and-firewall', 'two-factor-authentication');
        $has2  = (bool) array_intersect($dirs, $twofa);
        $o[]   = self::c('twofa', $has2 ? 'good' : 'warn', ssinfo_n('Two-factor authentication'),
            $has2 ? ssinfo_n('A plugin that supports two-factor login is active.') : ssinfo_n('No known two-factor login plugin is active.'), array(),
            array(
                'weight' => 5,
                'why'    => ssinfo_n('Two-factor login stops attackers even when they know the password.'),
                'how'    => ssinfo_n('Install a two-factor plugin (for example "Two-Factor" or "WP 2FA") and require it for administrators.'),
            )
        );

        // Login protection.
        $lp      = array('limit-login-attempts-reloaded', 'wordfence', 'wp-cerber', 'loginizer', 'all-in-one-wp-security-and-firewall', 'better-wp-security', 'solid-security', 'ithemes-security-pro', 'login-lockdown');
        $ours    = (bool) SSInfo_Helpers::get('login_limit');
        $other   = (bool) array_intersect($dirs, $lp);
        $o[]     = self::c('login_protection', ($ours || $other) ? 'good' : 'warn', ssinfo_n('Login attempt limits'),
            $ours ? ssinfo_n('This plugin limits failed logins.') : ($other ? ssinfo_n('Another security plugin limits failed logins.') : ssinfo_n('Nothing limits repeated failed logins.')), array(),
            array(
                'weight' => 6,
                'fix'    => 'login_limit',
                'why'    => ssinfo_n('Without limits, bots can try thousands of passwords per hour.'),
                'how'    => ssinfo_n('Turn on "Limit failed logins" in the Hardening tab.'),
            )
        );

        // Backups.
        $bk = array('updraftplus', 'backwpup', 'duplicator', 'duplicator-pro', 'all-in-one-wp-migration', 'jetpack', 'blogvault-real-time-backup', 'wpvivid-backuprestore', 'backup-backup', 'wp-time-capsule', 'solid-backups', 'wp-database-backup');
        $bkp = array_intersect($dirs, $bk);
        if (!$bkp) {
            $o[] = self::c('backups', 'warn', ssinfo_n('Backups'), ssinfo_n('No known backup plugin is active. Your host may still make backups.'), array(),
                array(
                    'weight' => 8,
                    'why'    => ssinfo_n('Backups are the only reliable way back after a hack, a bad update or a server failure.'),
                    'how'    => ssinfo_n('Install a backup plugin (for example UpdraftPlus), schedule daily backups and store copies off the server.'),
                )
            );
        } else {
            $last = get_option('updraft_last_backup');
            if (is_array($last) && !empty($last['backup_time'])) {
                $age = time() - (int) $last['backup_time'];
                $o[] = self::c('backups', $age > 7 * DAY_IN_SECONDS ? 'warn' : 'good', ssinfo_n('Backups'),
                    $age > 7 * DAY_IN_SECONDS ? ssinfo_n('Last UpdraftPlus backup was %s.') : ssinfo_n('Last UpdraftPlus backup was %s.'),
                    array(SSInfo_Helpers::ago($last['backup_time'])),
                    array(
                        'weight' => 8,
                        'why'    => ssinfo_n('Backups are the only reliable way back after a hack, a bad update or a server failure.'),
                        'how'    => ssinfo_n('Install a backup plugin (for example UpdraftPlus), schedule daily backups and store copies off the server.'),
                    )
                );
            } else {
                $o[] = self::c('backups', 'good', ssinfo_n('Backups'), ssinfo_n('Backup plugin active: %s'), array(implode(', ', $bkp)));
            }
        }

        return $o;
    }

    /* ------------------------------------------------------------------
     * GROUP: vuln (WPScan)
     * ---------------------------------------------------------------- */

    private static function g_vuln() {
        $o   = array();
        $why = ssinfo_n('Attackers scan the internet for sites that run plugin or theme versions with published security holes.');
        if (SSInfo_Vuln::token() === '') {
            $o[] = self::c('vuln_db', 'info', ssinfo_n('Known vulnerabilities'), ssinfo_n('Not enabled. Add a free WPScan API token in the Tools tab to check plugins and themes against a vulnerability database.'), array(), array(
                'why' => $why,
                'how' => ssinfo_n('Create a free account at wpscan.com, copy the API token and paste it in Tools → Vulnerability database.'),
            ));
            return $o;
        }
        $r   = SSInfo_Vuln::run(10);
        $how = ssinfo_n('Update the listed plugin or theme to the fixed version, or replace it if no fix exists.');
        if ($r['found']) {
            $o[] = self::c('vuln_db', 'bad', ssinfo_n('Known vulnerabilities'), ssinfo_n('%1$s known vulnerability(ies): %2$s'), array(count($r['found']), self::list_short($r['found'], 4)), array('weight' => 20, 'why' => $why, 'how' => $how));
        } elseif ($r['error'] === 'auth') {
            $o[] = self::c('vuln_db', 'unknown', ssinfo_n('Known vulnerabilities'), ssinfo_n('The WPScan token was rejected. Check it in the Tools tab.'));
        } elseif ($r['error'] === 'quota') {
            $o[] = self::c('vuln_db', 'unknown', ssinfo_n('Known vulnerabilities'), ssinfo_n('The WPScan daily request limit was reached. The rest is checked automatically later.'));
        } elseif ($r['pending'] > 0) {
            $o[] = self::c('vuln_db', 'info', ssinfo_n('Known vulnerabilities'), ssinfo_n('None found in the %1$s items checked so far. %2$s more will be checked on the next scans.'), array($r['checked'], $r['pending']));
        } else {
            $o[] = self::c('vuln_db', 'good', ssinfo_n('Known vulnerabilities'), ssinfo_n('No known vulnerabilities found in %s plugins and themes.'), array($r['checked']));
        }
        return $o;
    }

    /* ------------------------------------------------------------------
     * GROUP: dns
     * ---------------------------------------------------------------- */

    public static function ssl_expiry($host) {
        if (!function_exists('stream_socket_client') || !function_exists('openssl_x509_parse') || SSInfo_Helpers::is_ip_or_local($host)) {
            return null;
        }
        $ctx = stream_context_create(array('ssl' => array(
            'capture_peer_cert' => true,
            'verify_peer'       => false,
            'verify_peer_name'  => false,
            'SNI_enabled'       => true,
            'peer_name'         => $host,
        )));
        $errno = 0;
        $err   = '';
        $s     = @stream_socket_client('ssl://' . $host . ':443', $errno, $err, 6, STREAM_CLIENT_CONNECT, $ctx);
        if (!$s) {
            return null;
        }
        $params = stream_context_get_params($s);
        fclose($s);
        if (empty($params['options']['ssl']['peer_certificate'])) {
            return null;
        }
        $info = openssl_x509_parse($params['options']['ssl']['peer_certificate']);
        if (empty($info['validTo_time_t'])) {
            return null;
        }
        return (int) $info['validTo_time_t'];
    }

    public static function registrable($host) {
        $labels = explode('.', $host);
        $n      = count($labels);
        if ($n <= 2) {
            return $host;
        }
        $two = $labels[$n - 2] . '.' . $labels[$n - 1];
        $cc  = array('co.uk', 'org.uk', 'com.bd', 'org.bd', 'net.bd', 'gov.bd', 'edu.bd', 'ac.bd', 'info.bd', 'com.au', 'co.in', 'com.br', 'co.za', 'com.pk', 'com.np');
        return in_array($two, $cc, true) ? implode('.', array_slice($labels, -3)) : $two;
    }

    /** Domain expiry timestamp through RDAP, 0 when unavailable. Cached for 12 hours. */
    public static function domain_expiry($domain) {
        $key = 'ssinfo_rdap_' . md5($domain);
        $c   = get_transient($key);
        if ($c !== false) {
            return (int) $c;
        }
        $ts   = 0;
        $resp = wp_remote_get('https://rdap.org/domain/' . rawurlencode($domain), array('timeout' => 8, 'redirection' => 5, 'headers' => array('Accept' => 'application/rdap+json')));
        if (!is_wp_error($resp) && (int) wp_remote_retrieve_response_code($resp) === 200) {
            $j = json_decode(wp_remote_retrieve_body($resp), true);
            if (is_array($j) && !empty($j['events'])) {
                foreach ($j['events'] as $ev) {
                    if (isset($ev['eventAction'], $ev['eventDate']) && $ev['eventAction'] === 'expiration') {
                        $ts = (int) strtotime($ev['eventDate']);
                    }
                }
            }
        }
        set_transient($key, $ts, 12 * HOUR_IN_SECONDS);
        return $ts;
    }

    private static function txt_records($name) {
        if (!SSInfo_Helpers::fn_ok('dns_get_record')) {
            return null;
        }
        $recs = @dns_get_record($name, DNS_TXT);
        if ($recs === false) {
            return null;
        }
        $out = array();
        foreach ($recs as $r) {
            if (isset($r['txt'])) {
                $out[] = $r['txt'];
            } elseif (isset($r['entries'])) {
                $out[] = implode('', (array) $r['entries']);
            }
        }
        return $out;
    }

    private static function g_dns() {
        $o    = array();
        $host = SSInfo_Helpers::host();

        // SSL certificate expiry.
        if (strpos(home_url(), 'https://') !== 0) {
            $o[] = self::c('ssl_expiry', 'info', ssinfo_n('SSL certificate'), ssinfo_n('The site does not use HTTPS, so there is no certificate to check.'));
        } else {
            $exp = self::ssl_expiry($host);
            if ($exp === null) {
                $o[] = self::c('ssl_expiry', 'unknown', ssinfo_n('SSL certificate'), ssinfo_n('Could not read the certificate from this server.'));
            } else {
                $days = (int) floor(($exp - time()) / DAY_IN_SECONDS);
                $st   = $days < 0 ? 'bad' : ($days < 14 ? 'bad' : ($days < 30 ? 'warn' : 'good'));
                $o[]  = self::c('ssl_expiry', $st, ssinfo_n('SSL certificate'),
                    $days < 0 ? ssinfo_n('The certificate expired %s day(s) ago.') : ssinfo_n('The certificate expires in %s day(s).'),
                    array(abs($days)),
                    array(
                        'weight' => 15,
                        'why'    => ssinfo_n('An expired certificate shows a full-page browser warning and visitors leave.'),
                        'how'    => ssinfo_n('Renew the certificate or check that your host auto-renewal works.'),
                    )
                );
            }
        }

        // SPF / DMARC.
        if (SSInfo_Helpers::is_ip_or_local($host)) {
            return $o;
        }
        $domain = preg_replace('/^www\./', '', $host);

        // Domain registration expiry (opt-in: the domain name is sent to rdap.org).
        if (!SSInfo_Helpers::get('domain_check')) {
            $o[] = self::c('domain_expiry', 'info', ssinfo_n('Domain registration'), ssinfo_n('Off. Turn on the optional online checks in the Tools tab to see when your domain expires (sends the domain name to rdap.org).'));
        } else {
            $exp = self::domain_expiry(self::registrable($domain));
            if ($exp > 0) {
                $days = (int) floor(($exp - time()) / DAY_IN_SECONDS);
                $st   = $days < 14 ? 'bad' : ($days < 30 ? 'warn' : 'good');
                $o[]  = self::c('domain_expiry', $st, ssinfo_n('Domain registration'),
                    $days < 0 ? ssinfo_n('The domain registration expired %s day(s) ago.') : ssinfo_n('The domain registration expires in %s day(s).'),
                    array(abs($days)),
                    array(
                        'weight' => 15,
                        'why'    => ssinfo_n('If the domain expires, your website and all your email stop working and someone else can buy it.'),
                        'how'    => ssinfo_n('Renew the domain at your registrar and turn on auto-renew.'),
                    )
                );
            } else {
                $o[] = self::c('domain_expiry', 'unknown', ssinfo_n('Domain registration'), ssinfo_n('Expiry date is not available for this domain extension (RDAP).'));
            }
        }

        $txt    = self::txt_records($domain);
        if ($txt === null) {
            $o[] = self::c('spf', 'unknown', ssinfo_n('SPF record'), ssinfo_n('DNS lookups are not available on this server.'));
            $o[] = self::c('dmarc', 'unknown', ssinfo_n('DMARC record'), ssinfo_n('DNS lookups are not available on this server.'));
            return $o;
        }
        $spf = false;
        foreach ($txt as $t) {
            if (stripos($t, 'v=spf1') === 0) {
                $spf = true;
            }
        }
        $o[]  = self::c('spf', $spf ? 'good' : 'warn', ssinfo_n('SPF record'),
            $spf ? ssinfo_n('An SPF record exists for %s.') : ssinfo_n('No SPF record found for %s.'), array($domain),
            array(
                'weight' => 5,
                'why'    => ssinfo_n('Without SPF, emails from your site (orders, contact forms, password resets) are more likely to land in spam.'),
                'how'    => ssinfo_n('Add an SPF TXT record at your DNS provider (your email/hosting provider shows the exact value).'),
            )
        );
        $dm   = self::txt_records('_dmarc.' . $domain);
        $dmok = false;
        if (is_array($dm)) {
            foreach ($dm as $t) {
                if (stripos($t, 'v=DMARC1') === 0) {
                    $dmok = true;
                }
            }
        }
        $o[] = self::c('dmarc', $dmok ? 'good' : 'warn', ssinfo_n('DMARC record'),
            $dmok ? ssinfo_n('A DMARC record exists for %s.') : ssinfo_n('No DMARC record found for %s.'), array($domain),
            array(
                'weight' => 3,
                'why'    => ssinfo_n('DMARC tells mail providers what to do with fake emails sent in your name.'),
                'how'    => ssinfo_n('Add a DMARC TXT record at _dmarc.yourdomain (start with p=none to only monitor).'),
            )
        );

        return $o;
    }
}
