<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Hardening features. Almost everything is enforced with PHP hooks (works on Apache, Nginx, LiteSpeed, IIS)
 * so there is nothing to undo in files. The two optional .htaccess features use WordPress markers,
 * take a backup, verify the site still answers and roll back automatically on failure.
 */
class SSInfo_Hardening {

    const MARK_ROOT    = 'SSInfo Security';
    const MARK_UPLOADS = 'SSInfo Uploads';

    private static $locked = false;

    /* ------------------------------------------------------------------
     * Hooks
     * ---------------------------------------------------------------- */

    public static function init() {
        $s = SSInfo_Helpers::settings();

        if (!empty($s['file_edit']) && !defined('DISALLOW_FILE_EDIT')) {
            define('DISALLOW_FILE_EDIT', true);
        }
        if (!empty($s['block_author_enum'])) {
            add_action('template_redirect', array(__CLASS__, 'block_author_query'), 0);
            add_filter('rest_endpoints', array(__CLASS__, 'rest_endpoints'));
            add_filter('wp_sitemaps_add_provider', array(__CLASS__, 'sitemap_provider'), 10, 2);
        }
        if (!empty($s['disable_xmlrpc'])) {
            add_filter('xmlrpc_enabled', '__return_false');
            add_filter('wp_headers', array(__CLASS__, 'no_pingback_header'));
        }
        if (!empty($s['hide_version'])) {
            remove_action('wp_head', 'wp_generator');
            add_filter('the_generator', '__return_empty_string');
            add_filter('style_loader_src', array(__CLASS__, 'strip_version'), 20);
            add_filter('script_loader_src', array(__CLASS__, 'strip_version'), 20);
            add_action('send_headers', array(__CLASS__, 'remove_powered_by'));
        }
        if (!empty($s['generic_login_errors'])) {
            add_filter('login_errors', array(__CLASS__, 'generic_login_error'));
        }
        if (!empty($s['hdr_basic']) || !empty($s['hdr_hsts']) || !empty($s['hdr_permissions'])) {
            add_filter('wp_headers', array(__CLASS__, 'add_headers'));
        }
        if (!empty($s['login_limit'])) {
            add_filter('authenticate', array(__CLASS__, 'login_gate'), 30, 3);
            add_action('wp_login_failed', array(__CLASS__, 'login_failed'));
        }
        if (!empty($s['maintenance_on'])) {
            add_action('template_redirect', array(__CLASS__, 'maintenance'), 1);
        }
        if (!empty($s['auto_update_plugins'])) {
            add_filter('auto_update_plugin', '__return_true');
        }
        if (!empty($s['auto_update_themes'])) {
            add_filter('auto_update_theme', '__return_true');
        }
        add_action('wp_login', array(__CLASS__, 'on_login'), 10, 2);
    }

    /** Front-end maintenance page (503). Administrators, allowed IPs and the server itself are never blocked. */
    public static function maintenance() {
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }
        if ((defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON) || wp_doing_ajax()) {
            return;
        }
        $ip      = SSInfo_Helpers::client_ip();
        $allowed = SSInfo_Helpers::lines(SSInfo_Helpers::get('maintenance_ips'));
        if (in_array($ip, $allowed, true)) {
            return;
        }
        if (isset($_SERVER['SERVER_ADDR'], $_SERVER['REMOTE_ADDR']) && $_SERVER['SERVER_ADDR'] === $_SERVER['REMOTE_ADDR']) {
            return;
        }
        $msg = trim((string) SSInfo_Helpers::get('maintenance_msg'));
        if ($msg === '') {
            $msg = SSInfo_Helpers::t('We are doing some scheduled maintenance. Please check back soon.');
        }
        status_header(503);
        header('Retry-After: 3600');
        nocache_headers();
        wp_die('<p>' . esc_html($msg) . '</p>', esc_html(get_bloginfo('name')), array('response' => 503));
    }

    public static function safe_keys() {
        return array('block_author_enum', 'hide_version', 'generic_login_errors', 'file_edit', 'hdr_basic', 'login_limit');
    }

    /** Turn on every low-risk protection that is still off. Returns the list of keys that were turned on. */
    public static function apply_safe() {
        $done = array();
        foreach (self::safe_keys() as $k) {
            if (!SSInfo_Helpers::get($k)) {
                $r = self::set($k, true);
                if (!is_wp_error($r)) {
                    $done[] = $k;
                    SSInfo_Activity::log('hardening_on', array($k));
                }
            }
        }
        return $done;
    }

    public static function block_author_query() {
        if (is_user_logged_in() || is_admin()) {
            return;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only front-end request check.
        if (isset($_GET['author']) && is_scalar($_GET['author']) && preg_match('/^\d+$/', (string) wp_unslash($_GET['author']))) {
            wp_safe_redirect(home_url('/'), 301);
            exit;
        }
    }

    public static function rest_endpoints($endpoints) {
        if (!is_user_logged_in() && is_array($endpoints)) {
            foreach (array_keys($endpoints) as $route) {
                if (preg_match('#^/wp/v2/users(/|$)#', $route)) {
                    unset($endpoints[$route]);
                }
            }
        }
        return $endpoints;
    }

    public static function sitemap_provider($provider, $name) {
        return ($name === 'users') ? false : $provider;
    }

    public static function no_pingback_header($headers) {
        if (is_array($headers)) {
            unset($headers['X-Pingback']);
        }
        return $headers;
    }

    public static function strip_version($src) {
        global $wp_version;
        if (is_string($src) && $src !== '' && strpos($src, 'ver=' . $wp_version) !== false) {
            $src = remove_query_arg('ver', $src);
        }
        return $src;
    }

    public static function remove_powered_by() {
        if (!headers_sent()) {
            header_remove('X-Powered-By');
        }
    }

    public static function generic_login_error($error) {
        if (self::$locked) {
            return $error;
        }
        return SSInfo_Helpers::t('Incorrect username or password.');
    }

    public static function add_headers($h) {
        $s = SSInfo_Helpers::settings();
        if (!is_array($h)) {
            return $h;
        }
        if (!empty($s['hdr_basic'])) {
            $h['X-Content-Type-Options'] = 'nosniff';
            $h['X-Frame-Options']        = 'SAMEORIGIN';
            $h['Referrer-Policy']        = 'strict-origin-when-cross-origin';
        }
        if (!empty($s['hdr_hsts']) && strpos(home_url(), 'https://') === 0) {
            $h['Strict-Transport-Security'] = 'max-age=15552000';
        }
        if (!empty($s['hdr_permissions'])) {
            $h['Permissions-Policy'] = 'camera=(), microphone=(), usb=()';
        }
        return $h;
    }

    /* ------------------------------------------------------------------
     * Login limiter
     * ---------------------------------------------------------------- */

    public static function login_gate($user, $username, $password) {
        if ($username === '' || $username === null) {
            return $user;
        }
        $lock = get_transient('ssinfo_lock_' . md5(SSInfo_Helpers::client_ip()));
        if ($lock) {
            self::$locked = true;
            $mins         = max(1, (int) ceil(((int) $lock - time()) / 60));
            return new WP_Error('ssinfo_locked', sprintf(SSInfo_Helpers::t('Too many failed logins. Try again in %d minute(s).'), $mins));
        }
        return $user;
    }

    public static function login_failed($username) {
        $ip     = SSInfo_Helpers::client_ip();
        $key    = 'ssinfo_lf_' . md5($ip);
        $window = max(1, (int) SSInfo_Helpers::get('login_window', 15)) * 60;
        $d      = get_transient($key);
        if (!is_array($d)) {
            $d = array('n' => 0);
        }
        $d['n']++;
        set_transient($key, $d, $window);
        if ($d['n'] >= max(1, (int) SSInfo_Helpers::get('login_max', 5))) {
            $lockout = max(1, (int) SSInfo_Helpers::get('login_lockout', 15)) * 60;
            set_transient('ssinfo_lock_' . md5($ip), time() + $lockout, $lockout);
            delete_transient($key);
            $tried = substr((string) sanitize_user((string) $username, true), 0, 60);
            SSInfo_Helpers::push_log('ssinfo_events', array('t' => time(), 'type' => 'lockout', 'ip' => $ip, 'user' => $tried), 100);
            SSInfo_Activity::log('lockout', array($ip, $tried));
            $locks      = self::active_locks();
            $locks[$ip] = time() + $lockout;
            update_option('ssinfo_locks', $locks, false);
        }
    }

    public static function active_locks() {
        $locks = get_option('ssinfo_locks', array());
        $now   = time();
        $out   = array();
        if (is_array($locks)) {
            foreach ($locks as $ip => $until) {
                if ((int) $until > $now) {
                    $out[$ip] = (int) $until;
                }
            }
        }
        return $out;
    }

    /** Unblock one IP, or all when $ip is empty. Returns the number of unblocked IPs. */
    public static function unlock($ip = '') {
        $locks  = self::active_locks();
        $target = ($ip === '') ? array_keys($locks) : array($ip);
        $n      = 0;
        foreach ($target as $t) {
            delete_transient('ssinfo_lock_' . md5($t));
            delete_transient('ssinfo_lf_' . md5($t));
            if (isset($locks[$t])) {
                unset($locks[$t]);
                $n++;
            }
        }
        update_option('ssinfo_locks', $locks, false);
        return $n;
    }

    public static function on_login($user_login, $user) {
        if (is_object($user) && !empty($user->ID)) {
            update_user_meta($user->ID, 'ssinfo_last_login', time());
        }
        delete_transient('ssinfo_lf_' . md5(SSInfo_Helpers::client_ip()));
    }

    /* ------------------------------------------------------------------
     * UI definitions
     * ---------------------------------------------------------------- */

    public static function items() {
        return array(
            'block_author_enum' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Block username enumeration'),
                'desc'  => ssinfo_n('Hides usernames from visitors: blocks /?author=N, removes the REST API users list and the user sitemap. Logged-in users are not affected.'),
            ),
            'disable_xmlrpc' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Disable XML-RPC'),
                'desc'  => ssinfo_n('Turns off xmlrpc.php. Leave it off only if you do not use Jetpack, the WordPress mobile app or remote publishing.'),
            ),
            'hide_version' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Hide WordPress version'),
                'desc'  => ssinfo_n('Removes the generator tag, the version from CSS/JS URLs and the X-Powered-By header.'),
            ),
            'generic_login_errors' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Generic login errors'),
                'desc'  => ssinfo_n('Shows the same message for a wrong username and a wrong password, so attackers cannot tell which usernames exist.'),
            ),
            'file_edit' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Disable file editor'),
                'desc'  => ssinfo_n('Removes the theme and plugin code editor from the dashboard. No file is modified; wp-config.php is never touched.'),
            ),
            'login_limit' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Limit failed logins'),
                'desc'  => ssinfo_n('Temporarily blocks an IP address after repeated wrong passwords. Settings are below.'),
            ),
            'hdr_basic' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Basic security headers'),
                'desc'  => ssinfo_n('Adds X-Content-Type-Options, X-Frame-Options and Referrer-Policy. Cached pages served directly by a server cache may not include them.'),
            ),
            'hdr_hsts' => array(
                'type'  => 'php',
                'title' => ssinfo_n('HSTS'),
                'desc'  => ssinfo_n('Tells browsers to use HTTPS only (6 months). Turn on only when every part of your site works over HTTPS.'),
            ),
            'hdr_permissions' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Permissions-Policy'),
                'desc'  => ssinfo_n('Disables camera, microphone and USB access for your pages and embedded content.'),
            ),
            'auto_update_plugins' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Auto-update all plugins'),
                'desc'  => ssinfo_n('Installs plugin updates automatically. Keep daily backups, because an update can occasionally break a site.'),
            ),
            'auto_update_themes' => array(
                'type'  => 'php',
                'title' => ssinfo_n('Auto-update all themes'),
                'desc'  => ssinfo_n('Installs theme updates automatically. Child themes protect your customisations.'),
            ),
            'block_files' => array(
                'type'  => 'htaccess',
                'title' => ssinfo_n('Protect sensitive files and folders'),
                'desc'  => ssinfo_n('Apache/LiteSpeed only. Disables folder listing and blocks backups, logs, dotfiles, readme.html and .git through a marked block in .htaccess. A backup is taken and the change is rolled back automatically if the site stops answering.'),
            ),
            'block_php_uploads' => array(
                'type'  => 'htaccess',
                'title' => ssinfo_n('Block PHP execution in uploads'),
                'desc'  => ssinfo_n('Apache/LiteSpeed only. Stops uploaded PHP files from running. A few plugins that store PHP in uploads may stop working.'),
            ),
        );
    }

    public static function htaccess_rules($key) {
        $deny = array(
            '<IfModule mod_authz_core.c>',
            'Require all denied',
            '</IfModule>',
            '<IfModule !mod_authz_core.c>',
            'Order allow,deny',
            'Deny from all',
            '</IfModule>',
        );
        if ($key === 'block_files') {
            $lines   = array('Options -Indexes');
            $lines[] = '<FilesMatch "(^\.|\.(bak|sql|log|ini|sh|swp|orig|old|save)$|^wp-config\.php(\.|~)|~$|^(readme\.html|license\.txt)$)">';
            $lines   = array_merge($lines, $deny);
            $lines[] = '</FilesMatch>';
            $lines[] = '<IfModule mod_alias.c>';
            $lines[] = 'RedirectMatch 404 /\.git';
            $lines[] = '</IfModule>';
            return $lines;
        }
        if ($key === 'block_php_uploads') {
            $lines   = array('<FilesMatch "\.(php|phtml|php[0-9]|phar)$">');
            $lines   = array_merge($lines, $deny);
            $lines[] = '</FilesMatch>';
            return $lines;
        }
        return array();
    }

    public static function nginx_snippet() {
        return "# Add inside your server { } block, then reload Nginx\n"
            . "autoindex off;\n"
            . "location ~* /(?:uploads|files)/.*\\.php\$ { deny all; }\n"
            . "location ~ /\\.(?!well-known) { deny all; }\n"
            . "location ~* \\.(bak|sql|log|ini|sh|swp|orig|old|save)\$ { deny all; }\n"
            . "location = /readme.html { deny all; }\n"
            . "location = /license.txt { deny all; }\n";
    }

    public static function wpconfig_snippet() {
        return "// Recommended constants for wp-config.php (above the line \"That's all, stop editing!\")\n"
            . "define('DISALLOW_FILE_EDIT', true);\n"
            . "define('WP_DEBUG', false);\n"
            . "define('WP_DEBUG_DISPLAY', false);\n"
            . "define('FORCE_SSL_ADMIN', true); // only if your whole site works over HTTPS\n";
    }

    /* ------------------------------------------------------------------
     * Toggle handling
     * ---------------------------------------------------------------- */

    /**
     * Turn a hardening feature on or off. Returns true or WP_Error.
     */
    public static function set($key, $on) {
        $items = self::items();
        if (!isset($items[$key])) {
            return new WP_Error('bad_key', SSInfo_Helpers::t('Unknown option.'));
        }
        if ($items[$key]['type'] === 'htaccess') {
            $res = self::apply_htaccess($key, (bool) $on);
            if (is_wp_error($res)) {
                return $res;
            }
        }
        SSInfo_Helpers::save_settings(array($key => $on ? 1 : 0));
        return true;
    }

    private static function target_file($key) {
        if ($key === 'block_php_uploads') {
            $up = wp_upload_dir();
            return array(trailingslashit($up['basedir']) . '.htaccess', self::MARK_UPLOADS);
        }
        if (!function_exists('get_home_path')) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        return array(get_home_path() . '.htaccess', self::MARK_ROOT);
    }

    private static function apply_htaccess($key, $on) {
        if (!function_exists('insert_with_markers')) {
            require_once ABSPATH . 'wp-admin/includes/misc.php';
        }
        list($file, $marker) = self::target_file($key);
        $type                = SSInfo_Helpers::server_type();
        if ($on && $type !== 'apache' && $type !== 'litespeed') {
            return new WP_Error('server', SSInfo_Helpers::t('This feature needs Apache or LiteSpeed. Use the Nginx snippet shown below instead.'));
        }
        $exists = file_exists($file);
        if (!$on && !$exists) {
            return true;
        }
        if (($exists && !is_writable($file)) || (!$exists && !is_writable(dirname($file)))) {
            return new WP_Error('perm', SSInfo_Helpers::t('The .htaccess file is not writable. Change its permissions or add the rules manually.'));
        }
        $before   = $exists ? file_get_contents($file) : null;
        $baseline = SSInfo_Helpers::http_one(home_url('/'), array('type' => 'HEAD', 'timeout' => 8, 'follow' => true));
        $base_ok  = ($baseline['code'] > 0 && $baseline['code'] < 500);
        update_option('ssinfo_htaccess_backup', array('time' => time(), 'file' => $file, 'content' => $before), false);

        $lines = $on ? self::htaccess_rules($key) : array();
        if (!insert_with_markers($file, $marker, $lines)) {
            return new WP_Error('write', SSInfo_Helpers::t('Could not write the .htaccess file.'));
        }
        if ($on && $base_ok) {
            $after = SSInfo_Helpers::http_one(home_url('/'), array('type' => 'HEAD', 'timeout' => 8, 'follow' => true));
            if ($after['code'] === 0 || $after['code'] >= 500) {
                if ($before === null) {
                    @unlink($file);
                } else {
                    file_put_contents($file, $before);
                }
                return new WP_Error('rollback', SSInfo_Helpers::t('The server rejected these rules, so the change was rolled back automatically. Your site is unchanged.'));
            }
        }
        return true;
    }

    /** Remove our .htaccess blocks (used on deactivation / uninstall). */
    public static function remove_htaccess_blocks() {
        if (!function_exists('insert_with_markers')) {
            require_once ABSPATH . 'wp-admin/includes/misc.php';
        }
        foreach (array('block_files', 'block_php_uploads') as $k) {
            list($file, $marker) = self::target_file($k);
            if (file_exists($file) && is_writable($file)) {
                insert_with_markers($file, $marker, array());
            }
        }
    }

    /** Re-apply enabled .htaccess blocks (used on activation). */
    public static function reapply_htaccess_blocks() {
        $s = SSInfo_Helpers::settings();
        foreach (array('block_files', 'block_php_uploads') as $k) {
            if (!empty($s[$k])) {
                self::apply_htaccess($k, true);
            }
        }
    }
}
