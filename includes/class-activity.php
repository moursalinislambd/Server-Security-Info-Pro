<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Lightweight activity log (plugins, themes, users, admin logins, lockouts, hardening changes)
 * plus an instant alert when somebody gets the administrator role.
 */
class SSInfo_Activity {

    const OPT = 'ssinfo_activity';

    public static function init() {
        add_action('activated_plugin', array(__CLASS__, 'plugin_activated'));
        add_action('deactivated_plugin', array(__CLASS__, 'plugin_deactivated'));
        add_action('deleted_plugin', array(__CLASS__, 'plugin_deleted'), 10, 2);
        add_action('switch_theme', array(__CLASS__, 'theme_switched'));
        add_action('user_register', array(__CLASS__, 'user_created'));
        add_action('set_user_role', array(__CLASS__, 'role_set'), 10, 3);
        add_action('delete_user', array(__CLASS__, 'user_deleted'));
        add_action('wp_login', array(__CLASS__, 'admin_login'), 10, 2);
    }

    public static function kinds() {
        return array(
            'plugin_activated'   => array(ssinfo_n('Plugin activated: %s'), 'neutral'),
            'plugin_deactivated' => array(ssinfo_n('Plugin deactivated: %s'), 'warn'),
            'plugin_deleted'     => array(ssinfo_n('Plugin deleted: %s'), 'warn'),
            'theme_switched'     => array(ssinfo_n('Theme switched to: %s'), 'warn'),
            'user_created'       => array(ssinfo_n('User account created: %s'), 'neutral'),
            'admin_granted'      => array(ssinfo_n('Administrator role granted to: %s'), 'bad'),
            'role_changed'       => array(ssinfo_n('Role of %s changed to %s'), 'warn'),
            'user_deleted'       => array(ssinfo_n('User account deleted: %s'), 'warn'),
            'admin_login'        => array(ssinfo_n('Administrator logged in: %s'), 'neutral'),
            'hardening_on'       => array(ssinfo_n('Protection turned on: %s'), 'good'),
            'hardening_off'      => array(ssinfo_n('Protection turned off: %s'), 'warn'),
            'lockout'            => array(ssinfo_n('Login lockout: IP %s (username tried: %s)'), 'bad'),
            'maintenance_on'     => array(ssinfo_n('Maintenance mode turned on'), 'warn'),
            'maintenance_off'    => array(ssinfo_n('Maintenance mode turned off'), 'good'),
            'settings_imported'  => array(ssinfo_n('Settings imported from a backup file'), 'warn'),
            'baseline_created'   => array(ssinfo_n('File change baseline created (%s files)'), 'neutral'),
        );
    }

    public static function log($kind, $args = array()) {
        $u = function_exists('wp_get_current_user') ? wp_get_current_user() : null;
        SSInfo_Helpers::push_log(self::OPT, array(
            't'  => time(),
            'k'  => $kind,
            'a'  => array_map('strval', array_values((array) $args)),
            'u'  => ($u && $u->exists()) ? $u->user_login : '',
            'ip' => SSInfo_Helpers::client_ip(),
        ), 200);
    }

    private static function plugin_name($file) {
        if (!function_exists('get_plugin_data')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $p = WP_PLUGIN_DIR . '/' . $file;
        if (is_readable($p)) {
            $d = get_plugin_data($p, false, false);
            if (!empty($d['Name'])) {
                return $d['Name'];
            }
        }
        return $file;
    }

    public static function plugin_activated($plugin) {
        self::log('plugin_activated', array(self::plugin_name($plugin)));
    }

    public static function plugin_deactivated($plugin) {
        self::log('plugin_deactivated', array(self::plugin_name($plugin)));
    }

    public static function plugin_deleted($plugin, $deleted) {
        if ($deleted) {
            self::log('plugin_deleted', array($plugin));
        }
    }

    public static function theme_switched($name) {
        self::log('theme_switched', array($name));
    }

    public static function user_created($user_id) {
        $u = get_userdata($user_id);
        if (!$u) {
            return;
        }
        if (in_array('administrator', (array) $u->roles, true)) {
            self::admin_alert($u->user_login);
            self::log('admin_granted', array($u->user_login));
        } else {
            self::log('user_created', array($u->user_login));
        }
    }

    public static function role_set($user_id, $role, $old_roles) {
        $u = get_userdata($user_id);
        if (!$u) {
            return;
        }
        if ($role === 'administrator' && !in_array('administrator', (array) $old_roles, true)) {
            // user_register already handled brand-new accounts that start as administrator.
            if (!empty($old_roles)) {
                self::admin_alert($u->user_login);
                self::log('admin_granted', array($u->user_login));
            }
            return;
        }
        if (!empty($old_roles)) {
            self::log('role_changed', array($u->user_login, $role));
        }
    }

    public static function user_deleted($user_id) {
        $u = get_userdata($user_id);
        if ($u) {
            self::log('user_deleted', array($u->user_login));
        }
    }

    public static function admin_login($login, $user) {
        if (is_object($user) && user_can($user, 'manage_options')) {
            self::log('admin_login', array($login));
        }
    }

    private static function admin_alert($login) {
        if (!SSInfo_Helpers::get('alert_new_admin')) {
            return;
        }
        $u   = wp_get_current_user();
        $who = ($u && $u->exists()) ? $u->user_login : '-';
        SSInfo_Monitor::alert(
            SSInfo_Helpers::t('New administrator account'),
            sprintf(SSInfo_Helpers::t('The account "%1$s" now has the administrator role (changed by: %2$s, IP %3$s). If this was not you, act immediately.'), $login, $who, SSInfo_Helpers::client_ip())
        );
    }

    /** Translated rows for display. */
    public static function recent($n = 100) {
        $log   = get_option(self::OPT, array());
        $kinds = self::kinds();
        $items = SSInfo_Hardening::items();
        $out   = array();
        if (!is_array($log)) {
            return $out;
        }
        foreach (array_reverse(array_slice($log, -$n)) as $r) {
            if (!isset($kinds[$r['k']])) {
                continue;
            }
            $args = $r['a'];
            if (($r['k'] === 'hardening_on' || $r['k'] === 'hardening_off') && isset($args[0]) && isset($items[$args[0]])) {
                $args[0] = SSInfo_Helpers::t($items[$args[0]]['title']);
            }
            $out[] = array(
                't'    => (int) $r['t'],
                'k'    => $r['k'],
                'tone' => $kinds[$r['k']][1],
                'text' => SSInfo_Helpers::fmt($kinds[$r['k']][0], $args),
                'user' => $r['u'],
                'ip'   => $r['ip'],
            );
        }
        return $out;
    }
}
