<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * WordPress integrations: Site Health, admin bar indicator, dashboard widget.
 * Everything here only reads cached scan data (no heavy work on normal page loads).
 */
class SSInfo_Integrations {

    public static function init() {
        add_filter('site_status_tests', array(__CLASS__, 'site_health_test'));
        add_filter('debug_information', array(__CLASS__, 'debug_info'));
        add_action('admin_bar_menu', array(__CLASS__, 'admin_bar'), 100);
        add_action('wp_dashboard_setup', array(__CLASS__, 'dashboard_widget'));
    }

    public static function page_url() {
        return admin_url('admin.php?page=server-security-info');
    }

    public static function color($level) {
        $map = array('good' => '#16a34a', 'warn' => '#d97706', 'bad' => '#dc2626', 'unknown' => '#94a3b8');
        return isset($map[$level]) ? $map[$level] : $map['unknown'];
    }

    /* Site Health ------------------------------------------------------ */

    public static function site_health_test($tests) {
        $tests['direct']['ssinfo_score'] = array(
            'label' => 'Server & Security Info',
            'test'  => array(__CLASS__, 'run_site_health'),
        );
        return $tests;
    }

    public static function run_site_health() {
        $sum   = SSInfo_Scanner::summary();
        $score = $sum['score'];
        $res   = array(
            'label'       => '',
            'status'      => 'recommended',
            'badge'       => array('label' => SSInfo_Helpers::t('Security'), 'color' => 'blue'),
            'description' => '',
            'actions'     => sprintf('<p><a href="%s">%s</a></p>', esc_url(self::page_url()), esc_html(SSInfo_Helpers::t('Open Server & Security Info'))),
            'test'        => 'ssinfo_score',
        );
        if ($score === null) {
            $res['label']       = SSInfo_Helpers::t('No security scan has been run yet');
            $res['description'] = '<p>' . esc_html(SSInfo_Helpers::t('Run the first scan to see your security score.')) . '</p>';
            return $res;
        }
        $level = SSInfo_Scanner::status_level($score);
        $res['status']      = ($level === 'good') ? 'good' : (($level === 'warn') ? 'recommended' : 'critical');
        $res['badge']['color'] = ($level === 'good') ? 'green' : (($level === 'warn') ? 'orange' : 'red');
        $res['label']       = sprintf(SSInfo_Helpers::t('Security score: %s / 100'), (int) $score);
        $c                  = $sum['counts'];
        $res['description'] = '<p>' . esc_html(sprintf(SSInfo_Helpers::t('%1$s problem(s), %2$s warning(s). Last scan: %3$s.'), isset($c['bad']) ? $c['bad'] : 0, isset($c['warn']) ? $c['warn'] : 0, SSInfo_Helpers::ago($sum['time']))) . '</p>';
        return $res;
    }

    public static function debug_info($info) {
        $sum = SSInfo_Scanner::summary();
        $info['ssinfo'] = array(
            'label'  => 'Server & Security Info',
            'fields' => array(
                'version' => array('label' => 'Version', 'value' => SSINFO_VERSION),
                'score'   => array('label' => 'Security score', 'value' => $sum['score'] === null ? 'not scanned' : $sum['score'] . '/100'),
                'server'  => array('label' => 'Web server', 'value' => SSInfo_Helpers::server_label()),
                'cpu'     => array('label' => 'CPU load', 'value' => SSInfo_Tools::cpu_load_text()),
            ),
        );
        return $info;
    }

    /* Admin bar -------------------------------------------------------- */

    public static function admin_bar($bar) {
        if (!is_admin_bar_showing() || !current_user_can('manage_options')) {
            return;
        }
        if (SSInfo_Helpers::get('maintenance_on')) {
            $bar->add_node(array(
                'id'    => 'ssinfo-maint',
                'title' => '<span style="background:#dc2626;color:#fff;padding:2px 8px;border-radius:10px;font-size:11px">' . esc_html(SSInfo_Helpers::t('Maintenance mode')) . '</span>',
                'href'  => self::page_url() . '#tools',
            ));
        }
        if (!SSInfo_Helpers::get('admin_bar')) {
            return;
        }
        $sum   = SSInfo_Scanner::summary();
        $level = SSInfo_Scanner::status_level($sum['score']);
        $label = ($sum['score'] === null) ? '?' : (int) $sum['score'];
        $bar->add_node(array(
            'id'    => 'ssinfo',
            'title' => '<span style="color:' . esc_attr(self::color($level)) . ';font-size:16px;line-height:1">&#9679;</span> ' . esc_html($label),
            'href'  => self::page_url(),
            'meta'  => array('title' => 'Server & Security Info'),
        ));
    }

    /* Dashboard widget ------------------------------------------------- */

    public static function dashboard_widget() {
        if (!current_user_can('manage_options')) {
            return;
        }
        wp_add_dashboard_widget('ssinfo_widget', 'Server & Security Info', array(__CLASS__, 'render_widget'));
    }

    public static function render_widget() {
        $sum   = SSInfo_Scanner::summary();
        $level = SSInfo_Scanner::status_level($sum['score']);
        $st    = SSInfo_Monitor::stats();
        echo '<p style="font-size:28px;margin:0;color:' . esc_attr(self::color($level)) . '"><strong>' . esc_html($sum['score'] === null ? '?' : (int) $sum['score']) . '</strong><span style="font-size:13px;color:#646970"> / 100</span></p>';
        if ($sum['score'] === null) {
            echo '<p>' . esc_html(SSInfo_Helpers::t('Run the first scan to see your security score.')) . '</p>';
        } else {
            $c = $sum['counts'];
            echo '<p>' . esc_html(sprintf(SSInfo_Helpers::t('%1$s problem(s), %2$s warning(s). Last scan: %3$s.'), isset($c['bad']) ? $c['bad'] : 0, isset($c['warn']) ? $c['warn'] : 0, SSInfo_Helpers::ago($sum['time']))) . '</p>';
        }
        if ($st['up_pct'] !== null) {
            echo '<p>' . esc_html(sprintf(SSInfo_Helpers::t('Uptime (last 24h): %s'), $st['up_pct'] . '%')) . '</p>';
        }
        echo '<p><a class="button button-primary" href="' . esc_url(self::page_url()) . '">' . esc_html(SSInfo_Helpers::t('Open Server & Security Info')) . '</a></p>';
    }
}
