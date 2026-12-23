<?php
/**
 * Runs when the plugin is deleted from the dashboard: removes every option, transient,
 * scheduled task, user setting and the .htaccess blocks this plugin created.
 */
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

// Both editions share the same data: keep it while the other edition is still installed.
if (file_exists(WP_PLUGIN_DIR . '/server-security-info/server-security-info.php')) {
    return;
}

global $wpdb;

// Remove .htaccess blocks (best effort).
if (!function_exists('insert_with_markers')) {
    require_once ABSPATH . 'wp-admin/includes/misc.php';
}
if (!function_exists('get_home_path')) {
    require_once ABSPATH . 'wp-admin/includes/file.php';
}
$ssinfo_root = get_home_path() . '.htaccess';
if (file_exists($ssinfo_root) && is_writable($ssinfo_root)) {
    insert_with_markers($ssinfo_root, 'SSInfo Security', array());
}
$ssinfo_up = wp_upload_dir();
$ssinfo_uf = trailingslashit($ssinfo_up['basedir']) . '.htaccess';
if (file_exists($ssinfo_uf) && is_writable($ssinfo_uf)) {
    insert_with_markers($ssinfo_uf, 'SSInfo Uploads', array());
}

wp_clear_scheduled_hook('ssinfo_monitor_tick');
wp_clear_scheduled_hook('ssinfo_daily');
wp_clear_scheduled_hook('ssinfo_weekly');

$ssinfo_options = array(
    'ssinfo_settings', 'ssinfo_scan', 'ssinfo_summary', 'ssinfo_ignored', 'ssinfo_uploads', 'ssinfo_prev_bad',
    'ssinfo_monitor_log', 'ssinfo_monitor_state', 'ssinfo_incidents', 'ssinfo_trend', 'ssinfo_events',
    'ssinfo_integrity', 'ssinfo_suspicious', 'ssinfo_htaccess_backup', 'ssinfo_activity', 'ssinfo_score_history', 'ssinfo_locks', 'ssinfo_baseline', 'ssinfo_changes', 'ssinfo_changes_sig', 'ssinfo_url_state',
);
foreach ($ssinfo_options as $ssinfo_o) {
    delete_option($ssinfo_o);
}
delete_transient('ssinfo_dbinfo');
delete_transient('ssinfo_ucount');
delete_transient('ssinfo_toptables');
delete_transient('ssinfo_cleanup_counts');

// Login limiter transients.
$wpdb->query($wpdb->prepare(
    "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
    $wpdb->esc_like('_transient_ssinfo_') . '%',
    $wpdb->esc_like('_transient_timeout_ssinfo_') . '%'
));

// Cached vulnerability / RDAP lookups.
$wpdb->query($wpdb->prepare(
    "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
    $wpdb->esc_like('_transient_ssinfo_v_') . '%',
    $wpdb->esc_like('_transient_timeout_ssinfo_v_') . '%',
    $wpdb->esc_like('_transient_ssinfo_rdap_') . '%',
    $wpdb->esc_like('_transient_timeout_ssinfo_rdap_') . '%'
));
// User settings.
$wpdb->query($wpdb->prepare(
    "DELETE FROM {$wpdb->usermeta} WHERE meta_key IN (%s, %s, %s)",
    'ssinfo_lang', 'ssinfo_theme', 'ssinfo_last_login'
));
$wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->usermeta} WHERE meta_key = %s", 'ssinfo_onboarded'));
