<?php
/**
 * Plugin Name: Server & Security Info Pro
 * Plugin URI: https://onexusdev.xyz
 * Description: Lightweight server health, security scanner, hardening toggles, uptime monitor with alerts, integrity scan and safe cleanup tools for WordPress. English + বাংলা.
 * Version: 3.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Author: OnexusDev X Moursalin
 * Author URI: https://onexusdev.xyz
 * License: GPLv3 or later
 * License URI: https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain: server-security-info
 * Domain Path: /languages
 */

if (!defined('ABSPATH')) {
    exit;
}

if (defined('SSINFO_VERSION')) {
    // Another edition of this plugin is already loaded: do nothing here.
    if (!function_exists('ssinfo_edition_notice')) {
        function ssinfo_edition_notice() {
            echo '<div class="notice notice-warning"><p>' . esc_html__('Server & Security Info: another edition of this plugin is already active. Please deactivate one of them.', 'server-security-info') . '</p></div>';
        }
        add_action('admin_notices', 'ssinfo_edition_notice');
    }
    return;
}

define('SSINFO_VERSION', '3.0.0');
define('SSINFO_FILE', __FILE__);
define('SSINFO_PATH', plugin_dir_path(__FILE__));
define('SSINFO_URL', plugin_dir_url(__FILE__));

// The Pro edition replaces the free edition: switch the free one off (settings are shared and kept).
add_action('admin_init', function () {
    if (!function_exists('is_plugin_active')) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    $lite = 'server-security-info/server-security-info.php';
    if (is_plugin_active($lite)) {
        deactivate_plugins($lite);
    }
});


require_once SSINFO_PATH . 'includes/class-helpers.php';
require_once SSINFO_PATH . 'includes/class-scanner.php';
require_once SSINFO_PATH . 'includes/class-hardening.php';
require_once SSINFO_PATH . 'includes/class-activity.php';
require_once SSINFO_PATH . 'includes/class-changes.php';
require_once SSINFO_PATH . 'includes/class-vuln.php';
require_once SSINFO_PATH . 'includes/class-report.php';
require_once SSINFO_PATH . 'includes/class-monitor.php';
require_once SSINFO_PATH . 'includes/class-tools.php';
require_once SSINFO_PATH . 'includes/class-integrations.php';

/**
 * Translate a string (built-in English/Bengali switch, falls back to WordPress i18n).
 */
function ssinfo__($text) {
    return SSInfo_Helpers::t($text);
}

/**
 * No-op marker for strings that are translated later (at output time).
 */
function ssinfo_n($text) {
    return $text;
}

SSInfo_Hardening::init();
SSInfo_Activity::init();
SSInfo_Report::init();
SSInfo_Monitor::init();
SSInfo_Integrations::init();

if (is_admin()) {
    require_once SSINFO_PATH . 'includes/class-admin.php';
    SSInfo_Admin::init();
}

if (defined('WP_CLI') && WP_CLI) {
    require_once SSINFO_PATH . 'includes/class-cli.php';
    WP_CLI::add_command('ssinfo', 'SSInfo_CLI');
}

register_activation_hook(__FILE__, array('SSInfo_Monitor', 'activate'));
register_deactivation_hook(__FILE__, array('SSInfo_Monitor', 'deactivate'));
