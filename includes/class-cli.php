<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * WP-CLI commands for Server & Security Info.
 */
class SSInfo_CLI {

    /**
     * Run the security scan.
     *
     * ## OPTIONS
     *
     * [--group=<group>]
     * : Only scan one group (core, perf, exposure, headers, files, accounts, dns).
     *
     * [--format=<format>]
     * : table (default), json or csv.
     *
     * ## EXAMPLES
     *
     *     wp ssinfo scan
     *     wp ssinfo scan --group=exposure --format=json
     *
     * @param array $args
     * @param array $assoc
     */
    public function scan($args, $assoc) {
        $format = isset($assoc['format']) ? $assoc['format'] : 'table';
        if (!empty($assoc['group'])) {
            if (!isset(SSInfo_Scanner::groups()[$assoc['group']])) {
                WP_CLI::error('Unknown group.');
            }
            SSInfo_Scanner::run_group($assoc['group']);
        } else {
            SSInfo_Scanner::run_all();
        }
        $rows = array();
        foreach (SSInfo_Scanner::raw_checks() as $c) {
            if (!empty($assoc['group']) && $c['group'] !== $assoc['group']) {
                continue;
            }
            $e      = SSInfo_Scanner::export_check($c);
            $rows[] = array('id' => $e['id'], 'group' => $e['group'], 'status' => $e['status'], 'title' => $e['title'], 'detail' => $e['detail']);
        }
        WP_CLI\Utils\format_items($format, $rows, array('id', 'group', 'status', 'title', 'detail'));
        $sum = SSInfo_Scanner::summary();
        WP_CLI::log('Score: ' . ($sum['score'] === null ? 'n/a' : $sum['score'] . '/100'));
    }

    /**
     * Show the last known score and uptime.
     */
    public function status() {
        $sum = SSInfo_Scanner::summary();
        $st  = SSInfo_Monitor::stats();
        WP_CLI::log('Score: ' . ($sum['score'] === null ? 'not scanned' : $sum['score'] . '/100'));
        WP_CLI::log('Monitor: ' . $st['status'] . ', uptime 24h: ' . ($st['up_pct'] === null ? 'n/a' : $st['up_pct'] . '%'));
    }
}
