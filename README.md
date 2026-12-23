<p align="center">
  <a href="https://github.com/moursalinislambd/Server-Security-Info-Pro/stargazers"><img src="https://img.shields.io/github/stars/moursalinislambd/Server-Security-Info-Pro?style=flat&logo=github" alt="Stars"></a>
  <a href="https://github.com/moursalinislambd/Server-Security-Info-Pro/issues"><img src="https://img.shields.io/github/issues/moursalinislambd/Server-Security-Info-Pro?style=flat&logo=github" alt="Issues"></a>
  <a href="https://github.com/moursalinislambd/Server-Security-Info-Pro/blob/main/LICENSE"><img src="https://img.shields.io/github/license/moursalinislambd/Server-Security-Info-Pro?style=flat" alt="License"></a>
  <a href="https://github.com/moursalinislambd/Server-Security-Info-Pro/commits/main"><img src="https://img.shields.io/github/last-commit/moursalinislambd/Server-Security-Info-Pro?style=flat" alt="Last Commit"></a>
  <a href="https://onexusdev.xyz/"><img src="https://img.shields.io/badge/Website-onexusdev.xyz-0A66C2?style=flat&logo=googlechrome&logoColor=white" alt="Website"></a>
  <a href="https://github.com/moursalinislambd/"><img src="https://img.shields.io/badge/Author-moursalinislambd-181717?style=flat&logo=github&logoColor=white" alt="Author"></a>
</p>
## 1. Introduction

Server & Security Info Pro scans a WordPress site, gives it a **security
score**, explains every finding in plain language (English or Bengali /
বাংলা) and fixes common problems with switches that can be turned off
again. Nothing runs on visitor page loads.

The Pro edition contains everything in the free edition plus: file
change monitor, WPScan vulnerability check, extra URL and keyword
monitors, branded client reports with weekly email and white label,
maintenance mode, auto-update switches and settings export / import.

## 2. Requirements

| Item | Requirement |
|----|----|
| WordPress | 6.0 or newer |
| PHP | 7.4 or newer (8.x recommended) |
| Server | Any. Two optional features write `.htaccess` rules and therefore need Apache or LiteSpeed. Nginx rules are shown instead. |
| Loopback requests | The site must be able to request its own address (most hosts allow it). If not, affected checks say "could not check". |
| Optional | A free WPScan API token (vulnerability check), a Telegram bot or webhook URL (alerts) |

## 3. Installation

1.  Unzip the download. Inside is `server-security-info-pro.zip` (the
    plugin) and this documentation.
2.  In WordPress go to **Plugins → Add New → Upload Plugin**, choose
    `server-security-info-pro.zip` and click **Install Now**, then
    **Activate**.
3.  Open **Server & Security** in the admin menu.

<div class="note">

**Already using the free edition?** Install and activate Pro. The free
edition is deactivated automatically and all settings are kept. Do not
run both at the same time.

</div>

## 4. First steps

1.  The first scan starts automatically. Wait until the progress bar
    ends.
2.  Open **Hardening** and press **Turn on all recommended protections**
    (6 low-risk switches).
3.  Open **Monitor & alerts**, add your email (or Telegram / webhook)
    and press **Send test alert**.
4.  When you are sure the site is clean, open **Tools → File change
    monitor** and press **Create / update baseline**.
5.  Optional: add a WPScan token (Tools → Vulnerability database).

The language switch (EN / বাংলা) and the light / dark button are in the
top-right corner. They are saved per user.

## 5. Dashboard guide

| Tab | What you find |
|----|----|
| Overview | Security score gauge with trend, KPI cards (uptime, response time, problems, warnings, updates, disk, database, PHP), response chart, issue donut, "what to fix first", recent activity. |
| Security | All checks grouped by area with search and filters. Each check explains *why it matters* and *how to fix*. Buttons: **Fix now**, **Accept risk**. |
| Server | PHP, database, storage, content and plugin information, PHP extensions, disk forecast. |
| Hardening | Reversible protections, failed-login limits, blocked IP list, wp-config / Nginx snippets. |
| Monitor & alerts | Uptime status, response chart, extra URL monitors, background monitor settings, alert channels, downtime and security events. |
| Activity | Log of plugin / theme / user changes, administrator logins, lockouts and protection switches. |
| Inventory | Plugins and themes with update status, largest database tables, scheduled tasks (WP-Cron). |
| Tools | File change monitor, client report, vulnerability database, maintenance mode, settings backup, cleanup, integrity check, suspicious file scan, error log, system information. |

## 6. Security scanner

About 45 checks run in groups (WordPress & updates, performance,
exposure, headers, files, accounts, known vulnerabilities, SSL & email
DNS). Results are cached, and a full scan also runs once a day from
WP-Cron.

### Status meanings

| Status | Meaning |
|----|----|
| Good | Nothing to do. |
| Warning | Worth improving. |
| Problem | Should be fixed soon. |
| Could not check | The plugin could not reach the thing it needs (for example a host blocks loopback requests). It never reports "secure" in that case. |
| Accepted risk | You chose to ignore it; it no longer lowers the score. |

The score starts at 100. Each problem subtracts its weight, each warning
about 40% of it.

## 7. Hardening

All switches take effect immediately and can be switched off at any
time.

| Switch | Effect |
|----|----|
| Block username enumeration | Blocks `/?author=N`, hides the REST users list and user sitemap from visitors. |
| Disable XML-RPC | Turns off `xmlrpc.php`. Keep it on if you use Jetpack or the mobile app. |
| Hide WordPress version | Generator tag, version query strings, `X-Powered-By`. |
| Generic login errors | Same message for wrong user or password. |
| Disable file editor | Removes the theme / plugin editor (does not edit `wp-config.php`). |
| Limit failed logins | Per-IP lockout. Configure attempts, window, lockout time and the IP source (use the Cloudflare / proxy option only when you really are behind one). |
| Security headers | Basic set, HSTS (6 months), Permissions-Policy. |
| Auto-update plugins / themes (Pro) | Installs updates automatically. Keep daily backups. |
| Protect sensitive files (.htaccess) | Folder listing off, backups / logs / dotfiles / readme blocked. A backup of `.htaccess` is made first and the change is rolled back automatically if the site stops answering. |
| Block PHP in uploads (.htaccess) | Stops uploaded PHP files from running. |

## 8. Monitor & alerts

- **Background monitor**: WP-Cron checks your home page every 5 / 15 /
  30 / 60 minutes. The site counts as up when it answers with a code
  below 500. Two failed checks in a row trigger an alert, and a recovery
  message follows.
- **Alert channels**: email (one or more addresses), Telegram (bot
  token + chat ID) and a webhook (Discord, Slack or custom JSON, https
  only). Press **Send test alert** after saving.
- **Daily scan** alerts about new problems. The optional **weekly
  report** is the branded client report.
- **Instant alert** when an account receives the administrator role.

<div class="warn">

**WP-Cron note.** WP-Cron runs when the site gets visits. For exact
timing add a real server cron job that calls `wp-cron.php` every 5
minutes (and set `DISABLE_WP_CRON` to true).

</div>

## 9. Pro features

### File change monitor

1.  Tools → File change monitor → **Create / update baseline** (only
    when the site is clean).
2.  The plugin compares code files daily. Updates made through WordPress
    (core, plugin, theme version changes) are accepted automatically.
    Changes in a component whose version did *not* change are reported
    as new / modified / deleted files and you receive an alert.
3.  Review the list, restore clean copies if needed, then press **Create
    / update baseline** again to accept the current state.

### Vulnerability database (WPScan)

Create a free account at wpscan.com, copy the API token and paste it in
Tools → Vulnerability database. Each plugin and theme is looked up (name
and version only), cached for 3 days, at most 10 new lookups per scan.
The free plan allows roughly 25 requests per day, so large sites
complete over several days.

### Extra URL and keyword monitors

Monitor tab → add up to 5 addresses, one per line. Add `| text` to
require text on the page, for example
`https://example.com/shop | Add to cart`.

### Client report and white label

Tools → Client report: set your brand, client name, logo (https),
colour, footer and recipients. **Open report** shows it in a new tab
where **Print / PDF** saves a PDF. **Download** saves HTML and **Email
now** sends it. Tick **White label** to hide developer credits in the
dashboard and in reports.

### Maintenance mode

Visitors see a 503 maintenance page. Administrators and the listed IP
addresses see the real site. The uptime monitor pauses while it is on.
An admin bar badge reminds you.

### Settings export / import

Export produces JSON you can import on another site. Passwords, tokens
and `.htaccess` switches are never included.

## 10. Tools

- **Safe cleanup**: revisions, spam and trashed comments, old
  auto-drafts, expired transients, orphaned meta. Always confirm and
  back up first.
- **Core file integrity**: compares core files with the official
  WordPress.org checksums (external request).
- **Suspicious file scan**: recently modified PHP files and well-known
  malware patterns. It is a heuristic; review flagged files manually.
- **Error log viewer**: shows the end of the PHP / WordPress log and can
  empty it.
- **Email delivery test**, **system information** (copy for support
  tickets), **optional online checks** (domain expiry through rdap.org,
  off by default).

## 11. WP-CLI

wp ssinfo scan \[--group=\<group\>\] \[--format=table\|json\|csv\]\
wp ssinfo status

Groups: `core, perf, exposure, headers, files, accounts, vuln, dns`.

## 12. Developer notes

- Filter `ssinfo_sslverify` (default `true`) controls SSL verification
  for the plugin's loopback requests. Return `false` only on local
  development with self-signed certificates.
- Prefix for options, hooks, classes and constants: `ssinfo_`,
  `SSInfo_`, `SSINFO_`.
- Data is stored in options (`ssinfo_*`, non-autoloaded except settings
  and summary) and user meta. Everything is removed on uninstall.
- Translations: the Bengali file is `languages/bn.php`;
  `languages/server-security-info.pot` is the template for other
  languages.
- No obfuscated or encrypted code, no external libraries and no CDN
  files are used.

## 13. Privacy & external services

| Service | When | What is sent |
|----|----|----|
| api.wordpress.org | PHP support check (during scans), core checksums (when you press Verify) | PHP version / WordPress version and locale (through WordPress core functions) |
| wpscan.com | Only after you add a token | Plugin / theme slug and version |
| rdap.org | Only if you tick the optional domain check | Your domain name |
| api.telegram.org | Only if you configure Telegram | Alert text |
| Your webhook URL | Only if you configure it | Alert text |

No analytics or tracking. Nothing is sent to the author.

## 14. FAQ & troubleshooting

### Many checks say "could not check".

Your host blocks the site from requesting itself. Ask the host to allow
loopback requests (cURL to the site's own domain). On local environments
with self-signed certificates use the `ssinfo_sslverify` filter.

### The uptime monitor does not record anything.

WP-Cron may be disabled or the site has no visitors. See the WP-Cron
note in section 8.

### Enabling an .htaccess feature failed.

The file may not be writable, the server may not be Apache / LiteSpeed,
or the server rejected the rules and the plugin rolled the change back
automatically (your site stays as it was). Use the Nginx rules shown in
the Hardening tab on Nginx.

### I locked myself out with the login limit.

Wait for the lockout time, or use `wp option delete ssinfo_locks` and
delete the `_transient_ssinfo_lock_*` options, or temporarily rename the
plugin folder over FTP.

### The file monitor shows many changes after a manual upload.

Changes outside of normal updates are reported on purpose. Review them,
then create a new baseline.

### Can I translate it?

Yes. Use `languages/server-security-info.pot` with any gettext editor.

## 15. Update & uninstall

Update by installing the newer ZIP over the old one (Plugins → Add New →
Upload → Replace). Settings are kept. Deleting the plugin removes all
options, user settings, scheduled tasks and the `.htaccess` blocks
created by the plugin. Deactivating removes the `.htaccess` blocks;
activating again restores the ones you enabled.

## 16. Credits & support

**Developed by OnexusDev X Moursalin**\
GitHub: [github.com/moursalin](https://github.com/moursalin)\
Website: [onexusdev.xyz](https://onexusdev.xyz)

Support is provided through the item's comments / support channel on the
marketplace where you bought the plugin. Include the text from **Tools →
System information for support** in your message.

License: GPLv3 or later for the PHP code (split license applies to other
assets as stated on the marketplace item page).
