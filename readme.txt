=== Juslintek Security ===
Contributors: juslintek
Tags: security, firewall, two factor, malware, login security
Requires at least: 6.4
Tested up to: 7.1
Requires PHP: 8.1
Stable tag: 2.0.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Firewall, login rate limiting, security headers, file integrity, malware scanning, and TOTP two-factor authentication.

== Description ==

Juslintek Security provides a web application firewall, login rate limiting, HTTP security headers, file-integrity monitoring, pure-PHP malware and CVE scanning, and TOTP two-factor authentication for WordPress.

**Features:**

* Web application firewall (SQLi, XSS, path traversal, scanner rules, and IP blocklists)
* Login rate limiting and lockout
* Security response headers (with optional CSP and HSTS)
* File-integrity monitoring and pure-PHP malware and YARA rule scanning
* CVE vulnerability scanning for WordPress Core, plugins, and themes
* TOTP two-factor authentication

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/`.
2. Activate the plugin through the **Plugins** menu in WordPress.
3. Configure it from **Settings > Juslintek Security** in the WordPress admin.

== Frequently Asked Questions ==

= Does this plugin make external HTTP requests? =

Only when you trigger WordPress Core or plugin checksum verification (against official WordPress.org endpoints), CVE vulnerability checks, or optional threat intelligence and signature feeds that you enable. It never phones home or sends analytics.

= Where do I get support? =

Open an issue on the plugin's GitHub repository.

== Third-Party Services ==

This plugin makes outbound requests only for optional security verification and threat-intelligence features:

= WordPress.org Checksums and Source Diff =

When you run a File Integrity or Malware scan or view a core/plugin file diff, the plugin queries the official WordPress.org Core Checksums API (`https://api.wordpress.org/core/checksums/1.0/`), WordPress.org Plugin Checksums (`https://downloads.wordpress.org/plugin-checksums/`), WordPress Core SVN (`https://core.svn.wordpress.org/`), and WordPress.org Plugins SVN (`https://plugins.svn.wordpress.org/`) to compare local core and plugin files against official releases.

* [WordPress.org Privacy Policy](https://wordpress.org/about/privacy/)

= WPVulnerability Database =

When CVE vulnerability scanning is enabled or run on demand, the plugin queries the WPVulnerability API (`https://www.wpvulnerability.net/`) to check installed WordPress Core, plugin, and theme versions against known CVEs. Responses are cached locally for 24 hours.

* [WPVulnerability](https://www.wpvulnerability.net/)

= Optional Threat Signature Feeds =

If you manually configure custom signature or IP feed URLs in the Feeds tab, the plugin fetches those user-supplied HTTPS URLs on demand or via scheduled refresh. No custom feed URL is contacted unless you enter and enable it.

= YARA Forge Open-Source Ruleset =

When an administrator enables or triggers YARA Forge synchronization, the plugin queries the GitHub Releases API for `YARAHQ/yara-forge` (`https://github.com/YARAHQ/yara-forge`) to download the curated `yara-forge-rules-core.zip` `.yar` ruleset into local storage for pure-PHP signature matching.

* [YARA Forge Repository](https://github.com/YARAHQ/yara-forge)
* [GitHub Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement)

= Open-Source IP & Exploit Intelligence (Keyless) =

When enabled or refreshed by an administrator, the plugin queries public security intelligence feeds and caches results locally:

* **CISA Known Exploited Vulnerabilities (KEV):** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` — cross-referenced locally during CVE vulnerability scans to flag actively exploited vulnerabilities and ransomware campaigns.
* **CISA Cybersecurity Advisories RSS:** `https://www.cisa.gov/cybersecurity-advisories/all.xml` — displays recent CISA cybersecurity advisories and incident alerts in the security news stream.
* **WordPress.org Security News RSS:** `https://wordpress.org/news/category/security/feed/` — displays recent WordPress security advisories.
* **PHP.net Atom Feed:** `https://www.php.net/feed.atom` — tracks recent PHP security and version release announcements.
* **GitHub Composer Security Advisories API:** `https://api.github.com/advisories` — surfaces PHP/Composer ecosystem security advisories.
* **Shodan InternetDB:** `https://internetdb.shodan.io/` — checks the site's public server IPv4/IPv6 address for exposed ports, CPEs, and known vulnerabilities.
* **Ransomware.live Public API v2:** `https://api.ransomware.live/v2` — checks recent public ransomware leak disclosures and optional site-domain mentions (with `.onion` URLs stripped).
* **Public IP Blocklists:** Spamhaus DROP (`https://www.spamhaus.org/drop/drop.txt`), Emerging Threats Compromised IPs (`https://rules.emergingthreats.net/blockrules/compromised-ips.txt`), Abuse.ch Feodo Tracker (`https://feodotracker.abuse.ch/downloads/ipblocklist.txt`), and Blocklist.de (`https://lists.blocklist.de/lists/apache.txt`) — synced into the local WAF IP blocklist only when enabled.

= Optional Bring-Your-Own Threat Intelligence Connectors =

The following external connectors are disabled by default and make outbound requests only when explicitly configured with an API key/URL by the site administrator:

* **IntelOwl:** Queries a user-configured HTTPS IntelOwl instance (`/api/analyze_observable`).
* **AlienVault OTX:** Queries `https://otx.alienvault.com/api/v1/` using a user-supplied OTX API key.
* **Abuse.ch ThreatFox / URLhaus:** Queries `https://threatfox-api.abuse.ch/api/v1/` using a user-supplied Abuse.ch Auth-Key.
* **BYO AI / Ollama:** Disabled unless explicitly configured by an administrator in General Settings. Connects to a local Ollama server (`http://localhost:11434` / `127.0.0.1` / `::1` or HTTPS) or a user-configured OpenAI-compatible HTTPS API, and sends only a sanitized, non-secret configuration posture summary (never passwords, salts, tokens, or API keys).

== Changelog ==

= 2.0.0 =
* Full WAF, pure-PHP malware & YARA signature scanner, CVE scanner, file-integrity monitor, security headers, setup wizard, and TOTP two-factor authentication release under Juslintek Security.

= 1.0.0 =
* Initial release.

== Upgrade Notice ==

= 2.0.0 =
Full security suite release with TOTP 2FA, WAF, CVE scanning, and file-integrity monitoring.
