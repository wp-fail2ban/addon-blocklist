# WP fail2ban Blocklist

[![Release line](https://img.shields.io/badge/Canonical-3.x-blue?logo=github)](https://github.com/wp-fail2ban/addon-blocklist/releases)
[![PHP](https://img.shields.io/badge/PHP-7.4%2B-777BB4?logo=php&logoColor=white)](https://docs.wp-fail2ban.com/projects/wp-fail2ban-blocklist/en/3.1/installation.html)
[![Composer](https://img.shields.io/badge/Composer-available-885630?logo=composer)](https://packagist.org/packages/wp-fail2ban/addon-blocklist)
[![License](https://img.shields.io/badge/licence-GPL--3.0--or--later-blue)](https://www.gnu.org/licenses/gpl-3.0.html)
[![Documentation](https://img.shields.io/badge/docs-manual-blue)](https://docs.wp-fail2ban.com/projects/wp-fail2ban-blocklist/en/3.1/)

[![Signed tags](https://img.shields.io/badge/git%20tags-GPG%20signed-2e7d32?logo=git&logoColor=white)](https://github.com/wp-fail2ban/addon-blocklist/tags)
[![Signed archives](https://img.shields.io/badge/release%20archives-GPG%20signed-2e7d32?logo=gnuprivacyguard&logoColor=white)](https://github.com/wp-fail2ban/addon-blocklist/releases)
[![SBOM](https://img.shields.io/badge/SBOM-included-blue)](assets/bom.json)

Block hostile IP addresses before they attack your site, using intelligence shared by participating WP fail2ban installations.

This is the release repository for the **Canonical** edition of the WP fail2ban Blocklist add-on. It requires [WP fail2ban](https://github.com/wp-fail2ban/wp-fail2ban).

## Installation

The Blocklist add-on 3.1 requires PHP 7.4 or later and WP fail2ban.

Download the signed archive for the latest stable release from [GitHub Releases](https://github.com/wp-fail2ban/addon-blocklist/releases) and install it in WordPress, or, for a Composer-managed site:

```sh
composer require wp-fail2ban/addon-blocklist:^3.1
```

Activate the add-on, install the filters from its `filters.d/` directory (`wpf2b-blocklist-hard.conf` and `wpf2b-blocklist-soft.conf`) into fail2ban's `filter.d/` directory, and configure the corresponding jails.

See the [installation guide](https://docs.wp-fail2ban.com/projects/wp-fail2ban-blocklist/en/3.1/installation.html) for full instructions.

## Release integrity

Canonical releases have GPG-signed Git tags and detached GPG signatures for the release archives. The software bill of materials (SBOM) is included in the distribution at [`assets/bom.json`](assets/bom.json).

To verify a Git tag or a downloaded release archive, respectively:

```sh
git verify-tag <tag>
gpg --verify <signature-file> <archive-file>
```

Verify the signing key's fingerprint against a trusted source before relying on a signature.

See [GitHub Releases](https://github.com/wp-fail2ban/addon-blocklist/releases) for the release archives and their signatures.

## Editions

| Edition | Where to get it |
| --- | --- |
| **Free** | [WordPress Plugin Directory](https://wordpress.org/plugins/wpf2b-addon-blocklist/) |
| **Canonical** | [GitHub Releases](https://github.com/wp-fail2ban/addon-blocklist/releases) / [Composer](https://packagist.org/packages/wp-fail2ban/addon-blocklist) |
| **Premium** | [WP fail2ban](https://wp-fail2ban.com/) |

The `master` branch contains the current Canonical release.

## Documentation and support

- [Blocklist manual](https://docs.wp-fail2ban.com/projects/wp-fail2ban-blocklist/en/3.1/)
- [Release notes and downloads](https://github.com/wp-fail2ban/addon-blocklist/releases)
- [Website](https://addons.wp-fail2ban.com/blocklist/)
- [Support](https://wp-fail2ban.com/support/)

This is the release repository for the Blocklist add-on, rather than the development repository. For support, please use the channels listed on the support page.

For reporting security vulnerabilities, see the [security policy](SECURITY.md).

## Licence

WP fail2ban Blocklist Canonical is licensed under the [GNU General Public License, version 3](https://www.gnu.org/licenses/gpl-3.0.html) or later (GPL-3.0-or-later).
