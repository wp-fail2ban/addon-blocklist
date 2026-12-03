<?php declare(strict_types=1);
/**
 * Syslog wrapper
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

use WP_fail2ban\Addon\Blocklist\wpf2b\Port;
use WP_fail2ban\Addon\Blocklist\wpf2b\PortInterface;

defined('ABSPATH') or exit; // @codeCoverageIgnore

/**
 * @phpstan-import-type SyslogLevelType from \WP_fail2ban\Addon\Blocklist\Types\lib\Syslog
 */
class Syslog
{
    use SingletonTrait;

    /**
     * Port resolved for the current open/write/close session.
     *
     * @var PortInterface|null
     */
    private $port = null;

    /**
     * Open syslog
     *
     * @since  3.0.0
     *
     * @param  string   $facility
     * @throws void
     * @return bool
     */
    public function open(string $facility): bool
    {
        $this->port = Port::tryGet();
        if (null === $this->port) {
            return false;
        }

        return $this->port->syslogOpen($facility);
    }

    /**
     * Write to syslog
     *
     * Uses the port resolved by open(); no Port lookup (or try/catch) per call.
     *
     * @since  3.0.0
     *
     * @param  SyslogLevelType  $priority
     * @param  string           $message
     * @param  string           $IP
     * @throws void
     * @return bool
     */
    public function write($priority, string $message, string $IP): bool
    {
        return null !== $this->port
            && $this->port->syslogWrite($priority, $message, $IP);
    }

    /**
     * Close syslog
     *
     * @since  3.0.0
     *
     * @throws void
     * @return bool
     */
    public function close(): bool
    {
        if (null === $this->port) {
            return false;
        }

        $rv = $this->port->syslogClose();
        $this->port = null;

        return $rv;
    }

    /**
     * @since  3.0.0
     *
     * @param  SyslogLevelType  $level
     * @param  string           $msg
     * @param  string           $log
     * @param  string|null      $remote_addr
     * @throws void
     * @return bool
     */
    public function single(int $level, string $msg, string $log = 'WP_FAIL2BAN_AUTH_LOG', ?string $remote_addr = null): bool
    {
        $port = Port::tryGet();

        return null !== $port
            && $port->syslogSingle($level, $msg, $log, $remote_addr);
    }
}
