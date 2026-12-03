<?php declare(strict_types=1);
/**
 * Variadic callback that records a fixed event id
 *
 * Parent hooks change arity across majors; a variadic invokable accepts any
 * argument list without per-version wrappers.
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * @since  3.0.0
 */
final class RecordEvent
{
    public function __construct(
        private readonly int $eventId,
    ) {
    }

    public static function of(int $eventId): self
    {
        return new self($eventId);
    }

    /**
     * @throws void
     */
    public function __invoke(mixed ...$args): bool
    {
        return Event::save($this->eventId);
    }
}
