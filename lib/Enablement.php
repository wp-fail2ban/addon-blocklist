<?php
/**
 * Enable / disable without loading the thin switch class
 *
 * @package wp-fail2ban-addon-blocklist
 * @since   3.1.0
 */
declare(strict_types=1);

namespace WP_fail2ban\Addon\Blocklist\lib;

defined('ABSPATH') or exit; // @codeCoverageIgnore

/**
 * Single call site for {@see Enabled}.
 *
 * When the parent has no shared switch, the add-on stays on unless
 * {@see CONSTANT} is defined and false. That read does not load Enabled.php.
 *
 * @since  3.1.0
 */
final class Enablement
{
    /**
     * wp-config.php constant. Same string as {@see Enabled::CONSTANT}.
     *
     * @since  3.1.0
     */
    public const CONSTANT = 'WP_FAIL2BAN_ADDON_BLOCKLIST_ENABLED';

    /**
     * Whether the running parent ships the shared switch.
     *
     * @since  3.1.0
     * @throws void
     */
    public static function parentSwitchExists(): bool
    {
        return class_exists(\WP_fail2ban\Plugin\lib\Enabled::class);
    }

    /**
     * Whether Blocklist hooks should run.
     *
     * @since  3.1.0
     * @throws void
     */
    public static function isEnabled(): bool
    {
        if (!self::parentSwitchExists()) {
            return self::constantAllows();
        }

        return Enabled::isEnabled();
    }

    /**
     * Whether a PHP constant locks the switch.
     *
     * @since  3.1.0
     * @throws void
     */
    public static function isLocked(): bool
    {
        if (!self::parentSwitchExists()) {
            return defined(self::CONSTANT);
        }

        return Enabled::isLocked();
    }

    /**
     * Register the option when the parent can store it.
     *
     * @since  3.1.0
     * @throws void
     */
    public static function registerSetting(): void
    {
        if (!self::parentSwitchExists()) {
            return;
        }

        Enabled::registerSetting();
    }

    /**
     * On unless the constant is defined and false.
     *
     * Matches {@see \WP_fail2ban\Plugin\lib\Enabled::isEnabled()} for a defined constant.
     *
     * @since  3.1.0
     * @throws void
     */
    private static function constantAllows(): bool
    {
        if (!defined(self::CONSTANT)) {
            return true;
        }

        $constants = get_defined_constants(false);

        return array_key_exists(self::CONSTANT, $constants) && (bool) $constants[self::CONSTANT];
    }
}
