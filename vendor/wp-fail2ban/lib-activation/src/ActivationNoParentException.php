<?php declare(strict_types=1);
/**
 * Activation Exceptions
 *
 * @package   wp-fail2ban/lib/activation
 * @author    Charles Lecklider <wordpress@invis.net>
 * @copyright 2021- Charles Lecklider
 * @license   AGPL-3.0-or-later
 * @since     2.0.0  New namespace
 * @since     1.0.0
 */

namespace    WP_fail2ban\Lib\Activation;

defined('ABSPATH') or exit; // @codeCoverageIgnore


/**
 * Parent plugin not loaded.
 *
 * @since 1.0.0
 */
class ActivationNoParentException extends \Exception
{

}
