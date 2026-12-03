<?php declare(strict_types=1);
/**
 * Init Interface
 *
 * @since 3.0.0
 */

namespace WP_fail2ban\Addon\Blocklist;

/**
 * @since 3.0.0
 */
interface InitInterface
{
    public function plugins_loaded__early(): void;

    public function plugins_loaded(): void;

    public function init(): void;
}