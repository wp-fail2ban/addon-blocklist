<?php
/**
 * `wp fail2ban blocklist status`
 *
 * @package wp-fail2ban-addon-blocklist/cli
 * @since   3.1.0
 */
declare(strict_types=1);

namespace WP_fail2ban\Addon\Blocklist\cli\Command;

use WP_fail2ban\Addon\Blocklist\lib\BlocklistStatus;
use WP_fail2ban\CLI\v1\Handler;
use WP_fail2ban\CLI\v1\UnknownNameException;

defined('ABSPATH') or defined('WP_CLI') or exit; // @codeCoverageIgnore

/**
 * Blocklist activity document for operators.
 *
 * @phpstan-import-type BlocklistStatusDocument from \WP_fail2ban\Addon\Blocklist\Types\BlocklistStatus
 */
class StatusCommand
{
    /**
     * Show Blocklist activity status.
     *
     * Prints the same document as GET wp-fail2ban/v1/blocklist/status.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : Render format (table, json, csv, yaml, ...).
     *
     * [--fields=<fields>]
     * : Limit output to specific fields.
     *
     * [--field=<field>]
     * : Print one field.
     *
     * ## EXAMPLES
     *
     *     wp fail2ban blocklist status
     *
     * @when after_wp_load
     *
     * @param array<int, string>   $args
     * @param array<string, mixed> $assoc_args
     *
     * @throws void
     */
    public function status($args, $assoc_args): void
    {
        try {
            $document = BlocklistStatus::document();
            $format = (isset($assoc_args['format']) && is_string($assoc_args['format']) && '' !== $assoc_args['format'])
                ? $assoc_args['format']
                : 'table';
            $row = self::rowForFormat($document, $format);
            $fields = array_keys($row);
            $this->assertKnownFields($assoc_args, $fields);

            $formatter = new \WP_CLI\Formatter($assoc_args, $fields);
            $formatter->display_item($row);
        } catch (\Throwable $e) {
            Handler::abort($e);
        }
    }

    /**
     * @param array<string, mixed> $assoc_args
     * @param list<string>         $fields
     *
     * @throws UnknownNameException
     */
    private function assertKnownFields(array $assoc_args, array $fields): void
    {
        $requested = [];
        if (isset($assoc_args['field']) && is_string($assoc_args['field']) && '' !== $assoc_args['field']) {
            $requested[] = $assoc_args['field'];
        }
        if (isset($assoc_args['fields']) && is_string($assoc_args['fields']) && '' !== $assoc_args['fields']) {
            foreach (explode(',', $assoc_args['fields']) as $field) {
                $field = trim($field);
                if ('' !== $field) {
                    $requested[] = $field;
                }
            }
        }

        foreach ($requested as $field) {
            if (!in_array($field, $fields, true)) {
                throw new UnknownNameException(sprintf('Unknown field: %s', $field));
            }
        }
    }

    /**
     * Structured formats keep the document nested; table/csv flatten for readability.
     *
     * @param BlocklistStatusDocument $document
     * @return array<string, mixed>
     */
    private static function rowForFormat(array $document, string $format): array
    {
        if (in_array($format, ['json', 'yaml'], true)) {
            return $document;
        }

        return self::flattenRow($document);
    }

    /**
     * @param array<string, mixed> $document
     * @return array<string, mixed>
     */
    private static function flattenRow(array $document, string $prefix = ''): array
    {
        $row = [];
        foreach ($document as $key => $value) {
            $path = '' === $prefix ? (string) $key : $prefix.'.'.$key;
            if (is_array($value)) {
                $row += self::flattenRow(self::stringKeyed($value), $path);
                continue;
            }
            if (is_bool($value)) {
                $row[$path] = $value ? 'true' : 'false';
                continue;
            }
            if (null === $value) {
                $row[$path] = '';
                continue;
            }
            $row[$path] = $value;
        }

        return $row;
    }

    /**
     * Nested status values are associative; copy them so the keys are strings.
     *
     * @param array<mixed, mixed> $value
     * @return array<string, mixed>
     */
    private static function stringKeyed(array $value): array
    {
        $nested = [];
        foreach ($value as $key => $item) {
            $nested[(string) $key] = $item;
        }

        return $nested;
    }
}
