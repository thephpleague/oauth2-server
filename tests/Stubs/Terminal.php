<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use function array_values;
use function function_exists;
use function is_resource;
use function microtime;
use function proc_close;
use function proc_get_status;
use function proc_open;
use function proc_terminate;
use function str_contains;
use function str_replace;
use function stream_get_contents;
use function stream_set_blocking;
use function trim;
use function usleep;

/**
 * Runs PHP code on a terminal of its own, to find out whether OpenSSL asks there for a pass phrase.
 *
 * In the process of PHPUnit, such a question would block the tests on a terminal, and go unnoticed without one.
 */
final class Terminal
{
    private const TIME_LIMIT = 20.0;

    /**
     * Return everything that appears on the terminal, or null if this system can't provide one.
     *
     * The process is stopped when it asks for a pass phrase, or when the time is up.
     */
    public static function run(string $code, string ...$arguments): ?string
    {
        if (PHP_OS_FAMILY === 'Windows' || !function_exists('proc_open') || !function_exists('posix_setsid')) {
            return null;
        }

        // Without a new session, OpenSSL would use the terminal that the tests were started from
        $code = 'if (posix_setsid() === -1) { exit("No new session"); } require $argv[1]; ' . $code;
        $command = [PHP_BINARY, '-r', $code, '--', __DIR__ . '/../../vendor/autoload.php', ...array_values($arguments)];
        $process = @proc_open($command, [['pty'], ['pty'], ['pty']], $pipes);

        if (!is_resource($process)) {
            return null;
        }

        stream_set_blocking($pipes[1], false);

        $output = '';
        $end = microtime(true) + self::TIME_LIMIT;

        do {
            $isRunning = proc_get_status($process)['running'];
            // Reading from a terminal that the process has closed is an error
            $output .= (string) @stream_get_contents($pipes[1]);

            if ($isRunning && (str_contains($output, 'pass phrase') || microtime(true) > $end)) {
                proc_terminate($process, 9);
                $output .= "\n(stopped)";

                break;
            }

            usleep(10000);
        } while ($isRunning);

        proc_close($process);

        return trim(str_replace("\r\n", "\n", $output));
    }
}
