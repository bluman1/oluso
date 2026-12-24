<?php
// Helpers for the tests: assertions, throwaway PHP servers, an HTTP client, and the fake sidecar's log.

declare(strict_types=1);

error_reporting(E_ALL);
set_error_handler(static function (int $level, string $message, string $file, int $line): bool {
    if ((error_reporting() & $level) === 0) {
        return false; // silenced with @
    }
    throw new ErrorException($message, 0, $level, $file, $line);
});

final class T
{
    public static int $passed = 0;
    /** @var string[] */
    public static array $failed = [];
    public static string $dir = '';
    /** @var resource[] */
    private static array $servers = [];

    public static function is(mixed $want, mixed $got, string $name): void
    {
        if ($want === $got) {
            self::$passed++;
            return;
        }
        self::$failed[] = $name;
        echo "FAIL $name\n  want " . var_export($want, true) . "\n  got  " . var_export($got, true) . "\n";
    }

    public static function throws(callable $run, string $name): void
    {
        try {
            $run();
        } catch (InvalidArgumentException $e) {
            self::$passed++;
            return;
        }
        self::is('InvalidArgumentException', 'nothing thrown', $name);
    }

    /** Runs one group of checks. An exception fails the group and the rest go on. */
    public static function group(string $name, callable $run): void
    {
        try {
            $run();
        } catch (Throwable $e) {
            self::$failed[] = $name;
            echo "FAIL $name\n  " . get_class($e) . ': ' . $e->getMessage() . ' at ' . $e->getFile() . ':' . $e->getLine() . "\n";
        }
    }

    public static function lint(string $dir): void
    {
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
        foreach ($files as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $output = [];
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($file->getPathname()) . ' 2>&1', $output, $code);
            self::is(0, $code, 'php -l ' . $file->getPathname() . ' ' . ($code === 0 ? '' : implode(' ', $output)));
        }
    }

    public static function begin(): void
    {
        self::$dir = sys_get_temp_dir() . '/oluso-test-' . bin2hex(random_bytes(6));
        mkdir(self::$dir);
        register_shutdown_function(static function (): void {
            foreach (self::$servers as $server) {
                proc_terminate($server);
            }
            foreach (glob(self::$dir . '/*') ?: [] as $file) {
                unlink($file);
            }
            rmdir(self::$dir);
        });
    }

    /** Starts PHP's built-in server on a free port and returns its base URL. */
    public static function serve(string $router, array $env = []): string
    {
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $address = stream_socket_get_name($probe, false);
        fclose($probe);
        $log = ['file', self::$dir . '/server.log', 'a'];
        $command = [PHP_BINARY, '-d', 'display_errors=0', '-d', 'log_errors=1', '-S', $address, $router];
        $process = proc_open($command, [['file', '/dev/null', 'r'], $log, $log], $pipes, null,
            array_merge(getenv(), ['OLUSO_TEST_DIR' => self::$dir], $env));
        if (!is_resource($process)) {
            throw new RuntimeException('could not start the test server');
        }
        self::$servers[] = $process;
        $port = (int) substr($address, strrpos($address, ':') + 1);
        for ($i = 0; $i < 100; $i++) {
            $socket = @fsockopen('127.0.0.1', $port, $code, $message, 1.0);
            if ($socket !== false) {
                fclose($socket);
                return 'http://' . $address;
            }
            usleep(50000);
        }
        throw new RuntimeException('the test server did not start: ' . file_get_contents(self::$dir . '/server.log'));
    }

    /** @return array{status: int, headers: array<string, string[]>, body: string} */
    public static function http(string $method, string $url, array $headers = [], mixed $body = null): array
    {
        $got = [];
        $curl = curl_init($url);
        curl_setopt_array($curl, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_PROXY => '',
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$got): int {
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) {
                    $got[strtolower(trim($parts[0]))][] = trim($parts[1]);
                }
                return strlen($line);
            },
        ]);
        if ($body !== null) {
            curl_setopt($curl, CURLOPT_POSTFIELDS, $body);
        }
        $text = curl_exec($curl);
        if ($text === false) {
            throw new RuntimeException('request failed: ' . curl_error($curl));
        }
        return ['status' => curl_getinfo($curl, CURLINFO_RESPONSE_CODE), 'headers' => $got, 'body' => $text];
    }

    /** What the fake sidecar received since the last call: 'checks' or 'records'. Waits for at least $count. */
    public static function received(string $kind, int $count = 1): array
    {
        $file = self::$dir . '/' . $kind . '.log';
        $lines = [];
        for ($i = 0; $i < 60; $i++) {
            clearstatcache();
            $lines = is_file($file) ? file($file, FILE_IGNORE_NEW_LINES) : [];
            if (count($lines) >= $count && $count > 0) {
                break;
            }
            if ($count === 0 && $i >= 4) {
                break; // time for a record that should not come
            }
            usleep(50000);
        }
        if (is_file($file)) {
            unlink($file);
        }
        return array_map(static fn (string $line): array => json_decode($line, true, 512, JSON_THROW_ON_ERROR), $lines);
    }

    public static function end(): never
    {
        $failed = count(self::$failed);
        echo self::$passed . ' passed, ' . $failed . " failed\n";
        exit($failed === 0 ? 0 : 1);
    }
}
