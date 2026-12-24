<?php
// Runs the plugin's tests: php tests/run.php. Needs PHP 8.1 or later with curl and json, and ../php beside it.

declare(strict_types=1);

require __DIR__ . '/../../php/tests/lib.php';

T::lint(dirname(__DIR__));
foreach (glob(__DIR__ . '/../oluso/client/*.php') as $copy) {
    $source = __DIR__ . '/../../php/src/' . basename($copy);
    T::is(true, is_file($source) && file_get_contents($copy) === file_get_contents($source),
        basename($copy) . ' matches clients/php (run sync.sh)');
}
if (T::$failed !== []) {
    T::end();
}

T::begin();
$sidecar = T::serve(__DIR__ . '/../../php/tests/sidecar.php');
$site = T::serve(__DIR__ . '/site.php', ['OLUSO_TEST_SIDECAR' => $sidecar]);

T::group('requests', static function () use ($site): void {
    $got = T::http('GET', $site . '/hello?x=1');
    T::is([200, 'page allow', ['ran']], [$got['status'], $got['body'], $got['headers']['x-later-plugin']], 'an allowed page');
    $check = T::received('checks')[0];
    T::is(['/hello?x=1', '127.0.0.1', false, false, false, false], [$check['url'], $check['client_ip'], isset($check['action']),
        isset($check['country']), isset($check['asn']), isset($check['scheme'])], 'its check');
    T::is([['reference' => 'ol_1', 'status' => 200]], T::received('records'), 'its record');

    $got = T::http('GET', $site . '/hello?mode=stop');
    T::is([429, '{"error":"Challenge"}', false], [$got['status'], $got['body'], isset($got['headers']['x-later-plugin'])],
        'a stop comes before other plugins run');
    T::is([], T::received('records', 0), 'a stop is not recorded');
    T::received('checks');

    T::http('GET', $site . '/hello?edge=1');
    $check = T::received('checks')[0];
    T::is(['NZ', 64500, 'https'], [$check['country'], $check['asn'], $check['scheme']], 'the oluso_edge filter');
    T::http('GET', $site . '/hello?filters=1');
    $check = T::received('checks')[0];
    T::is(['203.0.113.7', 'comment', ['code' => 'SAVE']], [$check['client_ip'], $check['action'], $check['keys']], 'the other filters');
    T::received('records', 2);

    $photo = T::$dir . '/cat.png';
    file_put_contents($photo, 'not really a picture');
    T::http('POST', $site . '/wp-admin/async-upload.php', [], ['name' => 'Cat', 'file' => new CURLFile($photo, null, 'cat.png')]);
    $check = T::received('checks')[0];
    T::is([true, false], [str_contains($check['body'], "name=\"name\"\r\n\r\nCat\r\n"), $check['body_complete'] ?? null],
        'an upload is marked as not whole');
    T::http('POST', $site . '/hello', [], 'a=1');
    $check = T::received('checks')[0];
    T::is(['a=1', false], [$check['body'], isset($check['body_complete'])], 'a whole form is not');
    T::received('records', 2);

    T::is('page unchecked', T::http('GET', $site . '/wp-cron.php')['body'], 'WP-Cron is not checked');
    T::is([], T::received('checks', 0), 'and sends nothing');
    T::is('page allow', T::http('GET', $site . '/hello?mode=error')['body'], 'the page loads when the sidecar fails');
    T::received('checks');
});

T::group('outcomes', static function () use ($site): void {
    $declined = ['outcome' => 'card_declined'];
    $cases = [
        '/declined' => $declined,
        '/declined-saved-card' => ['outcome' => 'card_declined', 'keys' => ['card' => 'fp_9']],
        '/declined-again' => $declined,
        '/declined-blocks' => $declined,
        '/redirected' => [],
        '/redirected-blocks' => [],
        '/paid-second-try' => [],
        '/webhook' => [],
        '/own-outcome' => ['outcome' => 'purchased', 'keys' => ['card' => 'fp_1']],
    ];
    foreach ($cases as $path => $want) {
        T::http('GET', $site . $path);
        T::is([array_merge(['reference' => 'ol_1', 'status' => 200], $want)], T::received('records'), $path);
    }
    $pay = static function (array $fields) use ($site): array {
        T::http('POST', $site . '/pay-again', [], http_build_query($fields));
        return T::received('records')[0];
    };
    T::is('card_declined', $pay(['payment_method' => 'card'])['outcome'] ?? null, 'a second decline on the pay page');
    T::is(null, $pay(['payment_method' => 'card', 'terms-field' => '1'])['outcome'] ?? null, 'terms not accepted');
    T::is(null, $pay([])['outcome'] ?? null, 'no payment method');
    T::received('checks');

    T::http('POST', $site . '/wp-login.php', [], 'log=ada&pwd=x');
    T::is('failure', T::received('records')[0]['outcome'] ?? null, 'a failed sign-in');
    T::is('ada', T::received('checks')[0]['target'] ?? null, 'the account it was for');
});

T::group('bad settings', static function () use ($sidecar): void {
    $site = T::serve(__DIR__ . '/site.php', ['OLUSO_TEST_SIDECAR' => $sidecar, 'OLUSO_TEST_TIMEOUT' => 'text']);
    T::is('page unchecked', T::http('GET', $site . '/hello')['body'], 'the site stays up');
    T::is(true, str_contains((string) file_get_contents(T::$dir . '/server.log'), 'oluso: Oluso timeout_ms'), 'and says why');
});

T::end();
