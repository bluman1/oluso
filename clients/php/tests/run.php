<?php
// Runs every test: php tests/run.php. Needs PHP 8.1 or later with curl and json, and no packages.

declare(strict_types=1);

require __DIR__ . '/lib.php';

T::lint(dirname(__DIR__));
if (T::$failed !== []) {
    T::end();
}

require __DIR__ . '/../src/autoload.php';
require __DIR__ . '/psr_stubs.php';
require __DIR__ . '/laravel_stubs.php';

use Oluso\Client;
use Oluso\Exchange;
use Oluso\HttpRequest;
use Oluso\LaravelMiddleware;
use Oluso\Psr15Middleware;

T::begin();
$sidecar = T::serve(__DIR__ . '/sidecar.php');
$logged = [];
$settings = ['base_url' => $sidecar, 'token' => 'test-token', 'timeout_ms' => 500,
    'logger' => static function (string $message) use (&$logged): void {
        $logged[] = $message;
    }];
$request = static fn (string $mode = '', ?string $body = null): array => ['method' => 'POST',
    'url' => '/pay?mode=' . $mode, 'host' => 'shop.example.com', 'client_ip' => '203.0.113.7',
    'headers' => [['User-Agent', 'x'], ['X-Twice', '1'], ['X-Twice', '2']], 'body' => $body];

T::group('settings', static function (): void {
    T::throws(static fn () => new Client(['tokne' => 'x']), 'a misspelled setting');
    T::throws(static fn () => new Client(['base_url' => 'ftp://host']), 'a base URL that is not http');
    T::throws(static fn () => new Client(['base_url' => '127.0.0.1:9180']), 'a base URL with no scheme');
    T::throws(static fn () => new Client(['timeout_ms' => 0]), 'no timeout');
    T::throws(static fn () => new Client(['max_body' => -1]), 'a negative body limit');
    T::throws(static fn () => new Client(['token' => "a\nb"]), 'a token with a line break');
    T::throws(static fn () => new Client(['action' => 'checkout']), 'a hook that is not callable');
    T::is('http://127.0.0.1:9180', (new Client())->setting('base_url'), 'the default base URL');
    T::is(300, (new Client())->setting('timeout_ms'), 'the default timeout');
    putenv('OLUSO_API_TOKEN=from-env');
    T::is('from-env', (new Client())->setting('token'), 'the token from the environment');
    putenv('OLUSO_API_TOKEN');
});

T::group('request parts', static function (): void {
    foreach (['/a%2Fb?x=1' => '/a%2Fb?x=1', '//x' => '//x', '' => '/', '*' => '*', 'http://h.example/p?q' => '/p?q',
        'http://h.example?q' => '/?q', 'http://h.example' => '/'] as $in => $want) {
        T::is($want, HttpRequest::pathAndQuery((string) $in), 'path and query of "' . $in . '"');
    }
    $server = ['HTTP_USER_AGENT' => 'x', 'HTTP_X_API_KEY' => 'k', 'CONTENT_TYPE' => 'text/plain',
        'CONTENT_LENGTH' => '3', 'REQUEST_METHOD' => 'POST'];
    T::is([['User-Agent', 'x'], ['X-Api-Key', 'k'], ['Content-Type', 'text/plain'], ['Content-Length', '3']],
        HttpRequest::headersFromServer($server), 'headers from $_SERVER');
    $body = HttpRequest::multipart('multipart/form-data; boundary="B1"', ['a' => 'x', 'b' => ['c' => 'y', 'd' => null]],
        ['f' => "ca\"t\r\n.png"]);
    T::is("--B1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n"
        . "--B1\r\nContent-Disposition: form-data; name=\"b[c]\"\r\n\r\ny\r\n"
        . "--B1\r\nContent-Disposition: form-data; name=\"b[d]\"\r\n\r\n\r\n"
        . "--B1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"ca%22t%0D%0A.png\"\r\n"
        . "Content-Type: application/octet-stream\r\n\r\n\r\n--B1--\r\n",
        $body, 'a rebuilt multipart body');
    T::is(null, HttpRequest::multipart('application/json', ['a' => 'x'], []), 'no multipart body for another type');
});

T::group('whole and cut bodies', static function (): void {
    $form = 'multipart/form-data; boundary=B1';
    $rebuilt = "--B1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n";
    $file = "--B1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"%s\"\r\nContent-Type: application/octet-stream\r\n\r\n\r\n";
    $cases = [
        'no body' => [['', '', '', '', [], []], [null, true]],
        'whole' => [['abcd', 'text/plain', '4', '', [], []], ['abcd', true]],
        'chunked' => [['abcd', 'text/plain', '', 'chunked', [], []], ['abcd', true]],
        'the client stopped sending' => [['ab', 'text/plain', '4', '', [], []], ['ab', false]],
        'over the limit' => [['abcdefghi', 'text/plain', '99', '', [], []], ['abcdefghi', true]], // the client class cuts it
        'unreadable' => [['', 'text/plain', '4', '', [], []], [null, false]],
        'a form' => [['', $form, '60', '', ['a' => 'x'], []], [$rebuilt . "--B1--\r\n", true]],
        'a form with no file chosen' => [['', $form, '60', '', ['a' => 'x'], ['f' => '']], [$rebuilt . sprintf($file, '') . "--B1--\r\n", true]],
        'a form with a file' => [['', $form, '60', '', ['a' => 'x'], ['f' => 'c.png']], [$rebuilt . sprintf($file, 'c.png') . "--B1--\r\n", false]],
        'a form PHP threw away' => [['', $form, '60', '', [], []], [null, false]],
        'a chunked form PHP threw away' => [['', $form, '', 'chunked', [], []], [null, false]],
        'a chunked body PHP threw away' => [['', 'text/plain', '', 'chunked', [], []], [null, false]],
        'a Content-Length that is not a number' => [['', 'text/plain', 'x', '', [], []], [null, false]],
    ];
    foreach ($cases as $name => [$in, $want]) {
        $got = HttpRequest::body($in[0], $in[1], $in[2], $in[3], $in[4], $in[5], 8);
        T::is($want, [$got['body'], $got['body_complete']], "body: $name");
    }
});

T::group('check', static function () use ($settings, $request): void {
    $client = new Client(array_merge($settings, [
        'action' => static fn (array $r): string => 'checkout',
        'target' => static fn (array $r): string => 'ada@example.com',
        'keys' => static fn (array $r): array => ['card' => 'fp_1'],
        'account' => static fn (array $r): array => ['email' => 'ada@example.com', 'email_verified' => true],
    ]));
    $decision = $client->judge(static fn (): array => $request('', 'user=ada'), []);
    T::is(['ol_1', 'allow', true, false, true, false],
        [$decision->reference, $decision->verdict, $decision->enforced, $decision->stop, $decision->record, $decision->failed],
        'the decision');
    $want = ['method' => 'POST', 'url' => '/pay?mode=', 'host' => 'shop.example.com', 'client_ip' => '203.0.113.7',
        'headers' => [['User-Agent', 'x'], ['X-Twice', '1'], ['X-Twice', '2']], 'body' => 'user=ada',
        'action' => 'checkout', 'target' => 'ada@example.com', 'keys' => ['card' => 'fp_1'],
        'account' => ['email' => 'ada@example.com', 'email_verified' => true]];
    T::is([$want], T::received('checks'), 'the check request');

    $client = new Client(array_merge($settings, ['action' => static fn (array $r): array => ['mixed_form', 'login']]));
    $client->judge(static fn (): array => $request(), []);
    $check = T::received('checks')[0];
    T::is(['login', 'mixed_form'], [$check['action'] ?? null, $check['prefer_action'] ?? null],
        'an action, and the one for a policy that lacks it');

    foreach ([[['a' => 'edit', 'b' => 'draft'], ['edit', 'draft']], [[], null], [null, null]] as [$barred, $sent]) {
        $client = new Client(array_merge($settings, ['not_actions' => static fn (array $r): ?array => $barred]));
        $client->judge(static fn (): array => $request(), []);
        T::is($sent, T::received('checks')[0]['not_actions'] ?? null, 'actions that a route must not give');
    }

    $client = new Client(array_merge($settings, ['max_body' => 4]));
    $client->judge(static fn (): array => $request('', 'abcdefgh'), []);
    $client->judge(static fn (): array => $request('', "\xff\x00"), []);
    $client->judge(static fn (): array => $request('', null), []);
    $client->judge(static fn (): array => ['body_complete' => false] + $request('', null), []);
    $client->judge(static fn (): array => $request('', 'abcd'), []);
    [$cut, $binary, $none, $unread, $whole] = T::received('checks', 5);
    T::is(['abcd', false], [$cut['body'], $cut['body_complete'] ?? null], 'a body over the limit is cut, and says so');
    T::is(['', false], [$unread['body'] ?? null, $unread['body_complete'] ?? null], 'an unread body');
    T::is(['abcd', false], [$whole['body'], isset($whole['body_complete'])], 'a body at the limit is whole');
    T::is([base64_encode("\xff\x00"), false], [$binary['body_base64'] ?? null, isset($binary['body'])], 'a binary body');
    T::is([false, false], [isset($none['body']), isset($none['body_base64'])], 'no body');
});

T::group('edge fields', static function () use ($settings, $request): void {
    $cases = [
        'no hook' => [null, []],
        'nothing' => [static fn (array $r): ?array => null, []],
        'one field' => [static fn (array $r): array => ['scheme' => 'HTTPS'], ['scheme' => 'https']],
        'all fields' => [static fn (array $r): array => ['country' => 'NZ', 'asn' => '64500', 'scheme' => 'https'],
            ['country' => 'NZ', 'asn' => 64500, 'scheme' => 'https']],
        'unusable values' => [static fn (array $r): array => ['country' => '', 'asn' => 'AS1', 'scheme' => 'ftp', 'x' => 1], []],
    ];
    foreach ($cases as $name => [$hook, $want]) {
        (new Client(array_merge($settings, ['edge' => $hook])))->judge(static fn (): array => $request(), []);
        $sent = array_intersect_key(T::received('checks')[0], ['country' => 1, 'asn' => 1, 'scheme' => 1, 'x' => 1]);
        T::is($want, $sent, "edge: $name");
    }
});

T::group('stop', static function () use ($settings, $request): void {
    $decision = (new Client($settings))->judge(static fn (): array => $request('stop'), []);
    T::is([true, 'challenge', 429, '{"error":"Challenge"}'],
        [$decision->stop, $decision->verdict, $decision->answer->status, $decision->answer->body], 'a stop');
    T::is(['Set-Cookie', 'b=2'], $decision->answer->headers[2], 'the answer\'s headers keep their order');
    T::received('checks');
});

T::group('failures', static function () use ($settings, $request, &$logged): void {
    $cases = ['error' => [], 'junk' => [], 'noanswer' => [], 'badanswer' => [], 'slow' => ['timeout_ms' => 100],
        'token' => ['token' => 'wrong'], 'refused' => ['base_url' => 'http://127.0.0.1:1'],
        'hook' => ['action' => static function (): string {
            throw new RuntimeException('hidden');
        }]];
    foreach ($cases as $mode => $change) {
        $logged = [];
        $started = microtime(true);
        $decision = (new Client(array_merge($settings, $change)))->judge(static fn (): array => $request($mode . '&q=hidden'), []);
        $took = microtime(true) - $started;
        T::is([false, null, 'allow', false, true],
            [$decision->stop, $decision->reference, $decision->verdict, $decision->record, $decision->failed], "$mode fails open");
        T::is([1, false], [count($logged), str_contains(implode('', $logged), 'hidden')], "$mode is logged without contents");
        if ($mode === 'slow') {
            T::is(true, $took < 0.6, 'the timeout ends a slow check');
            usleep(1000000); // the fake sidecar serves one request at a time
        }
    }
    $decision = (new Client(array_merge($settings, ['fail_open' => false])))->judge(static fn (): array => $request('error'), []);
    T::is([true, 503, '{"error":"Unavailable"}', true],
        [$decision->stop, $decision->answer->status, $decision->answer->body, $decision->failed], 'fail closed');
    T::received('checks');
});

// The sidecar may ask a challenge provider about an answer, which takes longer than a check.
T::group('an answer to a challenge gets longer', static function () use ($settings, $request): void {
    $client = new Client(array_merge($settings, ['timeout_ms' => 100]));
    $answer = ['url' => '/.oluso/challenge?mode=slow'] + $request();
    $decision = $client->judge(static fn (): array => $answer, []);
    T::is(['ol_1', false], [$decision->reference, $decision->failed], 'a slow answer to a POST is waited for');
    $decision = $client->judge(static fn (): array => ['method' => 'GET'] + $answer, []);
    T::is([null, true], [$decision->reference, $decision->failed], 'a slow answer to a GET is not');
    usleep(1000000); // the fake sidecar serves one request at a time
    T::received('checks', 2);
});

T::group('record', static function () use ($settings, $request, &$logged): void {
    $client = new Client($settings);
    $judge = static fn (string $mode): Exchange => new Exchange($client->judge(static fn (): array => $request($mode), []));
    $exchange = $judge('');
    $exchange->setOutcome('card_declined');
    $exchange->headerOutcome('failure');
    $exchange->setKey('card', 'fp_9');
    $client->record($exchange, 402);
    $client->record($judge(''), 200);
    T::is([['reference' => 'ol_1', 'status' => 402, 'outcome' => 'card_declined', 'keys' => ['card' => 'fp_9']],
        ['reference' => 'ol_1', 'status' => 200]], T::received('records', 2), 'records');
    $exchange = $judge('');
    $exchange->setOutcome('sign_in_failed', 'failure');
    $client->record($exchange, 200);
    T::is([['reference' => 'ol_1', 'status' => 200, 'outcome' => 'failure', 'prefer_outcome' => 'sign_in_failed']],
        T::received('records'), 'an outcome, and the one for a policy that lacks it');
    $exchange = $judge('');
    $exchange->setOutcome('sign_in_failed', 'failure');
    $exchange->setOutcome('purchased');
    $client->record($exchange, 200);
    T::is([['reference' => 'ol_1', 'status' => 200, 'outcome' => 'purchased']], T::received('records'), 'the last one set');
    $client->record($judge('norecord'), 200);
    $client->record($judge('noreference'), 200);
    $client->record($judge('error'), 200);
    T::is([], T::received('records', 0), 'nothing to record');
    $gone = new Exchange(new Oluso\Decision('ol_gone', 'allow', true, false, true));
    $logged = [];
    $client->record($gone, 200);
    T::is(1, count($logged), 'a forgotten reference is logged, not thrown');
    T::received('records');
    T::received('checks');
});

T::group('plain PHP', static function () use ($sidecar): void {
    $site = T::serve(__DIR__ . '/site.php', ['OLUSO_TEST_SIDECAR' => $sidecar]);
    $got = T::http('GET', $site . '/a%2Fb?next=%2Fhome', ['Host: shop.example.com', 'User-Agent: x']);
    T::is([200, 'app allow ol_1'], [$got['status'], $got['body']], 'an allowed request');
    $check = T::received('checks')[0];
    T::is(['GET', '/a%2Fb?next=%2Fhome', 'shop.example.com', '127.0.0.1', false],
        [$check['method'], $check['url'], $check['host'], $check['client_ip'], isset($check['body'])], 'its check');
    $names = array_map(static fn (array $pair): string => strtolower($pair[0]) . '=' . $pair[1], $check['headers']);
    T::is(true, in_array('user-agent=x', $names, true), 'its headers');
    T::is([['reference' => 'ol_1', 'status' => 200]], T::received('records'), 'its record');

    $got = T::http('GET', $site . '/?mode=stop');
    T::is([429, '{"error":"Challenge"}', ['application/json'], ['a=1', 'b=2']],
        [$got['status'], $got['body'], $got['headers']['content-type'], $got['headers']['set-cookie']], 'a stopped request');
    T::is([], T::received('records', 0), 'a stopped request is not recorded');

    foreach (['/header' => 'wrong password', '/flushed' => 'part one,part two', '/empty' => ''] as $path => $body) {
        $got = T::http('GET', $site . $path);
        T::is([$body, false], [$got['body'], isset($got['headers']['x-oluso-outcome'])], "$path hides the outcome header");
        T::is([['reference' => 'ol_1', 'status' => 200, 'outcome' => 'failure']], T::received('records'), "$path is recorded");
    }

    $got = T::http('GET', $site . '/declined');
    T::is([402, false], [$got['status'], isset($got['headers']['x-oluso-outcome'])], 'a declined card');
    T::is([['reference' => 'ol_1', 'status' => 402, 'outcome' => 'card_declined', 'keys' => ['card' => 'fp_9']]],
        T::received('records'), 'its record');

    T::is(500, T::http('GET', $site . '/crash')['status'], 'a crash');
    T::is(500, T::received('records')[0]['status'], 'its record');
    $got = T::http('GET', $site . '/late');
    T::is([503, 'from the app\'s own shutdown function'], [$got['status'], $got['body']], 'the app\'s shutdown function runs');
    T::is(503, T::received('records')[0]['status'], 'the record waits for it');

    T::received('checks');
    T::is('{"a":1}', T::http('POST', $site . '/body', ['Content-Type: application/json'], '{"a":1}')['body'],
        'the app reads the body too');
    T::is('{"a":1}', T::received('checks')[0]['body'], 'the sidecar gets the body');
    $photo = T::$dir . '/cat.png';
    file_put_contents($photo, 'not really a picture');
    $got = T::http('POST', $site . '/upload', [], ['title' => 'Cat', 'coupon' => 'SAVE', 'photo' => new CURLFile($photo, null, 'cat.png')]);
    T::is('Cat|cat.png', $got['body'], 'the app reads an upload');
    $check = T::received('checks')[0];
    T::is(false, $check['body_complete'] ?? null, 'an upload is not whole');
    T::is([true, true, false, ['code' => 'SAVE']], [str_contains($check['body'], "name=\"title\"\r\n\r\nCat\r\n"),
        str_contains($check['body'], 'filename="cat.png"'), str_contains($check['body'], 'picture'), $check['keys']],
        'the sidecar gets the fields and no file contents');
    T::http('POST', $site . '/', [], ['title' => 'Cat']);
    T::is(false, isset(T::received('checks')[0]['body_complete']), 'a multipart form without files is whole');
    T::received('records', 3);

    $got = T::http('GET', $site . '/?mode=error');
    T::is([200, 'app allow none'], [$got['status'], $got['body']], 'the app runs when the sidecar fails');
    $closed = T::serve(__DIR__ . '/site.php', ['OLUSO_TEST_SIDECAR' => $sidecar, 'OLUSO_TEST_CLOSED' => '1']);
    $got = T::http('GET', $closed . '/?mode=error');
    T::is([503, '{"error":"Unavailable"}'], [$got['status'], $got['body']], 'fail closed');
    T::received('checks');
});

T::group('PSR-15', static function () use ($settings): void {
    $factory = new OlusoTest\Factory();
    $middleware = new Psr15Middleware(new Client($settings), $factory, $factory);
    $request = new OlusoTest\ServerRequest();
    $request->headers = ['Host' => ['shop.example.com'], 'X-Twice' => ['1', '2']];
    $request->body = new OlusoTest\Stream('user=ada');
    $seen = null;
    $response = $middleware->process($request, new OlusoTest\Handler(
        static function ($request) use (&$seen): OlusoTest\Response {
            $seen = $request->getBody()->getContents();
            $request->getAttribute('oluso')->setKey('card', 'fp_9');
            $response = new OlusoTest\Response(402);
            return $response->withAddedHeader('x-oluso-outcome', 'Card_Declined');
        }
    ));
    T::is(['user=ada', 402, ''], [$seen, $response->getStatusCode(), $response->getHeaderLine('X-Oluso-Outcome')], 'the app runs');
    $check = T::received('checks')[0];
    T::is(['/pay?mode=', 'shop.example.com', '203.0.113.7', 'user=ada',
        [['Host', 'shop.example.com'], ['X-Twice', '1'], ['X-Twice', '2']]],
        [$check['url'], $check['host'], $check['client_ip'], $check['body'], $check['headers']], 'the check');
    T::is([['reference' => 'ol_1', 'status' => 402, 'outcome' => 'card_declined', 'keys' => ['card' => 'fp_9']]],
        T::received('records'), 'the record');

    $request->body = new OlusoTest\Stream('stream', false);
    $request->headers['Content-Length'] = ['6'];
    $middleware->process($request, new OlusoTest\Handler(static function ($request) use (&$seen): OlusoTest\Response {
        $seen = $request->getBody()->getContents();
        return new OlusoTest\Response(200);
    }));
    $check = T::received('checks')[0];
    T::is(['stream', '', false], [$seen, $check['body'] ?? null, $check['body_complete'] ?? null], 'a body that can be read once is left alone');
    T::received('records');

    // A body that can be read once counts as whole only when it is known to be empty. An HTTP/2 body needs no
    // Content-Length, so a missing one proves nothing, except on a GET.
    $once = static function (string $method, array $headers, bool $sized) use ($request, $middleware): mixed {
        $request->method = $method;
        $request->headers = ['Host' => ['shop.example.com']] + $headers;
        $request->body = new OlusoTest\Stream($sized ? '' : 'hidden', false, $sized);
        $middleware->process($request, new OlusoTest\Handler(static fn (): OlusoTest\Response => new OlusoTest\Response(200)));
        T::received('records');
        return T::received('checks')[0]['body_complete'] ?? true;
    };
    T::is(false, $once('POST', [], false), 'a POST with no Content-Length and no size is not whole');
    T::is(true, $once('POST', [], true), 'a POST whose stream has size 0 is whole');
    T::is(false, $once('POST', ['Content-Length' => ['500']], true), 'a size-0 stream does not override a Content-Length of 500');
    T::is(false, $once('POST', ['Transfer-Encoding' => ['chunked']], true), 'a size-0 stream does not override a chunked body');
    T::is(true, $once('POST', ['Content-Length' => ['0']], false), 'a POST with Content-Length 0 is whole');
    T::is(false, $once('POST', ['Content-Length' => ['x']], false), 'a Content-Length that is not a number proves nothing');
    T::is(true, $once('GET', [], false), 'a GET with neither header is whole');
    T::is(false, $once('GET', ['Transfer-Encoding' => ['chunked']], false), 'a chunked GET is not whole');
    $request->method = 'POST';

    $request->attributes['mode'] = 'stop';
    $response = $middleware->process($request, new OlusoTest\Handler(static function (): OlusoTest\Response {
        throw new LogicException('the app ran');
    }));
    T::is([429, '{"error":"Challenge"}', ['a=1', 'b=2']],
        [$response->getStatusCode(), $response->getBody()->getContents(), $response->getHeaders()['Set-Cookie']], 'a stop');
    $request->attributes['mode'] = '';
    try {
        $middleware->process($request, new OlusoTest\Handler(static function (): OlusoTest\Response {
            throw new LogicException('app');
        }));
    } catch (LogicException $e) {
        T::is('app', $e->getMessage(), 'the app\'s exception goes on');
    }
    T::is(500, T::received('records')[0]['status'], 'and is recorded as a 500');
    T::received('checks');
});

T::group('Laravel', static function () use ($settings): void {
    $middleware = new LaravelMiddleware(new Client($settings));
    $make = static fn (string $mode, string $type = 'application/json', string $content = '{"a":1}'): Illuminate\Http\Request =>
        new Illuminate\Http\Request(new OlusoTest\Bag(['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/pay?mode=' . $mode]),
            new OlusoTest\HeaderBag(['host' => 'internal', 'x-twice' => ['1', '2'], 'content-type' => $type]),
            new OlusoTest\Bag(['title' => 'Cat']), new OlusoTest\Bag(['photo' => new OlusoTest\UploadedFile()]), $content);
    $request = $make('');
    $response = $middleware->handle($request, static function ($request): Symfony\Component\HttpFoundation\Response {
        $request->attributes->get('oluso')->setKey('card', 'fp_9');
        return new Symfony\Component\HttpFoundation\Response('no', 402, ['X-Oluso-Outcome' => 'card_declined']);
    });
    T::is([402, null], [$response->getStatusCode(), $response->headers->get('X-Oluso-Outcome')], 'the app runs');
    T::is([], T::received('records', 0), 'nothing is recorded before terminate');
    $middleware->terminate($request, $response);
    T::is([['reference' => 'ol_1', 'status' => 402, 'outcome' => 'card_declined', 'keys' => ['card' => 'fp_9']]],
        T::received('records'), 'the record');
    $check = T::received('checks')[0];
    T::is(['POST', '/pay?mode=', 'shop.example.com', '203.0.113.7', '{"a":1}'],
        [$check['method'], $check['url'], $check['host'], $check['client_ip'], $check['body']], 'the check');
    T::is(true, in_array(['x-twice', '2'], $check['headers'], true), 'its headers');

    $request = $make('stop', 'multipart/form-data; boundary=B1', '');
    $response = $middleware->handle($request, static function (): never {
        throw new LogicException('the app ran');
    });
    T::is([429, '{"error":"Challenge"}', ['a=1', 'b=2'], null], [$response->getStatusCode(), $response->getContent(),
        $response->headers->all()['set-cookie'], $response->headers->get('Content-Length')], 'a stop');
    $middleware->terminate($request, $response);
    T::is([], T::received('records', 0), 'a stop is not recorded');
    $check = T::received('checks')[0];
    $body = $check['body'];
    T::is(false, $check['body_complete'] ?? null, 'an upload is not whole');
    T::is([true, true], [str_contains($body, "name=\"title\"\r\n\r\nCat"), str_contains($body, 'filename="cat.png"')],
        'a multipart body is rebuilt');
});

T::end();
