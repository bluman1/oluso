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
        '/declined-in-a-batch' => $declined,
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

    $fails = static function (string $path, array $fields) use ($site): array {
        T::http('POST', $site . $path, [], http_build_query($fields));
        $record = T::received('records')[0];
        return [$record['outcome'] ?? null, $record['prefer_outcome'] ?? null];
    };
    $names = ['username' => 'ada', 'password' => 'x'];
    T::is(['failure', 'sign_in_failed'], $fails('/wp-admin/admin-ajax.php?fail=1', ['action' => 'theme_login'] + $names),
        "a failed sign-in in a theme's own form, and what an older policy counts it as");
    T::is(['failure', 'sign_in_failed'], $fails('/wp-json/jwt-auth/v1/token?fail=1', $names), 'and in the REST API');
    T::is(['failure', null], $fails('/my-account/?fail=1', ['login' => 'Log in'] + $names), "and in WooCommerce's form");
    T::received('checks', 3);
});

T::group('forms the path does not identify', static function () use ($site): void {
    $post = static function (string $path, array $fields) use ($site): array {
        T::http('POST', $site . $path, [], http_build_query($fields));
        $check = T::received('checks')[0];
        return [$check['prefer_action'] ?? $check['action'] ?? null, $check['target'] ?? null];
    };
    $sign_in = ['login' => 'Log in', 'username' => 'ada', 'password' => 'x'];
    $card = ['woocommerce_add_payment_method' => '1', 'payment_method' => 'card'];
    foreach (['/', '/checkout/', '/my-account/', '/wp-admin/admin-ajax.php'] as $path) {
        T::is(['login', 'ada'], $post($path, $sign_in), "a WooCommerce sign-in at $path");
    }
    T::is(['login', 'ada'], $post('/', ['wc_reset_password' => 'true', 'user_login' => 'ada']), 'a WooCommerce reset');
    T::is(['login', 'a@example.com'], $post('/', ['register' => 'Register', 'username' => 'ada', 'email' => 'a@example.com']),
        'a WooCommerce registration');
    T::is(['save_card', null], $post('/', $card), 'a saved card');
    T::is(['mixed_form', 'ada'], $post('/', $sign_in + $card + ['log' => 'junk']), 'a sign-in and a saved card');
    T::is(['mixed_form', 'ada'], $post('/', ['wc_reset_password' => 'true', 'user_login' => 'ada'] + $card),
        'a reset and a saved card');
    T::is(['mixed_form', 'ada'], $post('/wp-comments-post.php', $sign_in + ['comment' => 'Lovely']),
        'a sign-in and a comment');
    T::is([null, null], $post('/wp-comments-post.php', ['comment' => 'Lovely', 'email' => 'a@example.com']), 'a comment');
    T::is(['mixed_form', 'ada'], $post('/?rest_route=/wc/store/v1/batch', $sign_in), 'a sign-in and a REST call');
    T::is([null, null], $post('/?rest_route=/wc/store/v1/batch', $card), 'a REST call saves no card');
    T::is(['save_card', null], $post('/?rest_route=0', $card), 'WordPress takes 0 for no REST call, so this saves one');
    T::is(['login', 'ada'], $post('/?rest_route=0', $sign_in), 'and this is a sign-in');
    T::is([null, 'admin'], $post('/wp-login.php', ['log' => 'admin', 'pwd' => 'x'] + $sign_in + $card),
        "wp-login.php keeps its path's limits");
    T::is([null, null], $post('/wp-json/wc/store/v1/batch', $sign_in + $card), 'and so does the REST API');
    T::is([null, null], $post('/wp-comments-post.php', $card), 'a card is saved only from a page');
    T::is([null, null], $post('/', ['email' => 'a@example.com', 'username' => 'ada']), 'some other form');

    $page = ['post_password' => 'open-sesame', 'Submit' => 'Enter'];
    $postpass = '/wp-login.php?action=postpass';
    T::is(['page_password', null], $post($postpass, $page), "a protected page's password");
    T::is([null, null], $post('/wp-login.php', $page), 'the same fields in a sign-in');
    T::is([null, null], $post($postpass, ['action' => 'login'] + $page), 'the form names another action');
    T::is([null, null], $post($postpass . '&key=x', $page), 'the address names another action');
    T::is([null, 'admin'], $post($postpass, ['log' => 'admin', 'pwd' => 'x'] + $page), 'a sign-in with it');
    T::received('records', 24);
});

T::group('actions that an older policy lacks', static function () use ($site): void {
    $post = static function (string $path, array $fields, string $cookie = '') use ($site): array {
        T::http('POST', $site . $path, $cookie === '' ? [] : ["Cookie: $cookie"], http_build_query($fields));
        $check = T::received('checks')[0];
        return [$check['action'] ?? null, $check['prefer_action'] ?? null];
    };
    $sign_in = ['login' => 'Log in', 'username' => 'ada', 'password' => 'x'];
    T::is(['login', null], $post('/', $sign_in), 'a name that every policy has goes alone');
    T::is(['login', 'mixed_form'], $post('/', $sign_in + ['woocommerce_add_payment_method' => '1', 'payment_method' => 'card']),
        'two forms count as a sign-in');
    T::is(['login', 'page_password'], $post('/wp-login.php?action=postpass', ['post_password' => 'x']),
        'and so does the password of a page');
    T::is(['edit', 'edit_verified'], $post('/wp-admin/post.php', ['content' => 'x'], 'wordpress_logged_in_0a1b=1'),
        "an editor's save gets the stricter of the two");
    T::received('records', 4);
});

T::group('who is signed in', static function () use ($site, $sidecar): void {
    // The action, whether the sign-in cookie is still there, and whether the sender is kept from the editors' actions.
    $send = static function (string $url, array $fields, string $user, string $method = 'POST', array $more = []): array {
        $signed_in = $user === '' ? '' : "wordpress_logged_in_0a1b=$user; ";
        $cookies = 'theme=dark; ' . $signed_in . 'wp_woocommerce_session_0a1b=t';
        T::http($method, $url, ["Cookie: $cookies", ...$more], $method === 'GET' ? null : http_build_query($fields));
        $check = T::received('checks')[0];
        T::received('records');
        $sent = array_column($check['headers'], 1, 0)['Cookie'] ?? '';
        T::is(true, str_contains($sent, 'theme=dark') && str_contains($sent, 'wp_woocommerce_session_0a1b=t'),
            "the other cookies at $url");
        $barred = $check['not_actions'] ?? [];
        T::is(true, in_array($barred, [[], ['edit', 'edit_verified']], true), "the barred actions at $url");
        return [$check['prefer_action'] ?? $check['action'] ?? null, str_contains($sent, 'wordpress_logged_in_'),
            $barred !== []];
    };
    $post = static fn (string $path, mixed ...$more): array => $send($site . $path, ...$more);
    $ajax = '/wp-admin/admin-ajax.php';
    $autosave = ['action' => 'heartbeat', 'data' => ['wp_autosave' => ['post_id' => '12', 'content' => 'SELECT 1']]];
    T::is(['edit_verified', true, false], $post($ajax, $autosave, '1'), "the classic editor's autosave");
    T::is([null, true, true], $post($ajax, $autosave, '2'), "a customer's");
    T::is([null, false, true], $post($ajax, $autosave, 'made-up'), 'a made-up cookie');
    T::is([null, false, true], $post($ajax, $autosave, 'broken'), 'a cookie that WordPress fails to check');
    T::is([null, false, true], $post($ajax, $autosave, ''), 'no cookie');
    T::is([null, true, false], $post($ajax, ['action' => 'heartbeat'], '1'), 'a heartbeat with no post in it');
    T::is([null, true, false], $post($ajax, ['action' => 'example'] + $autosave, '1'), 'another action');
    T::is([null, true, false], $post('/', $autosave, '1'), 'the same fields on another page');
    $sign_in = ['login' => 'Log in', 'username' => 'ada', 'password' => 'x'];
    T::is(['login', true, false], $post($ajax, $sign_in + $autosave, '1'), 'a sign-in with the fields of an autosave');
    T::is(['login', true, true], $post('/', $sign_in, '2'), 'a sign-in by someone signed in as a customer');

    // Where an editor saves, and everywhere else. The path never picks an action for anyone but an editor, because
    // only the policy knows whether it has something stricter there.
    $saves = ['/wp-json/wp/v2/posts/12', '/wp-json/wp/v2/posts/12/autosaves', '/wp-json/wp/v2/pages',
        '/wp-json/wp/v2/blocks/5', '/wp-json/wp/v2/templates/example//index', '/wp-json/wc/v3/products/12',
        '/index.php/wp-json/wp/v2/posts/12', '/wp-admin/post.php', '/?rest_route=/wp/v2/posts/12'];
    $others = ['/', '/my-account/', '/wp-json/wc/store/v1/checkout', '/wp-json/wp/v2/users/2', '/wp-json/wp/v2/comments',
        '/wp-json/wp/v2/book', '/wp-json/wp/v2/login', '/wp-json/WP/v2//%70osts', '/wp-json/wp;x/v2/posts',
        '/wp-json/wp%2fv2%2fposts', '/a/%252e%252e/wp/v2/posts', '/a/%252e%252e/my-account/', '/checkout/wp/v2/posts',
        '/checkout/wp-json/wp/v2/posts', '/wp-content/plugins/example/wp-admin/post.php', '/wp-login.php/wp/v2/x'];
    foreach ([[$saves, 'edit_verified'], [$others, null]] as [$paths, $action]) {
        foreach ($paths as $path) {
            T::is([$action, true, false], $post($path, [], '1'), "an editor at $path");
            T::is([null, true, true], $post($path, [], '2'), "a customer at $path");
            T::is([null, false, true], $post($path, [], 'made-up'), "a made-up cookie at $path");
            T::is([null, false, true], $post($path, [], 'broken'), "a failed check at $path");
            T::is([null, false, true], $post($path, [], ''), "no cookie at $path");
        }
    }
    $post_12 = '/wp-json/wp/v2/posts/12';
    T::is([null, true, false], $post($post_12, [], '2', 'GET'), 'reading a post');
    T::is([null, true, false], $post($post_12, [], 'made-up', 'GET'), 'reading one with a made-up cookie');
    T::is([null, true, true], $post($post_12, [], '2', 'GET', ['X-HTTP-Method-Override: POST']), 'a save sent as a read');
    T::is([null, false, true], $post($post_12, [], 'made-up', 'GET', ['X-HTTP-Method: PUT']), 'the same, made up');
    T::is([null, true, true], $post("$post_12?_method=POST", [], '2', 'GET'), 'a save whose address names the method');
    T::is([null, false, true], $post("$post_12?_method=PUT", [], 'made-up', 'GET'), 'the same, made up, in the address');

    // WordPress's own files in a folder below the home page.
    $core = T::serve(__DIR__ . '/site.php', ['OLUSO_TEST_SIDECAR' => $sidecar, 'OLUSO_TEST_CORE' => 'http://localhost/wp']);
    T::is(['edit_verified', true, false], $send("$core/wp/wp-admin/post.php", [], '1'), 'the classic editor there');
    T::is([null, true, false], $send("$core/blog/wp-admin/post.php", [], '1'), 'and in a folder it does not use');
});

T::group('a method named in the address', static function () use ($site): void {
    // The request's own method, the methods that the header names, and whether the sender is kept from the editors'
    // actions.
    $send = static function (string $method, string $path, array $headers = [], ?string $body = null) use ($site): array {
        T::http($method, $site . $path, $headers, $body);
        T::received('records');
        $check = T::received('checks')[0];
        T::is($path, $check['url'], "the address at $path");
        $named = array_filter($check['headers'], static fn (array $header): bool =>
            strcasecmp($header[0], 'X-HTTP-Method-Override') === 0);
        return [$check['method'], array_column($named, 1), ($check['not_actions'] ?? []) !== []];
    };
    $sign_in = '/wp-json/example/v1/login';
    $header = 'X-HTTP-Method-Override';
    T::is(['GET', ['POST'], true], $send('GET', "$sign_in?_method=POST&username=ada&password=x"), 'a sign-in sent as a read');
    T::is(['GET', ['post'], true], $send('GET', "$sign_in?%5Fmethod=post"), 'spelled another way');
    T::is(['GET', ['POST'], true], $send('GET', "$sign_in?_method=POST", ["$header: GET"]), 'the address wins over a header');
    T::is(['POST', ['GET'], true], $send('POST', "$sign_in?_method=GET", ["$header: POST"], 'a=1'), 'a read sent as a post');
    T::is(['GET', ['POST'], true], $send('GET', $sign_in, ["$header: POST"]), 'a header alone stays');
    T::is(['GET', [], false], $send('GET', $sign_in), 'a read names none');
    T::is(['GET', [], false], $send('GET', "$sign_in?_method="), 'nor does an empty one');
    T::is(['GET', [], false], $send('GET', "$sign_in?_method%5B%5D=POST"), 'nor a list');
    T::is(['POST', [], true], $send('POST', $sign_in, [], '_method=GET'), 'WordPress reads none in the form');
});

T::group('a REST call named with rest_route', static function () use ($site, $sidecar): void {
    $post = static function (string $site, string $path, array $fields = [], array $headers = []): array {
        T::http('POST', $site . $path, $headers, http_build_query($fields));
        T::received('records');
        $check = T::received('checks')[0];
        return [$check['url'], $check['prefer_action'] ?? $check['action'] ?? null];
    };
    $route = '/wc/store/v1/batch';
    $batch = "/wp-json$route";
    T::is(["$batch?rest_route=$route", null], $post($site, "/?rest_route=$route"), 'on the home page');
    T::is(["$batch?a=1&rest_route=$route", null], $post($site, "/index.php?a=1&rest_route=$route"), 'at index.php');
    T::is(["$batch%0A?rest_route=$route%0a", null], $post($site, "/?rest_route=$route%0a"),
        'with a newline at the end, which WordPress looks past');
    T::is(["$batch?rest_route=wc/store/v1/batch", null], $post($site, '/?rest_route=wc/store/v1/batch'), 'with no first slash');
    T::is([$batch, null], $post($site, '/', ['rest_route' => $route]), 'in the form');
    T::is(['/wp-json/a%3Fb/?rest_route=/a%3Fb/', null], $post($site, '/?rest_route=/a%3Fb/'),
        'with a character that ends a path');
    foreach (['/?rest_route=', '/?rest_route=0'] as $url) {
        T::is([$url, null], $post($site, $url), "$url names none");
    }
    T::is(["/wp-login.php?rest_route=$route", null], $post($site, "/wp-login.php?rest_route=$route", ['log' => 'ada']),
        "a script that serves no REST call keeps its path, and its path's limits");
    foreach (['/shop/', '/members/login', '/wp-admin/', '/wp-content/plugins/example/index.php', '/shop/wp-json/wp/v2/posts',
        '/wp-json/wp/v2/types', '/index.php/shop/'] as $path) {
        T::is(["$path?rest_route=$route", 'mixed_form'], $post($site, "$path?rest_route=$route"), "a page and a call at $path");
        T::is([$path, 'mixed_form'], $post($site, $path, ['rest_route' => $route]), "with the call in the form at $path");
        [$url, $action] = $post($site, "$path?rest_route=0");
        T::is(["$path?rest_route=0", false], [$url, $action === 'mixed_form'], "no call at $path");
    }
    // What nginx does with try_files or a rewrite: the parameter repeats the path.
    foreach ([[$batch, $route], ['/wp-json/', '/'], ['/wp-json', '/'], ['/index.php/wp-json/a//b', '/a/b'],
        ['/wp-json/a%20b/', '/a+b']] as [$path, $same]) {
        T::is(["$path?rest_route=$same", null], $post($site, "$path?rest_route=$same"), "one call named twice at $path");
    }
    $in = static fn (string $home): string => T::serve(__DIR__ . '/site.php',
        ['OLUSO_TEST_SIDECAR' => $sidecar, 'OLUSO_TEST_HOME' => $home]);
    $folder = $in('http://localhost/blog');
    $users = 'rest_route=/wp/v2/users';
    foreach (['/blog' => '/blog', '/blog/' => '/blog', '/blog/index.php' => '/blog', '/' => ''] as $path => $start) {
        T::is(["$start/wp-json/wp/v2/users?$users", null], $post($folder, "$path?$users"), "a site in a folder, at $path");
    }
    T::is(["/blog/shop/?$users", 'mixed_form'], $post($folder, "/blog/shop/?$users"), 'and its other pages');

    // A site whose address can't be read: the path stays, and nothing gets the action for a checked editor.
    $broken = $in('broken');
    $editor = ['Cookie: wordpress_logged_in_0a1b=1'];
    foreach (["/?$users", '/wp-json/wp/v2/posts/12', '/wp-admin/post.php'] as $url) {
        T::is([$url, null], $post($broken, $url, [], $editor), "an error names no action at $url");
    }
});

T::group('bad settings', static function () use ($sidecar): void {
    $site = T::serve(__DIR__ . '/site.php', ['OLUSO_TEST_SIDECAR' => $sidecar, 'OLUSO_TEST_TIMEOUT' => 'text']);
    T::is('page unchecked', T::http('GET', $site . '/hello')['body'], 'the site stays up');
    T::is(true, str_contains((string) file_get_contents(T::$dir . '/server.log'), 'oluso: Oluso timeout_ms'), 'and says why');
});

T::end();
