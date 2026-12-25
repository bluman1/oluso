<?php

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/** What WordPress makes of a request, where its address and its cookies alone would mislead the policy. */
final class Oluso_Request
{
    /** The actions that let a request hold what counts as an attack from anyone but an editor. */
    private const FOR_EDITORS = ['edit', 'edit_verified'];

    /** The user whose sign-in cookie this is, or 0. Null until something asks. */
    private static ?int $user = null;

    /** The script PHP runs, such as wp-login.php. It's index.php for a page and for a REST call. */
    public static function script(): string
    {
        $script = $GLOBALS['pagenow'] ?? '';
        return is_string($script) ? $script : '';
    }

    /**
     * The route of a REST call named with the rest_route parameter, such as /wp/v2/posts, or null. WordPress reads the
     * parameter on any page, in the form before the address, and it wins over a route in the path. Like WordPress, this
     * takes 0 for no route.
     */
    public static function rest_route(): ?string
    {
        $route = self::script() === 'index.php' ? ($_POST['rest_route'] ?? $_GET['rest_route'] ?? null) : null;
        return is_string($route) && !empty($route) ? '/' . ltrim($route, '/') : null;
    }

    /**
     * The request as the policy should read it. A REST call named with rest_route on the home page gets the address it
     * has under /wp-json/, so the routes and limits for that address apply. A method named in the address goes along as
     * the X-HTTP-Method-Override header, which the policy's routes go by as well as by the request's own method.
     *
     * A request that can change something loses a sign-in cookie that WordPress rejects or can't check, because a
     * route may go by the cookie's name. A real one stays, whoever it belongs to, because session limits count by it.
     */
    public static function prepare(array $request): array
    {
        try {
            $request['url'] = self::rest_url((string) $request['url']);
        } catch (Throwable $error) { // from another plugin's filter, or a WordPress that lacks what this calls
            error_log('oluso: could not read which REST call this is: ' . get_class($error));
        }
        $request['headers'] = self::with_method($request['headers']);
        if (self::writes() && self::user() === 0) {
            $request['headers'] = self::without_sign_in($request['headers']);
        }
        return $request;
    }

    /**
     * Whether someone who can write posts is signed in. WordPress hasn't loaded the user yet, so this reads the cookie
     * as WordPress does and leaves the current user alone. When it can't tell, the answer is no.
     */
    public static function is_editor(): bool
    {
        try {
            return self::user() > 0 && user_can(self::user(), 'edit_posts');
        } catch (Throwable $error) {
            error_log('oluso: could not check what the user may do: ' . get_class($error));
            return false;
        }
    }

    /**
     * The actions that a route mustn't give this sender. The policy picks a route by the path and the names of
     * cookies, and this plugin can't see which one, so the sidecar takes them back where a route gives one.
     *
     * @return string[]
     */
    public static function not_actions(): array
    {
        return !self::writes() || self::is_editor() ? [] : self::FOR_EDITORS;
    }

    /**
     * Whether this saves a post, page, pattern, template, or product, or autosaves one in the classic editor. Only for
     * an address in its ordinary spelling. Any other gets the policy's own route.
     */
    public static function saves(string $url): bool
    {
        if (self::script() === 'admin-ajax.php') {
            return self::autosaves();
        }
        if (!in_array($_SERVER['REQUEST_METHOD'] ?? '', ['POST', 'PUT', 'PATCH'], true)) {
            return false;
        }
        $path = explode('?', $url, 2)[0];
        if (self::script() === 'post.php') {
            return in_array($path, array_map(static fn (string $home): string => $home . '/wp-admin/post.php',
                [...self::homes(), self::folder(site_url())]), true);
        }
        $quote = static fn (string $start): string => preg_quote($start, '~');
        $starts = implode('|', array_map($quote, self::rest_starts()));
        $what = 'wp/v2/(?:posts|pages|blocks|templates|template-parts)|wc/v3/products';
        return self::script() === 'index.php' && !str_contains($path, '..')
            && preg_match("~\A(?:$starts)(?:$what)(?:/[\w./-]*)?\z~", $path) === 1;
    }

    /**
     * Whether rest_route names a REST call at an address that is something else: another page, or another REST call.
     * WordPress answers the call, and a plugin may act on the page's form first. WordPress's own links use the home
     * page. A web server may turn an address under /wp-json/ into the parameter, and then the two agree.
     */
    public static function names_two_things(): bool
    {
        $route = self::rest_route();
        $path = self::path();
        if ($route === null || self::is_home($path)) {
            return false;
        }
        foreach (self::rest_starts() as $start) {
            if (str_starts_with($path . '/', $start)) {
                return self::plain(substr($path . '/', strlen($start))) !== self::plain($route);
            }
        }
        return true;
    }

    /**
     * Whether this posts the password of a protected page and nothing that could sign someone in. WordPress reads the
     * action in the form before the one in the address, and key or checkemail in the address changes it.
     */
    public static function opens_protected_page(): bool
    {
        return self::script() === 'wp-login.php' && isset($_POST['post_password'])
            && ($_POST['action'] ?? $_GET['action'] ?? null) === 'postpass'
            && !isset($_GET['key']) && !isset($_GET['checkemail'])
            && array_diff(array_keys($_POST), ['action', 'post_password', 'redirect_to', 'Submit']) === [];
    }

    /**
     * The classic editor's autosave, which holds the whole post. admin-ajax.php defines DOING_AJAX, and it runs the
     * action that $_POST names, so a call to another plugin's action can't pass for one.
     */
    private static function autosaves(): bool
    {
        $data = $_POST['data'] ?? null;
        return defined('DOING_AJAX') && DOING_AJAX && ($_POST['action'] ?? null) === 'heartbeat'
            && is_array($data) && isset($data['wp_autosave']);
    }

    /**
     * Whether WordPress may take this for a request that changes something. A header can name the method too, and so
     * can the address.
     */
    private static function writes(): bool
    {
        return !in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)
            || preg_grep('/\AHTTP_X_(?:HTTP_)?METHOD/', array_keys($_SERVER)) !== []
            || self::method_in_address() !== null;
    }

    /**
     * The method that the _method parameter names, or null. WordPress's REST server runs the call as that method,
     * whatever the request's own is, and reads the X-HTTP-Method-Override header only without the parameter. It doesn't
     * look for the parameter in the form.
     */
    private static function method_in_address(): ?string
    {
        $method = $_GET['_method'] ?? null;
        return is_string($method) && $method !== '' ? $method : null;
    }

    private static function user(): int
    {
        if (self::$user === null) {
            self::$user = 0;
            try {
                self::$user = (int) wp_validate_auth_cookie('', 'logged_in');
            } catch (Throwable $error) {
                error_log('oluso: could not check who is signed in: ' . get_class($error));
            }
        }
        return self::$user;
    }

    /** The path the client asked for, as it sent it. */
    private static function path(): string
    {
        return explode('?', Oluso\HttpRequest::pathAndQuery((string) ($_SERVER['REQUEST_URI'] ?? '/')), 2)[0];
    }

    /**
     * What the site's own paths start with: nothing, or its folder. A proxy in front may take the folder off, so both
     * count.
     *
     * @return string[]
     */
    private static function homes(): array
    {
        return array_values(array_unique(['', self::folder(home_url())]));
    }

    /** The path of one of WordPress's own addresses, without a slash at the end. */
    private static function folder(string $address): string
    {
        return rtrim((string) parse_url($address, PHP_URL_PATH), '/');
    }

    /** @return string[] what a REST call's path starts with, such as /wp-json/ and /index.php/wp-json/ */
    private static function rest_starts(): array
    {
        $starts = [];
        foreach (self::homes() as $home) {
            $starts[] = $home . '/' . rest_get_url_prefix() . '/';
            $starts[] = $home . '/index.php/' . rest_get_url_prefix() . '/';
        }
        return $starts;
    }

    private static function is_home(string $path): bool
    {
        foreach (self::homes() as $home) {
            if (in_array($path, [$home, $home . '/', $home . '/index.php'], true)) {
                return true;
            }
        }
        return false;
    }

    /** The address of a REST call named with rest_route on the home page. Any other address stays as it is. */
    private static function rest_url(string $url): string
    {
        $route = self::rest_route();
        [$path, $query] = explode('?', $url, 2) + [1 => null];
        if ($route === null || !self::is_home($path)) {
            return $url;
        }
        $home = rtrim(str_ends_with($path, '/index.php') ? substr($path, 0, -strlen('/index.php')) : $path, '/');
        $call = implode('/', array_map('rawurlencode', explode('/', $route)));
        return $home . '/' . rest_get_url_prefix() . $call . ($query === null ? '' : '?' . $query);
    }

    /** A REST route without the differences a web server can make when it copies the path into the parameter. */
    private static function plain(string $route): string
    {
        return trim((string) preg_replace('~/+~', '/', strtr(rawurldecode($route), '+', ' ')), '/');
    }

    /** The headers with the method that the address names, in place of one that a header names. */
    private static function with_method(array $headers): array
    {
        $method = self::method_in_address();
        if ($method === null) {
            return $headers;
        }
        $others = array_filter($headers, static fn (array $header): bool =>
            strcasecmp($header[0], 'X-HTTP-Method-Override') !== 0);
        return [...$others, ['X-HTTP-Method-Override', $method]];
    }

    /** The headers without WordPress's signed-in cookie. */
    private static function without_sign_in(array $headers): array
    {
        foreach ($headers as $i => [$name, $value]) {
            if (strcasecmp($name, 'Cookie') === 0) {
                $kept = array_filter(explode(';', $value), static fn (string $cookie): bool =>
                    stripos(explode('=', $cookie, 2)[0], 'wordpress_logged_in_') === false);
                $headers[$i][1] = implode(';', $kept);
            }
        }
        return $headers;
    }
}
