<?php
/**
 * Plugin Name:       Oluso
 * Description:       Checks each request with an Oluso sidecar, and reports failed sign-ins and declined cards.
 * Version:           0.1.0
 * Requires at least: 5.4
 * Requires PHP:      8.1
 * Author:            Michael Ogundare
 * License:           Apache-2.0
 * License URI:       https://www.apache.org/licenses/LICENSE-2.0
 */

if (!defined('ABSPATH')) {
    exit;
}

// WordPress doesn't check "Requires PHP" for a must-use plugin.
if (PHP_VERSION_ID < 80100 || !function_exists('curl_init')) {
    error_log('oluso: the plugin needs PHP 8.1 or later with the curl extension, so requests are not checked');
    return;
}

if (!class_exists('Oluso_Plugin', false)) {
    require_once __DIR__ . '/client/autoload.php';
    require_once __DIR__ . '/includes/class-oluso-plugin.php';
    require_once __DIR__ . '/includes/class-oluso-woocommerce.php';

    /** This request's decision, or null when it wasn't checked. */
    function oluso_exchange(): ?Oluso\Exchange
    {
        return Oluso_Plugin::exchange();
    }

    Oluso_Plugin::boot();
}
