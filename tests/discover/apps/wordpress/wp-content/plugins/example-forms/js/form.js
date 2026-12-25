// A plugin script that calls the site. A call is not a route.
fetch("/wp-admin/admin-ajax.php", { method: "POST", body: new FormData(document.forms[0]) });
