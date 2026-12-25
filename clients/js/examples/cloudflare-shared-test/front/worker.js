// For local tests only: passes each request to the site its X-Site header names, as routes do on Cloudflare.
export default {
  fetch(request, env) {
    const host = request.headers.get("x-site");
    const site = { "shop.example.com": env.SHOP, "pay.example.com": env.PAY }[host];
    if (!site) return new Response("No such site", { status: 404 });
    const { pathname, search } = new URL(request.url), headers = new Headers(request.headers);
    headers.set("host", host);
    return site.fetch(`https://${host}${pathname}${search}`, { headers });
  },
};
