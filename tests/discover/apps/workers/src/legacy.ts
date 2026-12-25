export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/subscribe" && request.method === "POST") {
      return new Response("ok");
    }
    switch (url.pathname) {
      case "/redeem":
        return new Response("ok");
      case "/about":
        return new Response("about");
    }
    if (url.pathname.startsWith("/webhooks/")) return new Response("ok");
    return new Response("not found", { status: 404 });
  },
};
