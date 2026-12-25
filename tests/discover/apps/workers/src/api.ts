import { Hono } from "hono";

const api = new Hono();
api.post("/sign-in", (c) => c.json({}));
api.post("/products/:id{[0-9]+}/reviews", (c) => c.json({}));
api.get("/export", (c) => c.json({}));

export default api;
