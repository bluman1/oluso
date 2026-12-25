import { Hono } from "hono";
import api from "./api";

const app = new Hono();
app.route("/api", api);
app.post("/invite", (c) => c.text("ok"));

export default app;
