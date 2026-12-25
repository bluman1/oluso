const express = require("express");
const api = require("..");

const total = 40;
const size = 10;
const app = express();
app.use("/api", api);
app.post("/signup", (req, res) => res.send(String(req.body.name).replace(/[(]/g, "")));
app.post("/contact", (req, res) => res.send(String(req.body.note).replace(/"/g, "")));
app.get("/search", (req, res) => res.json({ pages: Math.ceil(total / size), half: (total) / 2 }));
app.post("/subscribe", (req, res) => {
  if (/[(){}"']/.test(req.body.email)) return res.status(400).end();
  return res.end();
});
app.listen(3000);
