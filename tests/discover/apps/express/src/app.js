const express = require("express");
const session = require("express-session");
const authRouter = require("./routes/auth");
const adminRouter = require("./routes/admin");
const config = require("./config");

const app = express();
app.use(session({ secret: process.env.SECRET }));
app.use("/auth", authRouter);
app.use("/api", requireUser, require("./routes/api"));
app.use(config.prefix, adminRouter);
app.post("/contact", (req, res) => res.end());
// app.post("/old-login", (req, res) => res.end());
app.get("/health", (req, res) => res.end());

module.exports = app;
