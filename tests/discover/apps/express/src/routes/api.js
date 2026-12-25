const express = require("express");
const payouts = require("./payouts");

const api = express.Router();
api.post("/coupons/redeem", (req, res) => res.end());
api.post("/transfers", (req, res) => res.end());
api.get("/search", (req, res) => res.end());
api.post("/users/:userId/messages", (req, res) => res.end());
api.use("/payouts", payouts);
api.get("/files/*", (req, res) => res.end());

module.exports = api;
