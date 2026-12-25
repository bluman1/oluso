const express = require("express");

const router = express.Router();
router.post("/", (req, res) => res.end());
router.post("/bank-accounts", (req, res) => res.end());

module.exports = router;
