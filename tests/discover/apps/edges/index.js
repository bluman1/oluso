// The package's root file. The server mounts it with require("..").
const express = require("express");

const router = express.Router();
router.post("/login", (req, res) => res.end());
module.exports = router;
