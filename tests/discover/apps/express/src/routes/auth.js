const { Router } = require("express");

const router = Router();
router.get("/login", (req, res) => res.render("login"));
router.post("/login", (req, res) => res.end());
router.post("/register", (req, res) => res.end());
router.route("/password/forgot")
  .get((req, res) => res.render("forgot"))
  .post((req, res) => res.end());
router.put("/sign-up-preferences", (req, res) => res.end());

module.exports = router;
