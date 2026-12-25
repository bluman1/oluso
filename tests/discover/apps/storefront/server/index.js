// A storefront of its own in front of a WooCommerce site, for the init tests.
const express = require("express");

const app = express();
app.post("/login", signIn);
app.post("/api/checkout", pay);
app.listen(3000);
