#!/usr/bin/env node
// npx oluso-shield init, dashboard, alert, or blocklist: see src/cli/index.js.
import { main } from "../src/cli/index.js";

process.exitCode = await main(process.argv.slice(2));
