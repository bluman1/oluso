import { fileURLToPath } from "node:url";

// oluso-shield is a link to clients/js, so the app's root is the repository.
export default { turbopack: { root: fileURLToPath(new URL("../..", import.meta.url)) } };
