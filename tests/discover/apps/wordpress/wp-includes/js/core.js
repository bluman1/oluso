// Core scripts are skipped: init knows what WordPress serves without reading them.
const app = express();
app.post("/core/login", () => {});
