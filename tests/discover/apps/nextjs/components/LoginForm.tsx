import axios from "axios";

export async function submit(form) {
  await axios.post("/api/register", form);
  if (location.pathname === "/subscribe") return;
}
