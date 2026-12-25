import { after } from "next/server";
import { forwardedFor, olusoRoute } from "oluso-shield/next";

const guard = olusoRoute({ url: process.env.OLUSO_SIDECAR_URL, timeout: 5000, clientIp: forwardedFor(1), after });

export const POST = guard(async (request, context, oluso) => {
  const { password } = await request.json();
  if (password !== "right") oluso.setOutcome("failure");
  return Response.json({ ok: password === "right" });
});
