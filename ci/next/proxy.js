import { NextResponse } from "next/server";
import { forwardedFor, olusoProxy } from "oluso-shield/next";

const oluso = olusoProxy({ url: process.env.OLUSO_SIDECAR_URL, timeout: 5000, clientIp: forwardedFor(1) });
const COUNTED = ["/api/login"]; // the routes wrapped in olusoRoute, which check themselves

export async function proxy(request) {
  if (COUNTED.some((path) => request.nextUrl.pathname.startsWith(path))) return NextResponse.next();
  return (await oluso(request)) ?? NextResponse.next();
}

export const config = { matcher: ["/.oluso/challenge", "/((?!_next/static|_next/image).*)"] };
