// The same guard as the App Router build, in the form `next` 12.2-12.3 accepts: middleware there may
// not return a response body, so it redirects every request to /protected back to the home page.
// Nothing under /protected is ever served unless the middleware is skipped (CVE-2025-29927).
import { NextResponse } from "next/server";

export function middleware(request) {
  return NextResponse.redirect(new URL("/", request.url));
}

export const config = { matcher: "/protected/:path*" };
