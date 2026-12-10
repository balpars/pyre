// The members-only part of the app, guarded the way most real apps guard it: by middleware.
// There is no login at all, so nothing under /protected is ever served unless the middleware is
// skipped (CVE-2025-29927).
import { NextResponse } from "next/server";

export function middleware() {
  return new NextResponse("login required\n", { status: 401 });
}

export const config = { matcher: "/protected/:path*" };
