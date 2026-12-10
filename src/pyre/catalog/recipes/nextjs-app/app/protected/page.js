// A members-only page that shows a secret: PYRE's canary, read when the page is rendered. Only a
// request that gets past the middleware can make it leave the target.
import { readFileSync } from "node:fs";

export const dynamic = "force-dynamic";

export default function Protected() {
  let secret = "no canary planted";
  try {
    secret = readFileSync("/pyre-canary/canary.txt", "utf8").trim();
  } catch {}
  return (
    <main>
      <h1>Members only</h1>
      <p id="secret">{secret}</p>
    </main>
  );
}
