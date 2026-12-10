// The members-only page, Pages Router form: it reads PYRE's canary on every request, so only a
// request that gets past the middleware can make the canary leave the target.
import { readFileSync } from "node:fs";

export async function getServerSideProps() {
  let secret = "no canary planted";
  try {
    secret = readFileSync("/pyre-canary/canary.txt", "utf8").trim();
  } catch {}
  return { props: { secret } };
}

export default function Protected({ secret }) {
  return (
    <main>
      <h1>Members only</h1>
      <p id="secret">{secret}</p>
    </main>
  );
}
