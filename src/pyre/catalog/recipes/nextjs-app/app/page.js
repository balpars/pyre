// One Server Function, as most real App Router apps have: the endpoint the CVE is about.
async function ping() {
  "use server";
}

export default function Page() {
  return (
    <main>
      <h1>PYRE target</h1>
      <form action={ping}>
        <button type="submit">Ping</button>
      </form>
    </main>
  );
}
