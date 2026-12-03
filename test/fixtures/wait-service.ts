// Run the real CLI with a local HTTP fixture and a fixed Git advertisement.
import { ServiceAuth } from "../../src/service/auth";

ServiceAuth.prototype.headers = async () => ({});
const fetchLocal = globalThis.fetch;
globalThis.fetch = Object.assign(async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(String(input));
  if (url.href === "https://github.com/acme/example/info/refs?service=git-upload-pack") {
    const line = "a".repeat(40) + " HEAD\n";
    return new Response((line.length + 4).toString(16).padStart(4, "0") + line + "0000", {
      headers: { "content-type": "application/x-git-upload-pack-advertisement" },
    });
  }
  if (url.href === `https://api.github.com/repos/acme/example/compare/${"b".repeat(40)}...${"c".repeat(40)}?per_page=1`) {
    return Response.json({ status: "ahead" });
  }
  if (url.hostname !== "127.0.0.1") throw new Error("Unexpected test request: " + url.origin);
  return fetchLocal(input, init);
}, { preconnect: fetchLocal.preconnect });
