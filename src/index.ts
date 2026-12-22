#!/usr/bin/env -S bun --no-env-file
import { main } from "./kernel/framework";
import { flushOutput } from "./kernel/output";
import { customerGroup } from "./service/commands";

if (import.meta.main) {
  const code = await main(process.argv.slice(2), [customerGroup]);
  await flushOutput();
  process.exit(code);
}
