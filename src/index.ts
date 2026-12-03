#!/usr/bin/env -S bun --no-env-file
import { main } from "./kernel/framework";
import { customerGroup } from "./service/commands";

if (import.meta.main) {
  process.exitCode = await main(process.argv.slice(2), [customerGroup]);
}
