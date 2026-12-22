/**
 * markdownlint-cli2 on the files that pre-commit names.
 *
 * The tool reads an argument as a glob, after a `--` too: `!a.md` leaves a file
 * out, and `{a,b}.md` is two others. With `:` in front it is the name of a file.
 */
import { main } from "markdownlint-cli2";

process.exitCode = await main({
  argv: process.argv.slice(2).map((name) => `:${name}`),
  logMessage: console.log,
  logError: console.error,
});
