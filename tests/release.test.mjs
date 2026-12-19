import assert from "node:assert/strict";
import { test } from "node:test";
import { checkDue, releaseText } from "../src/release.ts";

test("a recent check only applies to the version that made it", () => {
  const day = 24 * 60 * 60 * 1000;
  const now = 2 * day;
  assert.equal(checkDue(now - 1, "0.2.5", "0.2.6", now), true);
  assert.equal(checkDue(now - 1, undefined, "0.2.6", now), true);
  assert.equal(checkDue(day + 1, "0.2.6", "0.2.6", now), false);
  assert.equal(checkDue(day, "0.2.6", "0.2.6", now), true);
});

test("release notes keep their headings and omit GitHub icon markup", () => {
  const notes = [
    "### ![][scan] Rule matches",
    "",
    "- **Check OS** checks the folder `rules`.",
    "",
    "[scan]: https://raw.githubusercontent.com/nullvamp/VampHunt/v0.2.6/docs/release-icons/scan.svg",
  ].join("\r\n");
  assert.equal(releaseText(notes), "Rule matches\r\n\r\n- Check OS checks the folder rules.");
});
