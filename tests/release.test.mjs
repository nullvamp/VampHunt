import assert from "node:assert/strict";
import { test } from "node:test";
import {
  autoCheckAt,
  checkDue,
  countdown,
  releaseText,
} from "../src/release.ts";

test("countdown never opens checks early and supports longer GitHub waits", () => {
  assert.equal(countdown(900000, 0), "15:00");
  assert.equal(countdown(900000, 899999), "0:01");
  assert.equal(countdown(900000, 900000), "");
  assert.equal(countdown(900000, 990000), "");
  assert.equal(countdown(3601000, 0), "60:01");
});

test("daily, version changes and rate-limit recovery share one deadline", () => {
  const s = { checkedAt: 100000, nextCheck: 1000000, limits: 0 };
  assert.equal(autoCheckAt(s, "1", "2", 110000), s.nextCheck);
  assert.equal(autoCheckAt(s, "1", "1", 110000), s.checkedAt + 86400000);
  assert.equal(autoCheckAt({ ...s, limits: 1 }, "1", "1", 110000), s.nextCheck);
  assert.equal(autoCheckAt({ ...s, limits: 4 }, "1", "1", 110000), undefined);
});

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
  assert.equal(
    releaseText(notes),
    "Rule matches\r\n\r\n- Check OS checks the folder rules.",
  );
});
