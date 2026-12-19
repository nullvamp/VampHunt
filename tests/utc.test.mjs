import assert from "node:assert/strict";
import { test } from "node:test";
import { utcTime, utcParts } from "../src/utc.ts";

test("visible UTC times stop at seconds without rounding or losing precision", () => {
  for (const [value, full] of [
    ["2026-10-06T09:52:41.146022+00:00", "2026-10-06 09:52:41.146022 UTC"],
    ["2026-10-06 09:52:41.120000 UTC", "2026-10-06 09:52:41.120000 UTC"],
    ["2026-10-06T09:52:41.999999999Z", "2026-10-06 09:52:41.999999999 UTC"],
    ["2026-10-07T00:22:41.1234567+03:30", "2026-10-06 20:52:41.1234567 UTC"],
    ["2026-10-05 23:15:10 -0200", "2026-10-06 01:15:10 UTC"],
    ["2026-10-06 09:52:41", "2026-10-06 09:52:41 UTC"],
  ]) {
    assert.deepEqual(utcTime(value), {
      label: full.slice(0, 19) + " UTC",
      full,
    });
  }
});

test("invalid timestamps and dates without times are left alone", () => {
  for (const value of [
    "",
    "2026-10-06",
    "bad",
    "2026-02-30T10:00:00Z",
    "2026-10-06T09:52:41+25:00",
    "2026-10-06T25:00:00Z",
  ]) {
    assert.equal(utcTime(value), undefined);
    assert.equal(utcParts(value), undefined);
  }
});

test("separate hover values for embedded times without changing nearby evidence", () => {
  const input =
    "execution: 2026-10-06T09:52:41.100Z | deletion: 2026-10-06 09:52:41.123456 UTC";
  assert.deepEqual(utcParts(input), [
    "execution: ",
    { label: "2026-10-06 09:52:41 UTC", full: "2026-10-06 09:52:41.100 UTC" },
    " | deletion: ",
    {
      label: "2026-10-06 09:52:41 UTC",
      full: "2026-10-06 09:52:41.123456 UTC",
    },
  ]);
  assert.equal(utcParts("unspecified time 2026-10-06 09:52:41"), undefined);
  assert.equal(utcParts("2026-10-06 09:52:41 UTC"), undefined);
  assert.equal(
    utcParts('{"created":"2026-10-06T09:52:41.1234567Z"}')[1].full,
    "2026-10-06 09:52:41.1234567 UTC",
  );
});
