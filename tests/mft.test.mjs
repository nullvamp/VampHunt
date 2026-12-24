import assert from "node:assert/strict";
import { test } from "node:test";
import { fileFlags, isMft, timePairs, zoneName } from "../src/mft.ts";

test("MFT times keep record changes separate from access and use the selected name", () => {
  const t = "2026-12-09 16:15:08";
  const record = {
    created_time: t + ".0000001 UTC", filename_created: t + ".0000002 UTC",
    modified_time: t + ".1000000 UTC", accessed_time: t + " UTC",
    mft_modified_time: "2026-12-10 08:00:00 UTC",
  };
  const [created] = timePairs(record);
  assert.equal(created.fractional, true);
  assert.equal(created.different, true);
  const pairs = timePairs(record, {
    created: null, modified: t + ".1 UTC", accessed: t + ".0000000 UTC",
    mft_modified: t + " UTC",
  });
  assert.deepEqual(pairs.map(row => row.different), [false, false, false, true]);
  assert.equal(pairs[0].fn, undefined);
  assert.equal(pairs[3].label, "Record changed");
  assert.equal(pairs[2].si.raw, record.accessed_time);
  assert.equal(pairs[3].si.raw, record.mft_modified_time);
});

test("invalid and missing fields remain distinct from valid comparison results", () => {
  const rows = timePairs({ created_time: "damaged", filename_created: "2026-12-10 00:00:00 UTC" });
  assert.equal(rows[0].si.raw, "damaged");
  assert.equal(rows.some(row => row.different), false);
  assert.equal(rows[1].fn, undefined);
  assert.equal(zoneName(0), "0 · Local machine");
  assert.equal(zoneName(3), "3 · Internet");
  assert.equal(zoneName(17), "17 · Unknown zone");
  assert.equal(zoneName(null), "Not recorded");
  assert.equal(fileFlags(34), "Hidden · Archive · 0x0022");
  assert.equal(isMft("mft_file_names"), true);
  assert.equal(isMft("mft_data_attributes"), true);
  assert.equal(isMft("journal_events"), false);
});
