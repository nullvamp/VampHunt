import assert from "node:assert/strict";
import { test } from "node:test";
import {
  discoveryNotice,
  imageHint,
  importFailure,
  savedInventoryNotice,
} from "../src/evidenceFeedback.ts";

const clean = { detected: { "Event Logs": 2, "Registry Hives": 1 }, unreadable: 0 };

test("a completed discovery and a saved inventory have distinct messages", () => {
  const result = discoveryNotice(clean, "Inventory refreshed.");
  assert.equal(result.tone, "success");
  assert.match(result.text, /3 supported artifacts/);
  assert.equal(savedInventoryNotice(true, clean).tone, "info");
  assert.equal(savedInventoryNotice(false, clean).tone, "warning");
  assert.equal(savedInventoryNotice(true, null).tone, "warning");
});

test("incomplete discovery stays visible when the inventory is reopened", () => {
  for (const changes of [
    { unreadable: 1 },
    { detected: {} },
    { save_warning: "Inventory could not be saved." },
    { disk_image: { volumes: [{ skipped: 1 }] } },
    { disk_image: { volumes: [{ skipped: 0, issue: "Unreadable partition" }] } },
    { disk_image: { volumes: [{ skipped: 0, recovery: { warnings: ["Damaged record"] } }] } },
    { disk_image: { volumes: [], verification: { embedded_match: true, acquisition_errors: 4 } } },
  ]) {
    const inventory = { ...clean, ...changes };
    assert.equal(discoveryNotice(inventory, "Imported.").tone, "warning");
    assert.equal(savedInventoryNotice(true, inventory).tone, "warning");
  }
});

test("distinguish a failed acquisition hash from an image with no reference hash", () => {
  const inventory = embedded_match => ({
    ...clean, disk_image: { volumes: [], verification: { embedded_match, acquisition_errors: 0 } },
  });
  assert.equal(discoveryNotice(inventory(false), "Imported.").tone, "error");
  assert.equal(savedInventoryNotice(true, inventory(false)).tone, "error");
  assert.equal(discoveryNotice(inventory(null), "Imported.").tone, "success");
});

test("only explicit user cancellation is a warning when the import stops", () => {
  for (const msg of ["Disk image import stopped.", "Disk image import stopped. No files were added to the case."]) {
    assert.deepEqual(importFailure(msg), { text: msg, tone: "warning" });
  }
  assert.equal(importFailure("Evidence import stopped unexpectedly.").tone, "error");
  assert.equal(importFailure("Cannot open C:\\Success\\disk.e01").tone, "error");
});

test("format guidance follows the selected source and the current task", () => {
  for (const filename of ["image.E01", "image.ex01  "]) {
    assert.match(imageHint(filename, true), /acquisition hashes/);
    assert.doesNotMatch(imageHint(filename), /acquisition hashes/);
  }
  for (const filename of ["workstation.VMDK", "parent.avhdx", "test.vhd"]) {
    assert.match(imageHint(filename), /parent disks/);
  }
  assert.equal(imageHint("segments.e01/folder"), "");
  assert.equal(imageHint("raw.img"), "");
});
