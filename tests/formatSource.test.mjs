import assert from "node:assert/strict";
import { test } from "node:test";
import { formatSource } from "../src/formatSource.ts";

test("formatting preserves original JSON tokens, duplicate keys and large IDs", () => {
  const raw = '{"id":18446744073709551615, "id":1e-7, "list":[{},[],null,true,"1.0",false]}';
  const shown = formatSource(raw);
  assert.ok(shown.includes('"id": 18446744073709551615'));
  assert.ok(shown.includes('"id": 1e-7'));
  assert.deepEqual(JSON.parse(shown), JSON.parse(raw));
});

test("punctuation, tabs and quoted paths inside strings survive formatting", () => {
  const raw = JSON.stringify({key: 'C:\\test\\name "a,b[0]:}"\t\n', data: ["", "{hi}"]});
  assert.equal(formatSource(raw), JSON.stringify(JSON.parse(raw),null,2));
});
