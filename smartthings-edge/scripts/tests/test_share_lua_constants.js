"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { minify } = require("../minify_lua");
const { shareConstants } = require("../share_lua_constants");
const lua = process.env.LUA || "/opt/homebrew/opt/lua@5.4/bin/lua";

function execute(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rangelink-literal-test-"));
  try {
    for (const [file, source] of files) fs.writeFileSync(path.join(root, file), source);
    const script = `package.path=${JSON.stringify(root + "/?.lua;")}..package.path; ` +
      'q0=37; local a=require"first"; local b=require"second"; ' +
      'print(a(),b(),q0); print(a()==b())';
    const result = spawnSync(lua, ["-e", script], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test("shared module keeps exact strings, globals and runtime results", () => {
  const literals = Array.from({ length: 12 }, (_, i) =>
    JSON.stringify(`shared immutable property value number ${i} with quote " and newline\n`));
  const source = "return function() return table.concat({" +
    [...literals, ...literals, ...literals].join(",") + '},"|")..q0 end';
  const original = new Map([["first.lua", source], ["second.lua", source]]);
  const compact = new Map([...original].map(([file, text]) => [file, minify(text)]));
  const shared = shareConstants(compact);
  assert.ok(shared.has("__literals.lua"));
  assert.match(shared.get("first.lua"), /^local q=require/);
  assert.equal(execute(shared), execute(original));
  const size = files => [...files.values()].reduce((n, text) => n + Buffer.byteLength(text), 0);
  assert.ok(size(shared) < size(compact));
  assert.deepEqual([...shareConstants(compact)], [...shared]);
  assert.deepEqual([...shareConstants(new Map([...compact].reverse()))].sort(), [...shared].sort());
});

test("literal pooling does not add an import when there is no net saving", () => {
  const files = new Map([["a.lua", 'local x="small";return x'], ["b.lua", 'local y="small";return y']]);
  assert.deepEqual([...shareConstants(files)], [...files]);
});

test("short pool binding falls back without shadowing existing q and q0 globals", () => {
  const literal = 'a_long_shared_literal_for_pool_binding_collision';
  const source = 'q=11;return function()return table.concat({' +
    Array.from({length: 25}, () => JSON.stringify(literal)).join(',') + '})..q..q0 end';
  const files = new Map([["first.lua", source], ["second.lua", source]]);
  const shared = shareConstants(files);
  assert.match(shared.get("first.lua"), /^local q1=require/);
  assert.equal(execute(shared), execute(files));
});

test("pooled expression literals preserve adjacent Lua keyword boundaries", () => {
  const value = 'repeated_error_without_leading_local_and_with_original_bytes';
  const source = `local anchor="keep";return function()local values={};` +
    Array.from({length: 15}, (_, i) => `values[${i + 1}]=nil or"${value}";`).join("") +
    'return anchor..table.concat(values) end';
  const files = new Map([["first.lua", source], ["second.lua", source]]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.equal(execute(shared), execute(files));
});

test("atomic pooled reads preserve keyword boundaries and tuple arity without extra parentheses", () => {
  const value = "shared_atomic_literal_return_value";
  const source = `local anchor="${value}";return function()` +
    Array.from({length: 20}, (_, i) => `local v${i}=true and"${value}"or"other";`).join("") +
    `local function result()return"${value}",nil,7 end;` +
    'local a,b,c=result();return anchor..a..tostring(b)..c..v0 end';
  const files = new Map([["first.lua", source], ["second.lua", source]]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.match(shared.get("first.lua"), /return q\d*\.[A-Z]+,nil,7/);
  assert.equal(execute(shared), execute(files));
});

test("literal pooling preserves environment and require declarations", () => {
  const raw = JSON.stringify("an immutable value repeated across all of these source modules");
  const files = new Map([
    ["a.lua", `local _ENV=${raw};return _ENV`],
    ["b.lua", `local require=${raw};return require`],
  ]);
  assert.deepEqual([...shareConstants(files)], [...files]);
});

test("literal module cannot overwrite an existing source module", () => {
  assert.throws(() => shareConstants(new Map([["__literals.lua", "return {}"]])), /overwrite/);
});

test("top-level literal module imports pool without changing calls or load results", () => {
  const module = "shared_module_with_a_long_initialization_path_used_by_multiple_modules";
  const literal = JSON.stringify("shared immutable prefix value repeated in both modules many times");
  const first = `local a=${literal}; local dep=require"${module}"; return function() return a..dep end`;
  const second = `local a=${literal}; local dep=require("${module}"); return function() return a..dep end`;
  const files = new Map([["first.lua", first], ["second.lua", second], [module + ".lua", 'return "loaded"']]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.ok(!shared.get("first.lua").includes(module));
  assert.equal(execute(shared), execute(files));
});

test("local require and runtime require calls retain literal arguments", () => {
  const module = "shared_module_with_a_long_initialization_path_used_by_multiple_modules";
  const literal = JSON.stringify("shared immutable prefix value repeated in both modules many times".repeat(3));
  const source = `local a=${literal}; local require=function(v)return v end; ` +
    `local dep=require"${module}"; return function() return a..dep..require"${module}" end`;
  const files = new Map([["first.lua", source], ["second.lua", source]]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.equal(shared.get("first.lua").split(module).length, 3);
  assert.equal(execute(shared), execute(files));
});

test("prefix sharing preserves unique strings, unary precedence and escaped bytes", () => {
  const source = tag => {
    const values = Array.from({ length: 24 }, (_, i) =>
      JSON.stringify(`controller_rotation_unique_failure_${tag}_${i}`));
    return 'local anchor="a_shared_immutable_anchor_for_both_modules";return function()return anchor..' +
      'table.concat({' + values.join(',') + '},"|")..tostring(#' +
      JSON.stringify(`controller_rotation_unique_failure_${tag}_length`) +
      ').."\\000\\255한글" end';
  };
  const files = new Map([["first.lua", source("a")], ["second.lua", source("b")]]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.equal(execute(shared), execute(files));
  assert.deepEqual([...shareConstants(new Map([...files].reverse()))].sort(), [...shared].sort());
  const size = values => [...values.values()].reduce((n, value) => n + Buffer.byteLength(value), 0);
  assert.ok(size(shared) < size(files) - 500);
});

test("short shared prefixes use the actual reference cost and preserve unique suffixes", () => {
  const source = tag => 'return function()return table.concat({' +
    Array.from({length: 70}, (_, i) => JSON.stringify(`transport_${tag}${i}`)).join(",") +
    '},"|")end';
  const files = new Map([["first.lua", source("a")], ["second.lua", source("b")]]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.match(shared.get("__literals.lua"), /"transport_"/);
  assert.equal(execute(shared), execute(files));
  const size = values => [...values.values()].reduce((n, value) => n + Buffer.byteLength(value), 0);
  assert.ok(size(shared) < size(files));
});

test("property pooling preserves metamethods, key bytes, evaluation count and function names", () => {
  const property = "long_registration_configuration_property";
  const source = `local anchor="shared_immutable_property_test_anchor";
    return function()
      local reads,writes,calls=0,0,0
      local backing={${property}=2}
      local p=setmetatable({}, {__index=function(_,k) reads=reads+1;return backing[k] end,
        __newindex=function(_,k,v) writes=writes+1;backing[k]=v end})
      local function base() calls=calls+1;return p end
      ${Array.from({length: 24}, () => `base().${property}=base().${property}+1`).join(";")}
      local nested={${property}={}}
      function nested.${property}.long_function_declaration_name() return 9 end
      function nested.${property}:long_method_declaration_name() return self.long_function_declaration_name() end
      return anchor..p.${property}..reads..writes..calls..nested.${property}:long_method_declaration_name()
    end`;
  const files = new Map([["first.lua", source], ["second.lua", source]]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.equal(execute(shared), execute(files));
  assert.deepEqual([...shareConstants(new Map([...files].reverse()))].sort(), [...shared].sort());
  const size = values => [...values.values()].reduce((n, value) => n + Buffer.byteLength(value), 0);
  assert.ok(size(shared) < size(files) - 1000);
});


test("credential source guards remain inspectable after pooling", () => {
  const fields = ["controllerProof", "credential_kind", "credential_material", "pairingToken"];
  const source = 'local p={};' + fields.map(k => (`p.${k}=p.${k};`).repeat(30)).join('') + 'return p';
  const shared = shareConstants(new Map([["a.lua", source], ["b.lua", source]]));
  for (const field of fields) assert.ok(shared.get("a.lua").includes(`p.${field}`));
});


test("twelve-character property keys pool without changing table access", () => {
  const property = "INTENT_PHASE";
  const source = 'local anchor="shared_immutable_property_test_anchor";return function()local t={' +
    property + '=2};' + (`t.${property}=t.${property}+1;`).repeat(32) +
    `return anchor..t.${property} end`;
  const files = new Map([["first.lua", source], ["second.lua", source]]);
  const shared = shareConstants(files);
  assert.equal(execute(shared), execute(files));
  assert.ok(!shared.get("first.lua").includes(".INTENT_PHASE"));
});

test("pooling accepts modules without a leading literal and prices short repeated values", () => {
  const source = 'local counter=0;return function() local t={};' +
    ('t.phoneName="phone_key";counter=counter+1;').repeat(80) +
    't.credential_kind="proof_key";return t.phoneName..counter..t.credential_kind end';
  const files = new Map([["first.lua", source], ["second.lua", source]]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.match(shared.get("first.lua"), /credential_kind="proof_key"/);
  assert.equal(execute(shared), execute(files));
  const size = values => [...values.values()].reduce((n, value) => n + Buffer.byteLength(value), 0);
  assert.ok(size(shared) < size(files));
});

test("prefix joins preserve scalar positions, comparisons and non-associative concat metamethods", () => {
  const source = tag => {
    const value = suffix => JSON.stringify(`registration_retirement_expression_${tag}_${suffix}`);
    return 'return function()local parts={' +
      Array.from({length: 24}, (_, i) => value(i)).join(',') + '};' +
      'local object=setmetatable({}, {__tostring=function()return"object"end,' +
      '__concat=function(a,b)return"["..#tostring(a)..":"..tostring(a).."/"..tostring(b).."]"end});' +
      `parts[#parts+1]=${value('left')}..object;parts[#parts+1]=object..${value('right')};` +
      `parts[#parts+1]=false or${value('logical')};` +
      `parts[#parts+1]=tostring(${value('compare')}<"z");` +
      `local function last()return${value('return')}end;parts[#parts+1]=last();` +
      'return table.concat(parts,"|")end';
  };
  const files = new Map([["first.lua", source('a')], ["second.lua", source('b')]]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.equal(execute(shared), execute(files));
});

test("named pool keys cross alphabet widths and retain trailing keyword boundaries", () => {
  const literals = Array.from({length: 1700}, (_, i) => JSON.stringify(`shared_long_literal_at_slot_${i}_with_original_bytes`));
  const source = 'return function()local v={' + [...literals, ...literals, ...literals].join(',') +
    '};if v[1]==' + literals[0] + 'then return table.concat(v)..tostring(' + literals[1] +
    '==' + literals[1] + ')end end';
  const files = new Map([["first.lua", source], ["second.lua", source]]);
  const shared = shareConstants(files);
  assert.ok(shared.has("__literals.lua"));
  assert.match(shared.get("__literals.lua"), /AAA=/);
  assert.match(shared.get("__literals.lua"), /A0=/);
  assert.match(shared.get("__literals.lua"), /Aa=/);
  assert.equal(execute(shared), execute(files));
  assert.deepEqual([...shareConstants(new Map([...files].reverse()))].sort(), [...shared].sort());
});
