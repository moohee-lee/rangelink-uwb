"use strict";

const parser = require("luaparse");
const MODULE = "__literals";
const MODULE_FILE = MODULE + ".lua";
const OPTIONS = { luaVersion: "5.3", comments: false, ranges: true };
// The first character is uppercase (never a Lua keyword); suffixes also use
// lowercase and digits so the immutable pool fits the Hub source budget.
function slotName(slot) {
  const suffix = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let index = slot - 1, width = 0, span = 26;
  while (index >= span) {
    index -= span;
    width += 1;
    span *= suffix.length;
  }
  let tail = "";
  for (let i = 0; i < width; i++) {
    tail = suffix[index % suffix.length] + tail;
    index = Math.floor(index / suffix.length);
  }
  return String.fromCharCode(65 + index) + tail;
}
// Keep the package validator's positive AND negative credential-placement
// assertions syntactically inspectable in the exact artifact it validates.
const SOURCE_GUARD_FIELDS = new Set([
  "controllerProof", "credential_kind", "credential_material", "pairingToken",
]);

// Share leading immutable literal locals and top-level literal require paths.
// Whole literals are read only during module initialization. Prefix joins may
// also replace individual expressions, with parentheses preserving precedence.
// Shared values retain their exact bytes; common ASCII prefixes are joined
// with literal suffixes, without evaluating source or decoding external data.
function shareConstants(files) {
  if (files.has(MODULE_FILE)) throw new Error("generated literal module would overwrite source");
  const prefixes = [];
  const occurrences = new Map();
  const propertyOverhead = new Map();
  for (const [file, source] of files) {
    // Keep configuration and the generated protocol projection self-contained
    // for the independent artifact readers and contract audits.
    if (file === "protocol_contract.lua" || file === "config.lua") continue;
    const ast = parser.parse(source, { ...OPTIONS, scope: true });
    const node = ast.body[0];
    if (node?.type === "LocalStatement" &&
        node.variables.some(value => value.name === "_ENV" || value.name === "require")) continue;
    const identifiers = new Set();
    const propertyStarts = new Map();
    let previousToken;
    parser.parse(source, { ...OPTIONS, wait: true });
    for (let token = parser.lex(); token.type !== parser.tokenTypes.EOF; token = parser.lex()) {
      if (token.type === parser.tokenTypes.Identifier) {
        identifiers.add(token.value);
        if (previousToken?.value === ".") propertyStarts.set(token.range[0], previousToken.range[0]);
      }
      previousToken = token;
    }
    let index = 0;
    while (identifiers.has("q" + index)) index += 1;
    // Small modules often leave this one-byte name unused. Reserve against
    // every identifier (including globals), just as for the numbered fallback.
    const binding = identifiers.has("q") ? "q" + index : "q";
    // The minifier caps chunk locals at 199; this adds the reserved pool local.
    const values = node?.type === "LocalStatement" &&
        node.variables.length === node.init.length &&
        node.init.every(value => value.type === "StringLiteral") ? [...node.init] : [];
    for (const statement of ast.body) {
      if (statement.type !== "LocalStatement") continue;
      for (const call of statement.init) {
        if (call.base?.type !== "Identifier" || call.base.name !== "require" ||
            call.base.isLocal) continue;
        const value = call.type === "StringCallExpression" ? call.argument :
          call.type === "CallExpression" && call.arguments.length === 1 ? call.arguments[0] : null;
        if (value?.type === "StringLiteral") {
          values.push({ ...value, stringCall: call.type === "StringCallExpression" });
        }
      }
    }
    const strings = [];
    const properties = [];
    function visit(value, parent, functionName = false) {
      if (!value || typeof value !== "object") return;
      // t.long_field and {long_field=v} are exactly string-key indexing.
      // Colon method identifiers and function declaration name chains have
      // different grammar. Use token ranges: luaparse extends a call base's
      // range through the surrounding member access in base().long_field.
      if (!functionName && value.type === "MemberExpression" && value.indexer === ".") {
        const name = value.identifier.name;
        const start = propertyStarts.get(value.identifier.range[0]);
        if (start !== undefined && !SOURCE_GUARD_FIELDS.has(name) && /^[A-Za-z_][A-Za-z0-9_]{5,}$/.test(name)) {
          properties.push({ raw: JSON.stringify(name),
            range: [start, value.identifier.range[1]], property: true });
        }
      }
      if (!functionName && value.type === "TableKeyString") {
        const name = value.key.name;
        if (!SOURCE_GUARD_FIELDS.has(name) && /^[A-Za-z_][A-Za-z0-9_]{5,}$/.test(name)) {
          properties.push({ raw: JSON.stringify(name), range: value.key.range, property: true });
        }
      }
      if (value.type === "StringLiteral" && /^"[a-zA-Z0-9_.]+"$/.test(value.raw) &&
          parent?.type !== "StringCallExpression" &&
          !(parent?.type === "CallExpression" && parent.base?.name === "require")) {
        // These parents delimit a complete scalar expression. A literal
        // prefix join needs parentheses in operators (notably __concat and
        // unary minus), but not in return/argument/value/index positions.
        strings.push({ ...value, scalarPosition: ["ReturnStatement", "LocalStatement",
          "AssignmentStatement", "CallExpression", "TableValue", "TableKey",
          "IndexExpression", "LogicalExpression"].includes(parent?.type) ||
          (parent?.type === "BinaryExpression" &&
            ["==", "~=", "<", "<=", ">", ">="].includes(parent.operator)) });
      }
      for (const [key, child] of Object.entries(value)) {
        if (key === "globals") continue;
        const inName = functionName || (value.type === "FunctionDeclaration" && key === "identifier");
        if (Array.isArray(child)) child.forEach(item => visit(item, value, inName));
        else if (child && typeof child === "object") visit(child, value, inName);
      }
    }
    visit(ast);
    prefixes.push({ file, source, values, strings, properties, binding });
    const uniqueValues = new Map([...values, ...properties, ...strings].map(value => [value.range[0], value]));
    for (const value of uniqueValues.values()) {
      occurrences.set(value.raw, (occurrences.get(value.raw) ?? 0) + 1);
      if (value.property) {
        propertyOverhead.set(value.raw, (propertyOverhead.get(value.raw) ?? 0) +
          Buffer.byteLength(value.raw) + 2 - (value.range[1] - value.range[0]));
      }
    }
  }
  // Atomic pool reads need no expression parentheses. Keep a conservative
  // reference cost; final per-module and total size checks still decide use.
  const bindingBytes = Math.max(0, ...prefixes.map(entry => entry.binding.length)) + 1;
  let digits = 1, candidates;
  // Price the actual named references. Increase width monotonically so the
  // candidate selection cannot oscillate at a name-length boundary.
  while (true) {
    candidates = [...occurrences].filter(([raw, count]) =>
      raw !== '"proof_key"' && count > 1 &&
      count * (Buffer.byteLength(raw) - bindingBytes - digits) -
        (propertyOverhead.get(raw) ?? 0) > Buffer.byteLength(raw) + 1);
    const required = slotName(Math.max(1, candidates.length)).length;
    if (required <= digits) break;
    digits = required;
  }
  const literals = candidates.sort((a, b) => b[1] - a[1] ||
    (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).map(([raw]) => raw);
  const complete = new Set(literals);
  const prefixCounts = new Map();
  // A joined suffix adds `..` and, in non-scalar positions, parentheses.
  // Price the actual pool reference instead of reserving twelve bytes even
  // when the generated reference is shorter. Exact bytes/arity stay unchanged.
  const joinedPrefixCost = bindingBytes + digits + 4;
  for (const { strings } of prefixes) for (const value of strings) {
    if (complete.has(value.raw)) continue;
    const text = value.raw.slice(1, -1);
    for (let i = joinedPrefixCost + 1; i < Math.min(text.length, 128); i++) {
      if (text[i - 1] !== "_") continue;
      const prefix = text.slice(0, i);
      prefixCounts.set(prefix, (prefixCounts.get(prefix) ?? 0) + 1);
    }
  }
  const stems = [...prefixCounts].filter(([value, count]) =>
    count * (value.length - joinedPrefixCost) > value.length + 32
  ).sort((a, b) => b[0].length - a[0].length ||
    (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).map(([value]) => value);
  const usedStems = new Set();
  for (const entry of prefixes) {
    entry.stems = new Map();
    for (const value of entry.strings) {
      if (complete.has(value.raw)) continue;
      const stem = stems.find(prefix => value.raw.slice(1, -1).startsWith(prefix));
      if (stem) { entry.stems.set(value.range[0], stem); usedStems.add(stem); }
    }
  }
  for (const stem of [...usedStems].sort()) {
    const raw = JSON.stringify(stem);
    if (!complete.has(raw)) { literals.push(raw); complete.add(raw); }
  }
  if (!literals.length) return new Map(files);
  const slots = new Map(literals.map((raw, i) => [raw, i + 1]));
  const result = new Map(files);
  const usedSlots = new Set();
  let saved = 0;
  for (const { file, source, values, strings, properties, stems, binding } of prefixes) {
    let output = source;
    let shared = false;
    const moduleSlots = new Set();
    const edits = new Map(values.map(value => [value.range[0], value]));
    for (const value of properties) if (slots.has(value.raw)) edits.set(value.range[0], value);
    for (const value of strings) if (slots.has(value.raw) || stems.has(value.range[0])) edits.set(value.range[0], value);
    for (const value of [...edits.values()].sort((a, b) => b.range[0] - a.range[0])) {
      const stem = stems.get(value.range[0]);
      if (!slots.has(value.raw) && !stem) continue;
      moduleSlots.add(slots.get(stem ? JSON.stringify(stem) : value.raw));
      let replacement = stem ? `(${binding}.${slotName(slots.get(JSON.stringify(stem)))}..` +
        JSON.stringify(value.raw.slice(1 + stem.length, -1)) + ")" : `${binding}.${slotName(slots.get(value.raw))}`;
      if (stem && value.scalarPosition) {
        replacement = replacement.slice(1, -1);
        if (/[A-Za-z0-9_]/.test(source[value.range[0] - 1] || "")) replacement = " " + replacement;
      }
      if (value.property) replacement = `[${replacement}]`;
      else if (!stem) {
        // require"module" needs call parentheses; table indexing is otherwise
        // an atomic, single-valued expression. Preserve return/and/or tokens.
        replacement = value.stringCall ? `(${replacement})` :
          (/[A-Za-z0-9_]/.test(source[value.range[0] - 1] || "") ? " " : "") + replacement +
          (/[A-Za-z0-9_]/.test(source[value.range[1]] || "") ? " " : "");
      }
      output = output.slice(0, value.range[0]) + replacement +
        output.slice(value.range[1]);
      shared = true;
    }
    if (!shared) continue;
    output = `local ${binding}=require"${MODULE}";` + output;
    const saving = Buffer.byteLength(source) - Buffer.byteLength(output);
    if (saving <= 0) continue;
    parser.parse(output, OPTIONS);
    result.set(file, output);
    for (const slot of moduleSlots) usedSlots.add(slot);
    saved += saving;
  }
  // Some modules reject pooling when the extra import would cost more. Keep
  // names stable, but omit literals referenced only by unchanged modules.
  const pool = "return{" + literals.flatMap((raw, i) =>
    usedSlots.has(i + 1) ? [slotName(i + 1) + "=" + raw] : []).join(",") + "}";
  parser.parse(pool, OPTIONS);
  if (saved <= Buffer.byteLength(pool) + 1) return new Map(files);
  result.set(MODULE_FILE, pool);
  return result;
}

module.exports = { shareConstants };
