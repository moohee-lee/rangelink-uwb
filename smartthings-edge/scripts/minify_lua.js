"use strict";

const parser = require("luaparse");

const OPTIONS = { luaVersion: "5.3", comments: false, scope: true, ranges: true };
const RESERVED = new Set((
  "and break do else elseif end false for function goto if in local nil not or " +
  "repeat return then true until while _ENV"
).split(" "));
const FIRST = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
const REST = FIRST + "0123456789";

function identifier(index) {
  let name = FIRST[index % FIRST.length];
  index = Math.floor(index / FIRST.length);
  while (index > 0) {
    index -= 1;
    name += REST[index % REST.length];
    index = Math.floor(index / REST.length);
  }
  return name;
}

function tokens(source) {
  parser.parse(source, { ...OPTIONS, wait: true });
  const result = [];
  for (let token = parser.lex(); token.type !== parser.tokenTypes.EOF; token = parser.lex()) {
    result.push({ type: token.type, start: token.range[0], raw: source.slice(...token.range) });
  }
  return result;
}

function needsSpace(left, right) {
  if (!left) return false;
  const a = left.raw.slice(-1);
  const b = right.raw[0];
  return (/[A-Za-z0-9_]/.test(a) && /[A-Za-z0-9_]/.test(b)) ||
    (left.type === parser.tokenTypes.NumericLiteral && b === ".") ||
    (a === "." && b === ".") ||
    (a === "[" && b === "[") ||
    ["--", "::", "<<", ">>", "<=", ">=", "~=", "==", "//"].includes(a + b);
}

// Lua defines function t:m(...) as function t.m(self, ...). Make that
// implicit parameter explicit before renaming locals; method calls retain
// their colon syntax and evaluate their receiver exactly once.
function explicitMethodParameters(source) {
  const ast = parser.parse(source, OPTIONS);
  const sourceTokens = tokens(source);
  const indexes = new Map(sourceTokens.map((token, i) => [token.start, i]));
  const edits = [];
  function visit(node) {
    if (!node || typeof node !== "object") return;
    if (node.type === "FunctionDeclaration" &&
        node.identifier?.type === "MemberExpression" && node.identifier.indexer === ":") {
      const index = indexes.get(node.identifier.identifier.range[0]);
      const colon = sourceTokens[index - 1];
      const open = sourceTokens[index + 1];
      if (colon?.raw !== ":" || open?.raw !== "(") {
        throw new Error("invalid method declaration token boundary");
      }
      edits.push([colon.start, colon.start + 1, "."]);
      edits.push([open.start + 1, open.start + 1,
        "self" + (node.parameters.length ? "," : "")]);
    }
    for (const [key, value] of Object.entries(node)) {
      if (key === "globals") continue;
      if (Array.isArray(value)) value.forEach(visit);
      else if (value && typeof value === "object") visit(value);
    }
  }
  visit(ast);
  for (const [start, end, replacement] of edits.sort((a, b) => b[0] - a[0])) {
    source = source.slice(0, start) + replacement + source.slice(end);
  }
  return source;
}

// Keep parentheses, call arity, numeric spelling and expression operators.
// Field-name sugar may become indexing with a private immutable string local;
// no AST regeneration may change precedence or parenthesized multiple returns.
function minifyBody(source) {
  source = explicitMethodParameters(source);
  const ast = parser.parse(source, OPTIONS);
  const sourceTokens = tokens(source);
  const tokenIndexes = new Map(sourceTokens.map((token, i) => [token.start, i]));
  const reserved = new Set([...RESERVED, ...ast.globals.map(node => node.name)]);
  const locals = [];
  const strings = new Map();
  const fields = new Map();
  // Immutable booleans can share locals just like strings. Keep declarative
  // config/protocol tables literal for independent artifact inspection.
  const shareBooleans = ast.body.some(node => node.type === "FunctionDeclaration");
  function visit(node, parent, declarationName = false) {
    if (!node || typeof node !== "object") return;
    if (node.type === "Identifier" && node.isLocal && !RESERVED.has(node.name) &&
        parent?.type !== "LabelStatement" && parent?.type !== "GotoStatement") {
      locals.push(node);
    }
    if (node.type === "StringLiteral" && parent?.type !== "StringCallExpression") {
      if (!strings.has(node.raw)) strings.set(node.raw, []);
      strings.get(node.raw).push(node.range[0]);
    }
    if (shareBooleans && node.type === "BooleanLiteral") {
      const raw = String(node.value);
      if (!strings.has(raw)) strings.set(raw, []);
      strings.get(raw).push(node.range[0]);
    }
    // A declaration such as function a.b.c() requires name syntax. Colon
    // calls keep their receiver binding unchanged.
    let field;
    if (!declarationName && node.type === "MemberExpression" && node.indexer === ".") {
      field = { name: node.identifier.name, position: node.identifier.range[0], member: true };
    } else if (node.type === "TableKeyString") {
      field = { name: node.key.name, position: node.key.range[0], member: false };
    }
    if (field) {
      const raw = JSON.stringify(field.name);
      if (!fields.has(raw)) fields.set(raw, []);
      fields.get(raw).push(field);
      if (!strings.has(raw)) strings.set(raw, []);
    }
    for (const [key, value] of Object.entries(node)) {
      if (key !== "globals") {
        const nameContext = declarationName ||
          (node.type === "FunctionDeclaration" && key === "identifier");
        if (Array.isArray(value)) value.forEach(child => visit(child, node, nameContext));
        else if (value && typeof value === "object") visit(value, node, nameContext);
      }
    }
  }
  visit(ast);
  const names = new Map();
  const positions = new Map();
  let index = 0;
  // Do not reuse a name for different source identifiers. This conservatively
  // preserves all shadowing/upvalue bindings without depending on AST scopes.
  const counts = new Map();
  for (const node of locals) counts.set(node.name, (counts.get(node.name) ?? 0) + 1);
  // Share only immutable string literals, retaining their exact source bytes.
  // At most 128 additional locals per module keeps resource growth bounded.
  // Count every declaration, including the compiler's hidden loop locals.
  // 199 reserves the one pool binding within Lua's 200-active-local limit.
  function chunkLocals(node) {
    if (!node || typeof node !== "object") return 0;
    if (node.type === "FunctionDeclaration") return node.isLocal ? 1 : 0;
    let count = node.type === "LocalStatement" ? node.variables.length :
      node.type === "ForNumericStatement" ? 4 :
      node.type === "ForGenericStatement" ? node.variables.length + 4 : 0;
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) count += value.reduce((sum, child) => sum + chunkLocals(child), 0);
      else if (value && typeof value === "object") count += chunkLocals(value);
    }
    return count;
  }
  const constants = [];
  const constantPositions = new Map();
  const fieldPositions = new Map();
  const omittedPositions = new Set();
  const candidates = [...strings].map(([raw, uses]) => ({
    raw, uses, fields: fields.get(raw) ?? [],
    saving: (Buffer.byteLength(raw) - 3) * uses.length - Buffer.byteLength(raw) - 6 +
      (fields.get(raw) ?? []).reduce((sum, field) =>
        sum + Buffer.byteLength(field.name) - (field.member ? 4 : 5), 0),
  // Keep the exact-wire placeholder key readable by the independent package
  // validator, which checks controllerProof=string.rep("A",43).
  })).filter(value => value.saving > 0 && value.raw !== '"controllerProof"').sort((a, b) =>
    b.saving - a.saving || (a.raw < b.raw ? -1 : a.raw > b.raw ? 1 : 0));
  const chosen = candidates.slice(0, Math.min(128, Math.max(0, 199 - chunkLocals(ast))));
  const constantNames = new Map();
  const requests = [...counts].map(([key, count]) => ({ kind: "local", key, count }));
  for (const value of chosen) {
    requests.push({ kind: "constant", key: value.raw,
      count: value.uses.length + value.fields.length + 1 });
  }
  // Locals and literal aliases compete for the same short names. Allocating
  // every local first wasted one-byte names on rare variables while frequent
  // field aliases needed two-byte names.
  requests.sort((a, b) => b.count - a.count ||
    (a.kind + a.key < b.kind + b.key ? -1 : a.kind + a.key > b.kind + b.key ? 1 : 0));
  for (const request of requests) {
    let name;
    do { name = identifier(index++); } while (reserved.has(name));
    reserved.add(name);
    (request.kind === "local" ? names : constantNames).set(request.key, name);
  }
  for (const node of locals) positions.set(node.range[0], names.get(node.name));
  for (const value of chosen) {
    const name = constantNames.get(value.raw);
    constants.push({ name, raw: value.raw });
    for (const position of value.uses) constantPositions.set(position, name);
    for (const field of value.fields) {
      fieldPositions.set(field.position, name);
      if (field.member) {
        const previous = sourceTokens[tokenIndexes.get(field.position) - 1];
        if (!previous || previous.raw !== ".") throw new Error("invalid field token boundary");
        omittedPositions.add(previous.start);
      }
    }
  }
  // String-only leading locals remain eligible for cross-module pooling.
  const prefix = [false, true].map(boolean => {
    const group = constants.filter(value => /^(true|false)$/.test(value.raw) === boolean);
    return group.length ? "local " + group.map(value => value.name).join(",") +
      "=" + group.map(value => value.raw).join(",") + ";" : "";
  }).join("");
  const expected = [...tokens(prefix), ...sourceTokens.flatMap(token => {
    if (omittedPositions.has(token.start)) return [];
    if (fieldPositions.has(token.start)) return tokens(`[${fieldPositions.get(token.start)}]`);
    return [{
      ...token,
      type: constantPositions.has(token.start) ? parser.tokenTypes.Identifier : token.type,
      raw: constantPositions.get(token.start) ?? positions.get(token.start) ?? token.raw,
    }];
  })];
  let output = "";
  let previous;
  for (const token of expected) {
    output += (needsSpace(previous, token) ? " " : "") + token.raw;
    previous = token;
  }
  const actual = tokens(output);
  if (actual.length !== expected.length || actual.some((token, i) =>
    token.type !== expected[i].type || token.raw !== expected[i].raw)) {
    throw new Error("Lua token preservation check failed");
  }
  parser.parse(output, OPTIONS);
  return output;
}

// Share repeated failure tuple prefixes. Varargs preserve nil holes, zero
// results, and the final expression's multiple returns without evaluating any
// source expression early. Helpers close over no source/global state.
function sharedFailurePrefixes(source) {
  const ast = parser.parse(source, OPTIONS);
  const sourceTokens = tokens(source);
  const names = new Set(sourceTokens.filter(token =>
    token.type === parser.tokenTypes.Identifier).map(token => token.raw));
  const candidates = [];
  function visit(node) {
    if (!node || typeof node !== "object") return;
    if (node.type === "ReturnStatement" && node.arguments.length >= 2) {
      const first = node.arguments[0];
      const prefix = first.type === "NilLiteral" ? "nil" :
        first.type === "BooleanLiteral" && first.value === false ? "false" : null;
      if (prefix) {
        const comma = sourceTokens.find(token => token.start >= first.range[1] &&
          token.start < node.arguments[1].range[0] && token.raw === ",");
        if (!comma) throw new Error("failure tuple comma boundary is missing");
        candidates.push({ start: node.range[0], end: node.range[1],
          rest: comma.start + 1, prefix });
      }
    }
    for (const [key, value] of Object.entries(node)) {
      if (key === "globals") continue;
      if (Array.isArray(value)) value.forEach(visit);
      else if (value && typeof value === "object") visit(value);
    }
  }
  visit(ast);
  // A returned function may itself contain a return. Keep edits disjoint.
  const leaves = candidates.filter(outer => !candidates.some(inner =>
    inner.start > outer.start && inner.end <= outer.end));
  const helpers = new Map();
  for (const prefix of ["nil", "false"]) {
    if (leaves.filter(node => node.prefix === prefix).length < 12) continue;
    let name = "__tuple_" + prefix;
    while (names.has(name)) name += "_";
    names.add(name);
    helpers.set(prefix, name);
  }
  for (const node of leaves.sort((a, b) => b.start - a.start)) {
    const helper = helpers.get(node.prefix);
    if (helper) source = source.slice(0, node.start) + "return " + helper + "(" +
      source.slice(node.rest, node.end) + ")" + source.slice(node.end);
  }
  return [...helpers].map(([prefix, name]) =>
    "local function " + name + "(...) return " + prefix + ",... end\n").join("") + source;
}

function minify(source) {
  const original = minifyBody(source);
  const rewritten = sharedFailurePrefixes(source);
  if (rewritten === source) return original;
  const shared = minifyBody(rewritten);
  return shared.length < original.length ? shared : original;
}

module.exports = { minify };
