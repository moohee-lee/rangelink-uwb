#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const lua = require("./minify_lua");
const { shareConstants } = require("./share_lua_constants");

function fail(message) {
  process.stderr.write(`Lua minification failed: ${message}\n`);
  process.exit(1);
}

if (process.argv.length !== 3) {
  fail("usage: minify_driver.js /absolute/path/to/driver/src");
}

const root = path.resolve(process.argv[2]);
if (!fs.statSync(root, { throwIfNoEntry: false })?.isDirectory()) {
  fail(`source directory does not exist: ${root}`);
}

function luaFiles(directory) {
  const files = [];
  for (const name of fs.readdirSync(directory).sort()) {
    const candidate = path.join(directory, name);
    const status = fs.lstatSync(candidate);
    if (status.isSymbolicLink()) {
      fail(`symbolic links are forbidden: ${candidate}`);
    }
    if (status.isDirectory()) {
      files.push(...luaFiles(candidate));
    } else if (status.isFile() && candidate.endsWith(".lua")) {
      files.push(candidate);
    }
  }
  return files;
}

const modules = new Map();
for (const file of luaFiles(root)) {
  const source = fs.readFileSync(file, "utf8");
  let minified;
  try {
    minified = lua.minify(source);
  } catch (error) {
    fail(`${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (Buffer.byteLength(minified) > Buffer.byteLength(source)) {
    fail(`output grew unexpectedly: ${file}`);
  }
  modules.set(path.relative(root, file).split(path.sep).join("/"), minified);
}

let shared;
try {
  shared = shareConstants(modules);
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}
for (const [file, source] of shared) {
  fs.writeFileSync(path.join(root, file), `${source}\n`, { encoding: "utf8", mode: 0o644 });
}
