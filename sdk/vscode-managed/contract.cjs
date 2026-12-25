"use strict";
// This harness supplies only the VS Code API surface used by the adapter.
// stdin and stdout are the actual authenticated test transport to L1.
const assert = require("node:assert/strict");
const readline = require("node:readline");
const { register } = require("./extension.cjs");
const input = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const lines = input[Symbol.asyncIterator]();
const recv = async () => JSON.parse((await lines.next()).value);
const uri = path => ({ scheme: "guard", authority: "project", path, query: "", fragment: "" });

async function main() {
  const commands = {}, events = [];
  let closed = false, mounted = false;
  const vscode = {
    EventEmitter: class { fire(data) { events.push(...data); } dispose() {} },
    FileSystemError: new Proxy({}, { get: (_, name) => () => new Error(name) }),
    FileType: { File: 1, Directory: 2 },
    FileChangeType: { Created: 1, Changed: 2, Deleted: 3 },
    workspace: { registerFileSystemProvider(name, value, options) {
      assert.equal(name, "guard");
      assert.deepEqual(options, { isCaseSensitive: true, isReadonly: false });
      mounted = true;
      return { dispose() {} };
    } },
    commands: { registerCommand(name, cb) { commands[name] = cb; return { dispose() {} }; } },
  };
  const ctx = { subscriptions: [] };
  const p = register(ctx, vscode, {
    ...await recv(),
    request: async packet => {
      process.stdout.write(JSON.stringify(packet) + "\n");
      return recv();
    },
    close: () => { closed = true; },
  });
  assert(mounted);
  const c = uri("/src/sample.c"), a = uri("/docs/notes.txt"), b = uri("/archive/notes.txt");
  assert(p.readDirectory(uri("/")).some(([k, t]) => k === "src" && t === 2));
  for (const bad of [uri("/src/../src/sample.c"), { ...c, scheme:"file" },
    { ...c, query:"version=0" }, { ...c, authority:"other" }, uri("/src/Sample.c")])
    await assert.rejects(() => p.readFile(bad), /FileNotFound/);
  const save = bytes => p.writeFile(c, bytes, { overwrite:true });
  await assert.rejects(() => save(Buffer.from("blind")), /NoPermissions/);
  const read = p.readFile(c);
  await assert.rejects(() => p.readFile(c), /Unavailable/);
  assert.match((await read).toString(), /return nope/);
  await assert.rejects(() => save(Buffer.from([0xff])), TypeError);
  await save(Buffer.from("int main() { return 0; }\n"));
  await assert.rejects(() => save(Buffer.from("reuse")), /NoPermissions/);
  await assert.rejects(() => p.readFile(a), /FileNotFound/);
  const text = Buffer.from("\ufeff你好\nlast");
  await p.writeFile(a, text, { create:true });
  assert((await p.readFile(a)).equals(text));
  await assert.rejects(() => p.rename(a, b, {}), /NoPermissions/);
  await assert.rejects(() => p.readFile(b), /FileNotFound/);
  await p.rename(a, b, {overwrite:false});
  assert.equal(p.stat(b).size, text.length);
  assert((await p.readFile(b)).equals(text));
  await p.delete(b, {recursive:false});
  assert.throws(() => p.stat(b), /FileNotFound/);
  assert.equal(events.length, 5);
  await assert.rejects(commands["agentcode.l1.stop"], /NoPermissions/);
  const result = await commands["agentcode.l1.test"]();
  assert.equal(result.executed, 2);
  await commands["agentcode.l1.stop"]();
  assert(closed);
  await assert.rejects(() => p.readFile(c), /Unavailable/);
  input.close();
  process.stdout.write(JSON.stringify({ complete:true }) + "\n");
}
main().catch(error => { console.error(error); process.exitCode = 1; input.close(); });
