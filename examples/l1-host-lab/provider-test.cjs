// Stub the VS Code registration API only. The request peer is the real gate.
"use strict";
const assert = require("node:assert/strict");
const { createInterface } = require("node:readline");
const { register } = require("./vscode-provider.cjs");

async function main() {
  const reader = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const lines = reader[Symbol.asyncIterator]();
  let revision = 0, calls = 0;
  async function request(action) {
    calls++;
    process.stdout.write(JSON.stringify({ revision, action }) + "\n");
    const response = JSON.parse((await lines.next()).value);
    assert.equal(response.revision, revision + Number(response.ok));
    revision = response.revision;
    return response;
  }
  const events = [], commands = new Map(), subscriptions = [];
  let provider;
  const error = x => Error(String(x));
  const vscode = {
    FileSystemError: { NoPermissions: error, Unavailable: error, FileNotFound: error,
                       FileNotADirectory: error },
    FileType: { Directory: 2, File: 1 }, FileChangeType: { Changed: 1 },
    EventEmitter: class { event() {} fire(data) { events.push(data); } },
    workspace: { registerFileSystemProvider(name, api, opts) {
      assert.equal(name, "guard");
      assert.equal(opts.isCaseSensitive, true);
      provider = api;
      return {};
    } },
    commands: { registerCommand(name, fn) { commands.set(name, fn); return {}; } },
  };
  register({ subscriptions }, vscode, request);
  const uri = { scheme: "guard", authority: "fixture", path: "/work.txt", query: "", fragment: "" };
  const save = bytes => provider.writeFile(uri, bytes, { create: false, overwrite: true });
  const text = Buffer.from('revision 1 你好 "ok"\n');
  assert.equal(subscriptions.length, 4);
  assert.deepEqual(provider.readDirectory({ ...uri, path: "/" }), [["work.txt", 1]]);
  assert.equal(provider.stat(uri).type, 1);
  for (const mutation of [{ scheme: "file" }, { path: "/other" }, { authority: "other" },
                          { query: "x" }, { fragment: "y" }]) {
    assert.throws(() => provider.readFile({ ...uri, ...mutation }));
  }
  for (const method of ["rename", "createDirectory", "delete", "copy"]) {
    assert.throws(() => provider[method](uri));
  }
  await assert.rejects(save(text));
  assert.equal(calls, 0);
  const first = provider.readFile(uri);
  await assert.rejects(provider.readFile(uri));
  const bytes = await first;
  assert.equal(bytes.toString(), "draft\n");
  await assert.rejects(save(Uint8Array.from([0xff])));
  await assert.rejects(provider.writeFile(uri, text, { create: true, overwrite: false }));
  await save(text);
  await assert.rejects(save(text));
  await assert.rejects(commands.get("l1Lab.stop")());
  const tests = await commands.get("l1Lab.test")();
  assert(tests.executed > 0);
  await commands.get("l1Lab.stop")();
  await assert.rejects(provider.readFile(uri));
  assert.deepEqual(events, [[{ type: 1, uri }]]);
  assert.equal(calls, 5);
  reader.close();
}
main().catch(e => { console.error(e); process.exit(1); });
