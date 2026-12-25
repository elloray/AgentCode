// FileSystemProvider example for the single-file fixture. The extension host
// receives a connected client transport, never an operator command or path.
// register(context, require("vscode"), action => client.request(action))
"use strict";
const { TextDecoder } = require("node:util");

function register(context, vscode, request) {
  const { FileSystemError: Err, FileType: T, FileChangeType: Change } = vscode;
  const change = new vscode.EventEmitter();
  let exposure, busy = false, closed = false, mtime = 1, size = 0;
  function check(uri, root = false) {
    if (uri.scheme !== "guard" || uri.authority !== "fixture" || uri.query || uri.fragment ||
        (uri.path !== "/work.txt" && !(root && uri.path === "/"))) throw Err.FileNotFound(uri);
  }
  async function exclusive(f) {
    if (busy || closed) throw Err.Unavailable("L1 connection busy or closed");
    busy = true;
    try {
      return await f();
    } finally {
      busy = false;
    }
  }
  async function transact(action) {
    let reply;
    try {
      reply = await request(action);
      if (typeof reply?.ok !== "boolean") throw Error("invalid reply");
    } catch (e) {
      closed = true;
      throw Err.Unavailable("Lost L1 connection");
    }
    if (!reply.ok) throw Err.NoPermissions("L1 refused");
    closed = reply.stopped === true;
    return reply.result;
  }
  function denied() { throw Err.NoPermissions("Not in the L1 client vocabulary"); }
  const provider = {
    onDidChangeFile: change.event,
    watch() { return { dispose() {} }; },
    stat(uri) {
      check(uri, true);
      const dir = uri.path === "/";
      return { type: dir ? T.Directory : T.File, ctime: 1, mtime, size: dir ? 0 : size };
    },
    readDirectory(uri) {
      check(uri, true);
      if (uri.path !== "/") throw Err.FileNotADirectory(uri);
      return [["work.txt", T.File]];
    },
    readFile(uri) {
      check(uri);
      return exclusive(async () => {
        exposure = undefined;
        const obj = await transact({ op: "read", key: "work.txt" });
        if (obj.key !== "work.txt" || !Number.isSafeInteger(obj.version) ||
            obj.version < 0 || typeof obj.text !== "string") throw Err.Unavailable("Invalid read");
        const bytes = Buffer.from(obj.text, "utf8");
        size = bytes.length;
        exposure = obj.version;
        return bytes;
      });
    },
    writeFile(uri, content, options) {
      check(uri);
      return exclusive(async () => {
        if (!options.overwrite || exposure === undefined) denied();
        const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(content);
        const version = exposure;
        exposure = undefined;
        await transact({ op: "edit", key: "work.txt", version, text });
        mtime++;
        size = Buffer.byteLength(text);
        change.fire([{ type: Change.Changed, uri }]);
      });
    },
    createDirectory: denied, delete: denied, rename: denied, copy: denied,
  };
  context.subscriptions.push(change, vscode.workspace.registerFileSystemProvider("guard", provider,
    { isCaseSensitive: true, isReadonly: false }));
  for (const op of ["test", "stop"]) {
    context.subscriptions.push(vscode.commands.registerCommand("l1Lab." + op,
      () => exclusive(() => transact({ op }))));
  }
}
module.exports = { register };
