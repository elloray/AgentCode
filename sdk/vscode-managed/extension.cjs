"use strict";
const { TextDecoder } = require("node:util");

// The operator bridge hands us an already authenticated, single-use channel.
// Never spawn a supervisor, inspect environment credentials or open a local
// workspace path in the extension host.
function register(context, vscode, { slots, revision, request, close }) {
  const { FileSystemError: Err, FileType: T, FileChangeType: C } = vscode;
  const changes = new vscode.EventEmitter();
  const files = new Map(), directories = new Set([""]), normalized = new Set();
  const valid = n => Number.isSafeInteger(n) && n >= 0;
  let id = 0, closed = false, busy = false;

  if (!valid(revision) || !Array.isArray(slots) || !slots.length || slots.length > 64 ||
      typeof request !== "function" || typeof close !== "function") throw Error("Invalid L1 bridge");
  for (const { key, present } of slots) {
    if (typeof key !== "string" || typeof present !== "boolean" || key.length > 192 ||
        normalized.has(key.toLowerCase()) ||
        key.split("/").some(k => !(k === ".github" || /^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(k)) || k.endsWith(".")))
      throw Error("Invalid L1 slot");
    normalized.add(key.toLowerCase());
    files.set(key, { present, size: 0, version: null, stamp: 1 });
    const parts = key.split("/");
    for (let n = 1; n < parts.length; n++) directories.add(parts.slice(0, n).join("/"));
  }
  for (const key of directories) if (normalized.has(key.toLowerCase())) throw Error("L1 directory collision");

  function deny() { throw Err.NoPermissions("L1 requires a fresh read of every affected slot"); }
  function check(uri) {
    if (uri.scheme !== "guard" || uri.authority !== "project" || uri.query || uri.fragment ||
        !uri.path.startsWith("/")) throw Err.FileNotFound(uri);
    const key = uri.path.slice(1);
    if (!files.has(key) && !directories.has(key)) throw Err.FileNotFound(uri);
    return key;
  }
  function file(uri) {
    const key = check(uri);
    if (!files.has(key)) throw Err.FileIsADirectory(uri);
    return [key, files.get(key)];
  }
  function dispose() {
    if (closed) return;
    closed = true;
    for (const state of files.values()) state.version = null;
    close();
  }
  async function exclusive(f) {
    if (closed || busy) throw Err.Unavailable("L1 connection closed or busy");
    busy = true;
    try { return await f(); } finally { busy = false; }
  }
  async function transact(action) {
    const packet = { id: ++id, revision, action };
    let reply;
    try {
      reply = await request(packet);
      const delta = reply?.ok ? (action.op === "rename" ? 2 : 1) : 0;
      if (closed || typeof reply?.ok !== "boolean" || reply.id !== packet.id ||
          reply.revision !== revision + delta || reply.stopped !== (reply.ok && action.op === "stop") ||
          Object.keys(reply).sort().join() !== "id,ok,result,revision,stopped")
        throw Error("Invalid response");
      revision = reply.revision;
    } catch {
      dispose();
      throw Err.Unavailable("L1 transport failed");
    }
    if (!reply.ok) throw Err.NoPermissions("L1 refused");
    if (reply.stopped) dispose();
    return reply.result;
  }
  function consume(f) {
    if (!valid(f.version)) deny();
    const version = f.version;
    f.version = null;
    return version;
  }
  function update(uri, f, type, size) {
    f.size = size;
    f.stamp++;
    f.present = type !== C.Deleted;
    changes.fire([{ uri, type }]);
  }
  const provider = {
    onDidChangeFile: changes.event,
    watch(uri) { check(uri); return { dispose() {} }; },
    stat(uri) {
      const key = check(uri);
      if (directories.has(key)) return { type: T.Directory, ctime: 1, mtime: 1, size: 0 };
      const f = files.get(key);
      if (!f.present) throw Err.FileNotFound(uri);
      return { type: T.File, ctime: 1, mtime: f.stamp, size: f.size };
    },
    readDirectory(uri) {
      const key = check(uri);
      if (!directories.has(key)) throw Err.FileNotADirectory(uri);
      const prefix = key ? key + "/" : "";
      const result = new Map();
      for (const [k, f] of files) {
        if (!k.startsWith(prefix)) continue;
        const [name, child] = k.slice(prefix.length).split("/");
        if (child) result.set(name, T.Directory);
        else if (f.present) result.set(name, T.File);
      }
      return [...result];
    },
    readFile(uri) {
      return exclusive(async () => {
        const [key, f] = file(uri);
        f.version = null;
        const obj = await transact({ op: "read", key });
        if (obj?.key !== key || !valid(obj.version) || !(obj.text === null || typeof obj.text === "string")) {
          dispose();
          throw Err.Unavailable("Invalid L1 object");
        }
        f.version = obj.version;
        f.present = obj.text !== null;
        if (!f.present) throw Err.FileNotFound(uri);
        const bytes = Buffer.from(obj.text, "utf8");
        f.size = bytes.length;
        return bytes;
      });
    },
    writeFile(uri, bytes, options) {
      return exclusive(async () => {
        const [key, f] = file(uri);
        if (bytes.length > 32768 || !(f.present ? options.overwrite : options.create)) deny();
        const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
        if (text.includes("\0")) deny();
        const op = f.present ? "edit" : "create";
        await transact({ op, key, version: consume(f), text });
        update(uri, f, op === "edit" ? C.Changed : C.Created, bytes.length);
      });
    },
    delete(uri, options) {
      return exclusive(async () => {
        const [key, f] = file(uri);
        if (!f.present || options.recursive) deny();
        await transact({ op: "delete", key, version: consume(f) });
        update(uri, f, C.Deleted, 0);
      });
    },
    rename(from, to, options) {
      return exclusive(async () => {
        const [key, src] = file(from), [next, dst] = file(to);
        if (!src.present || dst.present || options.overwrite || !valid(dst.version)) deny();
        await transact({ op: "rename", key, version: consume(src), to: next, targetVersion: consume(dst) });
        const size = src.size;
        update(from, src, C.Deleted, 0);
        update(to, dst, C.Created, size);
      });
    },
    copy: deny, createDirectory: deny,
  };
  context.subscriptions.push(changes, { dispose },
    vscode.workspace.registerFileSystemProvider("guard", provider, { isCaseSensitive: true, isReadonly: false }));
  for (const op of ["test", "stop"])
    context.subscriptions.push(vscode.commands.registerCommand("agentcode.l1." + op,
      () => exclusive(() => transact({ op }))));
  return provider;
}

function activate(context) {
  let attached = false;
  return Object.freeze({
    attach(channel) {
      if (attached) throw Error("A new L1 connection needs a new isolated extension host");
      attached = true;
      return register(context, require("vscode"), channel);
    }
  });
}
module.exports = { activate, register };
