# AgentCode L1 virtual filesystem adapter

This extension provides the VS Code side of the managed `guard://project/` protocol. The macOS launcher measures the adapter, but it does not yet provision a VS Code extension host. The acceptance test runs the real provider against a real L1 workspace using a Node stand-in for the VS Code API. No VS Code installation or GUI is required for that test.

## Integration contract

A trusted launcher has to create a fresh, isolated extension host without a local worktree, other extensions, shell tools, inherited filesystem privileges, remote credentials or a separate route to the resources. An authenticated bridge in that host can activate the extension and call its exported API once.

```js
const extension = vscode.extensions.getExtension("agentcode.agentcode-l1-managed");
const api = await extension.activate();
const provider = api.attach({
  slots,       // exact enrolled [{ key, present }] inventory
  revision,    // trusted starting revision from the broker
  request,     // one packet in flight; returns the broker's decoded reply
  close,       // invalidate the connection and release local resources
});
```

`request` transports `{ id, revision, action }` and returns `{ id, ok, revision, result, stopped }`. The peer must never receive the operator's installation pin, witness head, OS credentials, approval channel or backing directory. No local filesystem fallback exists. Connection loss and a successful seal both close the channel. The next connection must acquire new read permissions.

An explicit read of a vacant slot reports `FileNotFound` while retaining its observed version. Creating, deleting and renaming require current read permissions for all affected slots, including the empty destination. Automatic directory creation, recursive deletion, overwrite renames, arbitrary URIs and copies are refused. The commands `agentcode.l1.test` and `agentcode.l1.stop` request test and seal operations from the resource owner.

See the [VS Code virtual workspaces guide](https://code.visualstudio.com/api/extension-guides/virtual-workspaces) and the [managed workspace instructions](../../docs/l1-managed.zh-CN.md). A virtual filesystem or Workspace Trust setting by itself gives no OS-level isolation guarantee.
