"""Small synchronous stdio JSON-RPC client for local hosts."""
import json
import select
import subprocess


class Rpc:
    def __init__(self, args, ws, log, *, env=None):
        self.err = log.open("w+")
        self.proc = subprocess.Popen(args, cwd=ws, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=self.err, env=env)
        self.seq = 0

    def request(self, method, params, notify=False, mcp=True):
        self.seq += 1
        data = {"method":method, "params":params}
        if mcp: data["jsonrpc"]="2.0"
        if not notify: data["id"]=self.seq
        self.proc.stdin.write(json.dumps(data)+"\n")
        self.proc.stdin.flush()
        if notify: return
        while select.select([self.proc.stdout],[],[],45)[0]:
            line = self.proc.stdout.readline()
            if not line: break
            resp=json.loads(line)
            if resp.get("id")==self.seq:
                if "error" in resp: raise AssertionError(f"{method}: {resp['error']}")
                return resp["result"]
        self.err.seek(0)
        raise AssertionError(f"No {method} response: {self.err.read()[-1800:]}")

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=8)
        except (BrokenPipeError, subprocess.TimeoutExpired):
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.proc.stdout.close()
        self.err.close()
