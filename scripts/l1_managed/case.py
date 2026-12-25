"""Untrusted, disposable process. The trusted comparator lives outside."""
import json
import resource
import sys

resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
resource.setrlimit(resource.RLIMIT_NOFILE, (24, 24))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
source, function, args = json.load(sys.stdin)
namespace = {"__name__": "project"}
exec(compile(source, "project.py", "exec"), namespace)
print(json.dumps(namespace[function](*args), ensure_ascii=True, separators=(",", ":"), allow_nan=False))
