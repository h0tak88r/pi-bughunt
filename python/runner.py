"""Starts a worker's script inside the sandbox: limits first, then the script."""
import os
import resource
import runpy
import sys

here = os.path.dirname(os.path.abspath(__file__))
script = sys.argv[1]
for what, limit in ((resource.RLIMIT_CPU, 60), (resource.RLIMIT_FSIZE, 20_000_000), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NOFILE, 64)):
    resource.setrlimit(what, (limit, limit))
if sys.platform.startswith("linux"):
    resource.setrlimit(resource.RLIMIT_AS, (1_000_000_000, 1_000_000_000))
sys.path.insert(0, here)
import hunt  # noqa: E402,F401  (opens the two pipes before the script runs)

sys.path.remove(here)
sys.argv = [script]
sys.path.insert(0, os.path.dirname(script))
runpy.run_path(script, init_globals={"hunt": hunt}, run_name="__main__")
