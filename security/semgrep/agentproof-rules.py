# Semgrep rule self-test fixture for agentproof-rules.yml (`semgrep --test security/semgrep/`).
# Not imported or executed: each `ruleid:` line must be reported, each `ok:` line must not.
import os
import pickle
import ssl
import subprocess

import requests
import yaml

user_input = input()

# ruleid: agentproof.python-shell-injection
subprocess.run("ls " + user_input, shell=True)
# ruleid: agentproof.python-shell-injection
os.system("ls " + user_input)
# ok: agentproof.python-shell-injection
subprocess.run(["ls", "--", user_input], check=True)

# ruleid: agentproof.python-unsafe-deserialization
pickle.loads(user_input.encode())
# ruleid: agentproof.python-unsafe-deserialization
yaml.load(user_input)
# ok: agentproof.python-unsafe-deserialization
yaml.load(user_input, Loader=yaml.SafeLoader)
# ok: agentproof.python-unsafe-deserialization
yaml.safe_load(user_input)

# ruleid: agentproof.python-dynamic-code-execution
eval(user_input)
# ok: agentproof.python-dynamic-code-execution
int(user_input)

# ruleid: agentproof.python-tls-verification-disabled
requests.get("https://example.invalid", verify=False)
# ruleid: agentproof.python-tls-verification-disabled
ctx = ssl._create_unverified_context()
# ok: agentproof.python-tls-verification-disabled
requests.get("https://example.invalid", timeout=10)
