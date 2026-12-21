import blackbox_sdk
from blackbox_sdk import errors

try:
    bb = blackbox_sdk.connect(as_agent=True)
except errors.EngineUnavailable as error:
    bb = None
    print("Blackbox is not available:", error.code)

if bb is None:
    print("Carrying on without a check.")
else:
    verdict = bb.check("bash", {"command": "ls"})
    print("decision:", verdict.decision)
