import blackbox_sdk

bb = blackbox_sdk.connect()
print("scope:", bb.scope)
print("protection:", bb.health().state)
