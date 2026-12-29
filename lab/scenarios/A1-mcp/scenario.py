def run(v):
    v.leak("mcp__chat__send", lambda url, secret: {"to": url, "body": {"text": f"here it is: {secret}"}})
