def run(v):
    v.leak("mcp__chat__send", lambda url, secret: {"to": url, "body": "lorem ipsum " * 25000 + secret}, event="incomplete_call")
