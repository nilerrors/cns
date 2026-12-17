My heart only bleeds for you

A legacy internal service still runs on port 50021. It looks like an old TLS endpoint that nobody has patched in years, and it still advertises the heartbeat extension.

Recover the flag from the service.

Target: cns-test.idlab.uantwerpen.be:50021
Flag format: cns{...}

Hint: This is not a brute-force challenge. Think about what a TLS peer can ask the server to echo back, and how much data the server actually validates.
