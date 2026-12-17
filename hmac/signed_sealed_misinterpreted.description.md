Signed, Sealed, Misinterpreted

The vault authenticates JSON requests with HMAC-SHA256. A legitimate signed request is available at /challenge.

Your task is to access the administrator vault without knowing the secret key.

The signature is supplied in the X-Signature HTTP header.
Submit your request as JSON to /vault.
You may reuse the signature supplied by the challenge endpoint.

Connection details: http://cns-test.idlab.uantwerpen.be:50007
