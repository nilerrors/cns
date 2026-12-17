Catalogue

A shop runs a product-search API. The flag is stored in the shop's database, but the search page only ever shows product names and descriptions.

Retrieve the flag.

Server: http://cns-test.idlab.uantwerpen.be/:50010

    GET /search?q=<text> returns products whose name matches <text>, as JSON.

Flag format: cns{...}.
