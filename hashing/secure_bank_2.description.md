Secure Bank 2

With your previous attack on Secure Bank, they decided to hire you as a security expert.

They have updated their payment system but due to the money lost during your previous hack, they don't have enough money to store the full fingerprint in their database anymore, you might be able to make use of that!

API details:

Address: cns-test.idlab.uantwerpen.be
Port: 50003

Payment Protocol: The server expects two JSON payment records, each on a separate line. It validates both records and returns their audit fingerprints.

Each record must contain exactly these fields:

Field; Type; Requirements

    reference; String; 1-128 characters
    from_account; String; Must start with SIM-
    to_account; String; Must start with SIM- (different from source)
    amount; Number; Must equal 10
    currency; String; Must be EUR
    timestamp; String; Valid ISO 8601 timestamp

To send the JSON:

def canonicalize(payment):
    return json.dumps(
        payment,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
