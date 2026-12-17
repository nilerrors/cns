Web of Trust

A small OpenPGP keyring was recovered from a decommissioned review station. One message, message.asc, is still encrypted.

    root.asc is the only key you are allowed to trust.
    keys/ contains public keys whose names may or may not be meaningful.
    secrets/vault-*.asc contains exported secret keys. Exactly one of them matches the key that should decrypt the message.

Trust is transitive through valid signatures: a key is trustworthy when it is the root, or when it carries a good signature from an already trusted key. Key names are not evidence.

Task: walk the signature graph from the root, find the key at the end of the chain, locate its secret key among the vaults, decrypt message.asc, and submit the flag (format cns{...}).

The root fingerprint is:

777794A596D47B7CD021CEA3CD8F65DEE2610F1E

Useful commands: gpg --import, gpg --list-sigs, gpg --check-sigs, gpg --with-colons, gpg --list-packets, gpg --decrypt.
