Tampered Attachment

message.txt is a signed archive notice. Three attachments were signed with the same key, but one was modified afterwards.

    archivist.asc the signer's public key
    message.txt / message.txt.sig signed notice
    attachments/partN.txt / attachments/partN.txt.sig three excerpts

Task: verify every detached signature. Only the parts whose signature verifies may contribute to the flag. Read their FLAG_PARTn values, order them by n, and concatenate them into CTF{...}.

Useful commands: gpg --import archivist.asc, gpg --verify <sig> <file>, gpg --status-fd 1 --verify ....

The point is that a valid signature over the notice does not protect the attachments: integrity is per-artifact.
