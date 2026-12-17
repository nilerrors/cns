"S"SH

We captured an SSH session from a legacy jump host while investigating an incident. The box was built from a stripped-down firmware image, and its random number generator was never seeded properly: the SSH daemon happily starts a modern 2048-bit key exchange, but its ephemeral Diffie-Hellman exponent is only 32 bits wide.

The session includes an authenticated command execution, and the output of cat /flag.txt is in the encrypted channel data. Recover the flag.

Flag format: cns{...}
