AES 2 demo version

If AES is so good, why isn't there an AES 2?

The demo version only uses 20-bit keys, but 2x20=40 which should be unhackable!

Here is a promo-code to purchase the full version, if you can crack it: df7c7dfbd5e1ba2af108d658132d5f20d34de27da16375ceabd7a79cbfe738244027a4a0b26ec498a2c223a545b9567c20bf423bb38514e6cd6f043ab9e23a84ffa6745294c224068e1cffd9e8c9e294

(Key format:

k1_small = secrets.randbelow(2**20)
k2_small = secrets.randbelow(2**20)

K1 = k1_small.to_bytes(3, "big") + b"\x00"*13
K2 = k2_small.to_bytes(3, "big") + b"\x00"*13
