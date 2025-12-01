# mb-des: Marc Barclay's DES

------------------------------------------------------------------

### Introduction

This is a toy DES implementation I wrote while on vacation. As someone who currently works on the POI (point-of-interaction) side of the payments industry and has gotten to (had to?) apply basic cryptography knowledge in an embedded payments context, I wanted to implement one of the still most-used primitives in the industry (these days in the form of one of the 3DESes).

So far, the core DES algorithm is implemented as a single header file in C, making it trivial to use. That being said, I am not a professional cryptographer, and while encryption/decryption operations fundamentally work, use of this code by others comes with the implicit understanding that any and all resulting consequences are deserved by the user. For one, at least for now, S-box indexing is not constant time and therefore likely exhibits timing-based side-channel leakage. Additionally, there are also no software mitigations added to protect against simple/differential power analysis (S/DPA). And finally, this implementation is not particularly fast, and no optimization efforts have been made (yet) at the time of writing.

All code written is original. An LLM was not used during development, as that would have taken away the fun and learning in writing this from scratch.


### Build and run

Simply run `make` to build the sample command line test program `des`. This program accepts a key (given in hexadecimal) and an input (plaintext or ciphertext, given in hexadecmial) alongside an optional argument to toggle between encryption and decryption.

