A single RTX 3090 completed three OpenVM v2 App proofs for a batch of 128 authentication claims, one proof per path. All three passed CLI verification and SDK binding.

| Path | Internal `app_prove` time |
|---|---:|
| ECDSA recovery | 5.69 s |
| Direct leanSPHINCS signature verification | 29 s |
| leanVM aggregate verification (native Keccak-f) | 208 s |

On the same machine's CPU, the median leanVM inner proof generation time across five measured runs was **1.5724 s**, and the median serialization time was **36.963 µs**. [Full report](https://github.com/lightsing/openvm-leanSPHINCS/blob/main/vast-v2/RESULTS.md)

The SHA-256 of `openvm-v2-results.tar.gz` is `35f975ebdf9447fb99e9b585f8145d804a1185ac55cc3219dd8267ee1a017073`.
