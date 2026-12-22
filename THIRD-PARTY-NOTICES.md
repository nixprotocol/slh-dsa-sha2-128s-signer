# Third-party notices

This repository's own code is MIT-licensed (see `LICENSE`). The following
components are included in, derived into, or used to build this project:

| Component | Location / use | License | Notice |
|---|---|---|---|
| SPHINCS+ reference C sources (adapted) | `c/` (adapted to the final FIPS 205 SHA2-128s parameter row) | `(LicenseRef-SPHINCS-PLUS-Public-Domain OR CC0-1.0 OR 0BSD OR MIT-0) AND MIT` | Full upstream license retained in [`c/LICENSE.upstream`](c/LICENSE.upstream). The upstream attribution and local changes are documented there. |
| Emscripten 6.0.13 | Build-time toolchain; its runtime may be linked into generated WASM/glue | MIT / University of Illinois | Emscripten is a build-time tool only and is not redistributed as a toolchain. |

There are no runtime package dependencies in this repository. The NixWallet
wallet repository contains the JavaScript loader and derivation integration and
its own third-party notices.
