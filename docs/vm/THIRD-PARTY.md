# Third-Party Licenses & Attribution (Deepend Browser Linux VM)

This public zero-download browser sandbox loads pinned static WebAssembly assets from
[`pithings/unkernel`](https://github.com/pithings/unkernel) release `v0.3.0-261211-8c60aa6` after verifying exact
SHA-256 digests in the browser before execution.

## License Boundary

- **Linux 7.4 WebAssembly kernel (`unkernel.wasm` / `unkernel-smp.wasm`)**: Licensed under
  **GNU General Public License v2.0 only (`GPL-2.0-only`)**. Never statically compiled into or
  linked with Deepend's MIT-licensed Rust crates. See [`licenses/GPL-2.0.txt`](./licenses/GPL-2.0.txt).
- **unkernel JavaScript SDK (`web.mjs`)**: Licensed under the **MIT License**.
  See [`licenses/UNKERNEL-MIT.txt`](./licenses/UNKERNEL-MIT.txt).
- **Alpine Linux `aarch64` rootfs (`alpine.erofs`)**: Contains standard Alpine Linux open-source
  packages distributed under their respective upstream licenses (MIT, GPL, Apache-2.0, BSD).

## Pinned Asset SHA-256 Digests (`v0.3.0-261211-8c60aa6`)

| Asset | SHA-256 |
| --- | --- |
| `unkernel.tgz` | `8171889657a74a951d824f1bc9ab8b0347b3f124aa313a3cf4f6acd64ec75a74` |
| `alpine.erofs` | `562fe5903b78ff621cb06ba89c16a07a62eb951fbbad3a2873975a09541c28bc` |
| `THIRD-PARTY.md` | `3aaf44e8680f98a5c37918f47397b3b68a5ba426b5ccce21a059b04f7cc1dab4` |

Upstream source & full third-party bill of materials:
https://github.com/pithings/unkernel/releases/tag/v0.3.0-261211-8c60aa6
