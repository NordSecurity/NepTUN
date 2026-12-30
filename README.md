# NepTUN

**NepTUN** is an implementation of the [WireGuard<sup>®</sup>](https://www.wireguard.com/) protocol designed for portability and speed.

The project consists of two parts:
* The executable `neptun-cli`, a [userspace WireGuard](https://www.wireguard.com/xplatform/) implementation for Linux and macOS.
* The library `neptun` that can be used to implement fast and efficient WireGuard client apps on various platforms, including iOS and Android. It implements the underlying WireGuard protocol, without the network or tunnel stacks, those can be implemented in a platform idiomatic way.

### Building

- Library only: `cargo build --lib --no-default-features --release [--target $(TARGET_TRIPLE)]`
- Executable: `cargo build --bin neptun-cli --release [--target $(TARGET_TRIPLE)]`

By default the executable is placed in the `./target/release` folder. You can copy it to a desired location manually, or install it using `cargo install --bin neptun --path .`.

### Running

As per the specification, to start a tunnel use:

`neptun-cli [-f/--foreground] INTERFACE-NAME`

The tunnel can then be configured using [wg](https://git.zx2c4.com/WireGuard/about/src/tools/man/wg.8), as a regular WireGuard tunnel, or any other tool.

It is also possible to use with [wg-quick](https://git.zx2c4.com/WireGuard/about/src/tools/man/wg-quick.8) by setting the environment variable `WG_QUICK_USERSPACE_IMPLEMENTATION` to `neptun`. For example:

`sudo WG_QUICK_USERSPACE_IMPLEMENTATION=neptun-cli WG_SUDO=1 wg-quick up CONFIGURATION`

### AEGIS ciphers

Besides the standard ChaCha20-Poly1305, NepTUN can encrypt the handshake and transport data with AEGIS-256, AEGIS-256X2 or AEGIS-256X4. AEGIS can only work between the peers that both implement it. A peer stays on ChaCha20-Poly1305 unless explicitly configured otherwise, so standard WireGuard peers are not affected.

At the moment only `x86_64` and `aarch64` architectures can support AEGIS. The table below describes the CPU instruction sets required for each AEGIS variant.

Cipher      | x86_64                 | aarch64
------------|------------------------|---------
AEGIS-256   | AES, AVX               | AES
AEGIS-256X2 | AEGIS-256 + VAES, AVX2 | AES
AEGIS-256X4 | AEGIS-256X2 + AVX512F  | not used

#### Cipher selection

The cipher is not negotiated. For each peer, NepTUN selects the most preferred cipher from the intersection of the following two sets:
- ciphers accelerated by the hardware on which the NepTUN device runs (plus standard ChaCha20-Poly1305)
- the peer's configured supported ciphers (plus standard ChaCha20-Poly1305)

The order of preference is AEGIS-256X4, AEGIS-256X2, AEGIS-256 and ChaCha20-Poly1305.

#### Configuration

Ciphers are configured through the following UAPI keys for a peer:
- `supported_ciphers` (both set and get): a comma-separated list of IANA AEAD names without whitespace
- `selected_cipher` (get only): the cipher of the current session (thus, available only after a successful handshake)

Values allowed for `supported_ciphers` are:
- `AEAD_CHACHA20_POLY1305`
- `AEAD_AEGIS256`
- `AEAD_AEGIS256X2`
- `AEAD_AEGIS256X4`

A script is available for configuring the peer's supported ciphers, _i.e._, `neptun-tools/wg-cipher.py`. It allows for reading and setting the ciphers on already existing peers (_e.g._, added with `wg` or `wg-quick`).

For example, to set `supported_ciphers` to ChaCha20-Poly1305, AEGIS-256 and AEGIS-256X2 for a peer, run:
```shell
sudo python3 neptun-tools/wg-cipher.py set IFACE PEER_PUBKEY_B64 AEAD_AEGIS256,AEAD_AEGIS256X2
```
where `IFACE` is the name of the NepTUN device and `PEER_PUBKEY_B64` is the peer's Base64-encoded public key. Note that ChaCha20-Poly1305 is always included, even if not explicitly set.

In order to get the `supported_ciphers` for all the peers configured (and their `selected_cipher`s, if they have an active session):
```shell
sudo python3 neptun-tools/wg-cipher.py get IFACE
```

### Testing

The project uses Cargo features to gate tests by their requirements.

#### Prerequisites

Running `device` module integration tests specifically needs:
- `sudo`: required to create tunnels.
- Docker: you can install it [here](https://www.docker.com/get-started). If you are on Ubuntu/Debian you can run `apt-get install docker.io`.

#### Default tests with no prerequisites

Runs all tests with the default feature set:

    cargo test

#### Full test suite — requires sudo + Docker

Runs the complete test suite with all features enabled. Handles platform-specific sudo configuration automatically.
Shortcut for `cargo xtask test all-features`. When run, you'll be prompted for your password.

    cargo xtask test

#### Targeted test subsets

Default tests plus timer-behavior unit tests using a mock clock:

    cargo xtask test mock-instant

Device module integration tests (requires sudo + Docker):

    cargo xtask test docker-tests

Explicit invocation for a full test suite with all features (requires sudo + Docker, same as `cargo xtask test`):

    cargo xtask test all-features

## Supported platforms

Target triple                 |Binary|Library|
------------------------------|:----:|------|
x86_64-unknown-linux-gnu      |  ✓   | ✓    |
aarch64-unknown-linux-gnu     |  ✓   | ✓    |
armv7-unknown-linux-gnueabihf |  ✓   | ✓    |
x86_64-apple-darwin           |  ✓   | ✓    |
x86_64-pc-windows-msvc        |      | ✓    |
aarch64-apple-ios             |      | ✓    |
armv7-apple-ios               |      | ✓    |
armv7s-apple-ios              |      | ✓    |
aarch64-linux-android         |      | ✓    |
arm-linux-androideabi         |      | ✓    |

<sub>Other platforms may be added in the future</sub>

#### Linux

`x86-64`, `aarch64` and `armv7` architectures are supported. The behaviour should be identical to that of [wireguard-go](https://git.zx2c4.com/wireguard-go/about/), with the following difference:

`neptun` will drop privileges when started. When privileges are dropped it is not possible to set `fwmark`. If `fwmark` is required, such as when using `wg-quick`, run with `--disable-drop-privileges` or set the environment variable `WG_SUDO=1`.

You will need to give the executable the `CAP_NET_ADMIN` capability using: `sudo setcap cap_net_admin+epi neptun`. sudo is not needed.

#### macOS

The behaviour is similar to that of [wireguard-go](https://git.zx2c4.com/wireguard-go/about/). Specifically the interface name must be `utun[0-9]+` for an explicit interface name or `utun` to have the kernel select the lowest available. If you choose `utun` as the interface name, and the environment variable `WG_TUN_NAME_FILE` is defined, then the actual name of the interface chosen by the kernel is written to the file specified by that variable.

## License

The project is licensed under the [3-Clause BSD License](https://opensource.org/licenses/BSD-3-Clause).

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the 3-Clause BSD License, shall be licensed as above, without any additional terms or conditions.

If you want to contribute to this project, please read our [`CONTRIBUTING.md`].

[`CONTRIBUTING.md`]: https://github.com/cloudflare/.github/blob/master/CONTRIBUTING.md

## Acknowledgements

This project is based on the [BoringTun](https://github.com/cloudflare/boringtun) project by Cloudflare.

---
<sub><sub><sub><sub>WireGuard is a registered trademark of Jason A. Donenfeld. NepTUN is not sponsored or endorsed by Jason A. Donenfeld.</sub></sub></sub></sub>
