# evapod

Put a web server that runs on your own machine on a public host name, without opening a port at home. The way out is a gateway on a
server of yours, or Cloudflare, and you can move from one to the other.

[What it does, what the gateway can see, and how to begin](https://github.com/cloudhal-dev/evapod#readme).

## Installing it from here

**The safest way does not begin here:** take the [release](https://github.com/cloudhal-dev/evapod/releases) and [check its
signature](https://github.com/cloudhal-dev/evapod/blob/main/docs/releasing.md#checking-a-release) with a key that you had before.

With [cargo-binstall](https://github.com/cargo-bins/cargo-binstall) 1.31 or newer you get the same program as from the release. It checks our signature and
GitHub's proof that the file comes from our repository:

```bash
cargo binstall evapod
```

This one builds evapod on your machine, which takes minutes and several GB of memory. **What it builds does not carry our signature:** you
trust crates.io and our account there. Without `--locked` it takes other versions of what evapod is built from than the ones we tried.

```bash
cargo install evapod --locked
```

Linux and macOS, on processors of the kinds x86-64 and ARM with 64 bits.
