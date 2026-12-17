# Pal2Pal

Pal2Pal is a desktop app for peer-to-peer file transfer and messaging between trusted friends. Everything is end-to-end encrypted.

## Add a Pal

Open **Invite**, create a labeled ticket (10 minutes by default), and share it with someone while you are both online. The invitee enters the ticket and confirms your profile. Accepted Pals can chat and share files.

## Development

Install the [Rust toolchain](https://www.rust-lang.org/tools/install), the [Tauri 2 platform prerequisites](https://v2.tauri.app/start/prerequisites/), and Node.js/npm. The Tauri CLI is optional.

The Tauri UI assets are built automatically by the crate's Cargo build script, so a normal Cargo build embeds the frontend and does not require a separate Vite server:

```sh
cd crates/tauri
npm install
cargo run
```

From the repository root, use `cargo run -p pal2pal-tauri` (and `cargo build -p pal2pal-tauri` to compile without launching).
For an optimized executable, run `cargo build --release -p pal2pal-tauri`; the binary is written under `target/release`.

For hot-reload development with the Tauri CLI:

```sh
cd crates/tauri
cargo tauri dev --config tauri.dev.conf.json
```

For a browser-only UI preview with sample local data and no network startup:

```sh
cd crates/tauri
npm run ui:preview
```

The preview uses the development URL `?preview=offline`; it does not replace Tauri commands or affect production builds. To run the Cargo executable against the real local stores while skipping endpoint startup, use:

In PowerShell:

```powershell
cd crates/tauri
$env:PAL2PAL_OFFLINE_PREVIEW = "1"
cargo run
```

The browser preview uses port 1421. Normal `cargo run` and `cargo build` use the embedded frontend and do not require a Vite server; hot-reload mode below uses port 1420.

To use the optional Tauri CLI for hot reload, first install it with `cargo install tauri-cli --version "^2.0" --locked`, then run:

```sh
cd crates/tauri
cargo tauri dev --config tauri.dev.conf.json
```

To package a release desktop app with the Tauri CLI:

```sh
cd crates/tauri
cargo tauri build
```

To compile all workspace crates without packaging the desktop app, run `cargo build --workspace` from the repository root.
