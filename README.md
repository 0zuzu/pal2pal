# Pal2Pal

Pal2Pal is a desktop app for peer-to-peer file transfer and messaging between trusted friends. Everything is end-to-end encrypted.

## Add a Pal

Open **Invite**, create a labeled ticket, and share its link. The invitee opens the link and confirms your profile. Accepted Pals can chat and share files.

Interrupted downloads keep their verified. Unfinished downloads resume on startup by default (`files.auto_resume_downloads = false` disables startup resumption).

## Development

Install the [Rust toolchain](https://www.rust-lang.org/tools/install), the platform prerequisites for [Tauri 2](https://v2.tauri.app/start/prerequisites/), and the Tauri CLI:

```sh
cargo install tauri-cli --version "^2.0" --locked
```

Run the desktop app in development mode:

```sh
cd crates/tauri
cargo tauri dev
```

Build a release desktop app from the same directory:

```sh
cargo tauri build
```

To compile all workspace crates without packaging the desktop app, run `cargo build --workspace` from the repository root.
