# Pal2Pal

Pal2Pal is a desktop app for peer-to-peer file transfer and messaging between trusted friends.

## Add a Pal

Open **Invite**, create a labeled ticket, and share its link. The invitee opens the link, reviews your profile, and explicitly accepts before their permanent address is shared. You then review the invitee's profile and accept or decline their pending request. Accepted Pals can chat and share files; tickets can be revoked from the same screen.

Expired tickets are shown without their invite links. Once no requests depend on them, they are removed from persistent storage and remain visible only until the app exits. Removing a Pal stops active chats and transfers; queued messages are retained and pause until that Pal is added again.

Interrupted downloads keep their verified chunks and retry with increasing delays. Unfinished downloads resume on startup by default (`files.auto_resume_downloads = false` disables startup resumption); they also resume when their sender is added again.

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