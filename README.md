# Adamantine Chat

Chat with a local model from a desktop window or a terminal. Retry a reply or edit an earlier message to start a new branch. The original conversation stays available.

Adamantine can encrypt your sessions, character cards and World books on disk. It sends prompts to the model server you choose. You need a running llama.cpp-compatible server with `/v1/completions` support. The default base URL is `http://localhost:5001/v1`.

## Desktop

[Install the desktop app](https://github.com/wsquarepa/Adamantine/blob/master/docs/install.md#desktop-app) or [build both clients from source](https://github.com/wsquarepa/Adamantine/blob/master/docs/install.md#build-from-source). Open **Adamantine Chat** from your launcher or run `adamantine`. Choose a passkey on first launch, then set your server URL in Settings.

Press **Ctrl+K** (**Cmd+K** on macOS) in a session to see commands. Try `/retry` for a different answer or `/continue` to extend the last one.

## Terminal

The [CLI installer](https://github.com/wsquarepa/Adamantine/blob/master/docs/install.md#install-script) installs only `admc`. With an installed release, send a message or pipe in a document without saving a session.

```sh
admc --api-url http://localhost:8080/v1 -m "hello"
admc -m "Summarize this file" < document.txt
```

To [save or resume a conversation](https://github.com/wsquarepa/Adamantine/blob/master/docs/usage.md#persistent-scripted-conversations), pass the data directory with `-d`. Both clients can use the same directory. Close the desktop app before writing to it from the terminal.

## Guides

- [Keyboard shortcuts, character cards and group chats](https://github.com/wsquarepa/Adamantine/blob/master/docs/usage.md)
- [CLI flags and database commands](https://github.com/wsquarepa/Adamantine/blob/master/docs/cli.md)
- [Configuration, encryption and backups](https://github.com/wsquarepa/Adamantine/blob/master/docs/configuration.md)
- [Troubleshooting and recovery](https://github.com/wsquarepa/Adamantine/blob/master/docs/troubleshooting.md)

## Contributing

Bug reports and feature requests: [GitHub Issues](https://github.com/wsquarepa/Adamantine/issues)

Local development uses the Rust stable toolchain and [cargo-nextest](https://nexte.st). `cargo xtask ci` runs the full verification suite: formatting, clippy, tests and docs.

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE).
