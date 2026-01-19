# Secure Notes

A modern, secure note-taking application built with Rust and Slint, featuring end-to-end encryption at rest for your personal data.

## Features

- **Encryption at Rest**: All notes (titles and content) are encrypted before being saved to the local database.
- **Robust Security**: Uses industry-standard cryptographic primitives:
    - **Argon2id**: High-security key derivation from your master password.
    - **XChaCha20-Poly1305**: Authenticated encryption for all stored data.
- **Master Vault**: Your data is protected by a single master password. The vault is initialized on the first run and must be unlocked each time the application starts.
- **Modern UI**: A clean, responsive dark-themed interface built with the Slint UI toolkit.
- **Local Storage**: Notes are stored in a local SQLite database, ensuring your data never leaves your machine.
- **Full CRUD Support**: Create, read, update, and delete notes with ease.

## Technical Stack

- **Language**: [Rust](https://www.rust-lang.org/)
- **UI Framework**: [Slint](https://slint.dev/)
- **Database**: [SQLite](https://sqlite.org/) (via [rusqlite](https://github.com/rusqlite/rusqlite))
- **Cryptography**: [RustCrypto](https://github.com/RustCrypto) crates (`argon2`, `chacha20poly1305`, `zeroize`)

## Getting Started

### Prerequisites

- [Rust](https://www.rust-lang.org/learn/get-started) (latest stable version)
- Build tools for your platform (C compiler for SQLite)

### Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/yourusername/secure-notes.git
   cd secure-notes
   ```

2. Build the project:
   ```bash
   cargo build --release
   ```

3. Run the application:
   ```bash
   cargo run --release
   ```

## Usage

1. **First Run**: You will be prompted to create a Master Password. **Do not forget this password**, as it is the only way to recover your notes.
2. **Unlock**: Enter your master password to access your vault.
3. **Manage Notes**: Use the sidebar to create new notes or select existing ones to edit or delete.
4. **Lock**: Use the "Lock Vault" button to secure your data when stepping away.

## Security Details

- **Key Derivation**: Your master password is never stored. Instead, it's used with a unique salt to derive a 256-bit key using Argon2id.
- **Verification**: A small encrypted verifier is stored in the database to confirm the correct password was entered without storing the password itself.
- **Encryption**: Each note is encrypted with XChaCha20-Poly1305 using a unique random nonce.
- **Memory Safety**: Sensitive data like passwords and keys are handled using the `zeroize` crate to ensure they are cleared from memory when no longer needed.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
