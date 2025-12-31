# Pkey

PKey is a tiny local-first (and local-only) password manager. Please don't actually use this to store passwords. It was built for fun, not for enterprise grade security. You assume all risk by using this. For the love of god, please don't store anything sensitive in here. With that out of the way: Vaults are stored locally on your machine, encrypted with libsodium. There is no cloud sync, no remote storage, nothing fancy. Just you and your passwords. Vaults are encrypted using a master password that you provide when creating a vault. 

## Building

Pkey is built in D using the DMD compiler. To build, simply run:

```bash
dub build
```

However, we do have a hard dependency on libsodium. You will need to have that installed on your system for this to work. On Arch, you can install it with:

```bash
sudo pacman -S libsodium
```

## Running
To run PKey, simply execute the following command:

```bash
dub run
```

## Architecture
PKey is built using the D programming language and leverages the DUB package manager for dependency management. The core functionality is implemented in the `source` directory, with modules for handling records, encryption, and user interface.
The application uses the `sodium` library for cryptographic operations, ensuring that password data is securely encrypted and decrypted as needed.