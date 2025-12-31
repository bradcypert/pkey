module vault;

import std.file;
import std.exception;
import std.string;
import std.array;
import core.stdc.string : memcpy;

import record;
import sodium;

struct VaultHeader
{
    ubyte[16] salt;
    ubyte[12] nonce;
}

struct Vault
{
    string filename;
    ubyte[32] key;
    PasswordRecord[] records;
    VaultHeader header;
}

/// -------------------
/// Vault creation
/// -------------------

Vault createVault(string name, string password)
{
    VaultHeader header;
    randombytes_buf(header.salt.ptr, header.salt.length);
    randombytes_buf(header.nonce.ptr, header.nonce.length);

    ubyte[32] key;
    enforce(
        crypto_pwhash(
            key.ptr,
            key.length,
            password.ptr,
            password.length,
            header.salt.ptr,
            crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE,
            crypto_pwhash_ALG_DEFAULT
        ) == 0,
        "Key derivation failed"
    );

    auto emptyData = serializeRecords([]);
    auto encrypted = encrypt(emptyData, key, header.nonce);

    // copy header into byte buffer
    ubyte[] headerBytes;
    headerBytes.length = VaultHeader.sizeof;
    memcpy(headerBytes.ptr, &header, VaultHeader.sizeof);

    write(name ~ ".pkvault", headerBytes ~ encrypted);

    return Vault(name ~ ".pkvault", key, [], header);
}

/// -------------------
/// Open existing vault
/// -------------------

Vault openVault(string name, string password)
{
    auto data = cast(ubyte[])read(name ~ ".pkvault");
    enforce(data.length > VaultHeader.sizeof, "Invalid vault file");

    // read header and ciphertext
    auto header = *cast(VaultHeader*)data.ptr;
    auto ciphertext = data[VaultHeader.sizeof .. $];

    ubyte[32] key;
    enforce(
        crypto_pwhash(
            key.ptr,
            key.length,
            password.ptr,
            password.length,
            header.salt.ptr,
            crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE,
            crypto_pwhash_ALG_DEFAULT
        ) == 0,
        "Key derivation failed"
    );

    auto plaintext = decrypt(ciphertext, key, header.nonce);
    auto records = deserializeRecords(cast(string)plaintext);

    return Vault(name ~ ".pkvault", key, records, header);
}

/// -------------------
/// Save vault
/// -------------------

void saveVault(ref Vault v)
{
    // generate new nonce for AEAD
    randombytes_buf(v.header.nonce.ptr, v.header.nonce.length);

    auto plaintext = serializeRecords(v.records);
    auto encrypted = encrypt(plaintext, v.key, v.header.nonce);

    ubyte[] headerBytes;
    headerBytes.length = VaultHeader.sizeof;
    memcpy(headerBytes.ptr, &v.header, VaultHeader.sizeof);

    write(v.filename, headerBytes ~ encrypted);
}

/// -------------------
/// Internal helpers
/// -------------------

ubyte[] encrypt(string plaintext, const(ubyte)[32] key, const(ubyte)[12] nonce)
{
    ubyte[] ciphertext;
    ciphertext.length = plaintext.length + crypto_aead_chacha20poly1305_ietf_ABYTES;

    ulong clen;
    enforce(
        crypto_aead_chacha20poly1305_ietf_encrypt(
            ciphertext.ptr,
            &clen,
            cast(const ubyte*)plaintext.ptr,
            plaintext.length,
            null,
            0,
            null,
            nonce.ptr,
            key.ptr
        ) == 0,
        "Encryption failed"
    );

    return ciphertext[0 .. clen];
}

ubyte[] decrypt(ubyte[] ciphertext, const(ubyte)[32] key, const(ubyte)[12] nonce)
{
    ubyte[] plaintext;
    plaintext.length = ciphertext.length;

    ulong plen;
    enforce(
        crypto_aead_chacha20poly1305_ietf_decrypt(
            plaintext.ptr,
            &plen,
            null,
            ciphertext.ptr,
            ciphertext.length,
            null,
            0,
            nonce.ptr,
            key.ptr
        ) == 0,
        "Invalid password or corrupted vault"
    );

    return plaintext[0 .. plen];
}
