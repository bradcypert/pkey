module crypto;

import sodium;
import std.string;
import std.exception;

enum KEY_SIZE = crypto_aead_chacha20poly1305_ietf_KEYBYTES;

ubyte[] deriveKey(string password, const(ubyte)[] salt)
{
    enforce(salt.length == crypto_pwhash_SALTBYTES);

    ubyte[] key = new ubyte[KEY_SIZE];

    auto rc = crypto_pwhash(
        key.ptr,
        key.length,
        password.ptr,
        password.length,
        salt.ptr,
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE,
        crypto_pwhash_ALG_DEFAULT
    );

    enforce(rc == 0, "Key derivation failed");
    return key;
}

ubyte[] encrypt(
    const(ubyte)[] plaintext,
    const(ubyte)[] key,
    out ubyte[] nonce
)
{
    nonce = new ubyte[crypto_aead_chacha20poly1305_ietf_NPUBBYTES];
    randombytes_buf(nonce.ptr, nonce.length);

    ubyte[] ciphertext =
        new ubyte[plaintext.length + crypto_aead_chacha20poly1305_ietf_ABYTES];

    ulong clen;

    auto rc = crypto_aead_chacha20poly1305_ietf_encrypt(
        ciphertext.ptr,
        &clen,
        plaintext.ptr,
        plaintext.length,
        null,
        0,
        null,
        nonce.ptr,
        key.ptr
    );

    enforce(rc == 0);
    return ciphertext[0 .. clen];
}

ubyte[] decrypt(
    const(ubyte)[] ciphertext,
    const(ubyte)[] key,
    const(ubyte)[] nonce
)
{
    ubyte[] plaintext = new ubyte[ciphertext.length];
    ulong mlen;

    auto rc = crypto_aead_chacha20poly1305_ietf_decrypt(
        plaintext.ptr,
        &mlen,
        null,
        ciphertext.ptr,
        ciphertext.length,
        null,
        0,
        nonce.ptr,
        key.ptr
    );

    enforce(rc == 0, "Decryption failed (wrong password or corrupted vault)");
    return plaintext[0 .. mlen];
}
