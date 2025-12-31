module sodium;

import core.stdc.stdint;
import core.stdc.string;
import core.stdc.stdlib;

/// libsodium requires this to be called once
extern(C) int sodium_init();

/// Secure random bytes
extern(C) void randombytes_buf(void* buf, size_t size);

/// ---- Argon2id (password hashing / KDF) ----

enum crypto_pwhash_ALG_DEFAULT = 2; // Argon2id

extern(C)
int crypto_pwhash(
    void* out_buf,
    ulong outlen,
    const(char)* passwd,
    ulong passwdlen,
    const(ubyte)* salt,
    ulong opslimit,
    size_t memlimit,
    int alg
);

enum crypto_pwhash_SALTBYTES = 16;
enum crypto_pwhash_OPSLIMIT_INTERACTIVE = 2;
enum crypto_pwhash_MEMLIMIT_INTERACTIVE = 64 * 1024 * 1024;

/// ---- ChaCha20-Poly1305 (AEAD) ----

enum crypto_aead_chacha20poly1305_ietf_KEYBYTES = 32;
enum crypto_aead_chacha20poly1305_ietf_NPUBBYTES = 12;
enum crypto_aead_chacha20poly1305_ietf_ABYTES = 16;

extern(C)
int crypto_aead_chacha20poly1305_ietf_encrypt(
    ubyte* c,
    ulong* clen,
    const ubyte* m,
    ulong mlen,
    const ubyte* ad,
    ulong adlen,
    const ubyte* nsec,
    const ubyte* npub,
    const ubyte* k
);

extern(C)
int crypto_aead_chacha20poly1305_ietf_decrypt(
    ubyte* m,
    ulong* mlen,
    ubyte* nsec,
    const ubyte* c,
    ulong clen,
    const ubyte* ad,
    ulong adlen,
    const ubyte* npub,
    const ubyte* k
);
