package com.sp.secureauth.security;

import com.sp.secureauth.entity.AuthCode;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class TokenCipherTest {

    private static final String KEY = Base64.getEncoder()
            .encodeToString(
                    "0123456789abcdef0123456789abcdef".getBytes());

    private final TokenCipher cipher = new TokenCipher(KEY);

    @Test
    void encryptDecrypt_roundTrip() {
        String secret = "header.payload.signature";

        String encrypted = cipher.encrypt(secret);

        assertNotEquals(secret, encrypted);
        assertEquals(secret, cipher.decrypt(encrypted));
    }

    @Test
    void encrypt_producesDifferentCiphertexts() {
        String secret = "same-input";

        String first = cipher.encrypt(secret);
        String second = cipher.encrypt(secret);

        // random IV per encryption
        assertNotEquals(first, second);
        assertEquals(secret, cipher.decrypt(first));
        assertEquals(secret, cipher.decrypt(second));
    }

    @Test
    void decrypt_tamperedCiphertext_fails() {
        String encrypted = cipher.encrypt("secret");

        byte[] bytes = Base64.getDecoder().decode(encrypted);
        bytes[bytes.length - 1] ^= 0x01; // flip a tag bit
        String tampered = Base64.getEncoder().encodeToString(bytes);

        assertThrows(IllegalStateException.class,
                () -> cipher.decrypt(tampered));
    }

    @Test
    void wrongKey_cannotDecrypt() {
        TokenCipher other = new TokenCipher(Base64.getEncoder()
                .encodeToString(
                        "fedcba9876543210fedcba9876543210".getBytes()));

        String encrypted = cipher.encrypt("secret");

        assertThrows(IllegalStateException.class,
                () -> other.decrypt(encrypted));
    }

    @Test
    void invalidKeyLength_failsAtStartup() {
        String shortKey = Base64.getEncoder()
                .encodeToString("short".getBytes());

        assertThrows(IllegalStateException.class,
                () -> new TokenCipher(shortKey));
    }
}
