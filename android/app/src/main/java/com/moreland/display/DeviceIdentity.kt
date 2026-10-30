// SPDX-License-Identifier: Apache-2.0

package com.moreland.display

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import javax.security.auth.x500.X500Principal

/**
 * This tablet's long-lived certificate. The key never leaves the Android
 * keystore; the keystore also issues the self-signed certificate for it.
 */
object DeviceIdentity {
    private const val ALIAS = "moreland-device-v2"

    /** First key, which could not sign for TLS (no DIGEST_NONE); replaced, not reused. */
    private const val OLD_ALIAS = "moreland-device"
    private const val PROVIDER = "AndroidKeyStore"

    /** Far enough away that expiry never matters; the host pins by fingerprint. */
    private const val NOT_AFTER_MS = 4_102_444_800_000L // 2100-01-01

    fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun certificate(): Certificate {
        val store = keyStore()
        store.getCertificate(ALIAS)?.let { return it }
        if (store.containsAlias(OLD_ALIAS)) store.deleteEntry(OLD_ALIAS)
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            // TLS hands the keystore an already-computed digest, which is
            // signed as DIGEST_NONE; without it every handshake fails.
            .setDigests(
                KeyProperties.DIGEST_NONE,
                KeyProperties.DIGEST_SHA256,
                KeyProperties.DIGEST_SHA384,
            )
            .setCertificateSubject(X500Principal("CN=moreland-device"))
            .setCertificateNotBefore(Date(0))
            .setCertificateNotAfter(Date(NOT_AFTER_MS))
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
            .apply { initialize(spec) }
            .generateKeyPair()
        return store.getCertificate(ALIAS)
    }

    fun fingerprint(cert: Certificate = certificate()): ByteArray = sha256(cert.encoded)

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
}
