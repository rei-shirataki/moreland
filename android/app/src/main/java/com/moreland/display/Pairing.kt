// SPDX-License-Identifier: Apache-2.0

package com.moreland.display

import android.content.Context
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pairing with a host. Mirrors `crates/transport/src/pairing.rs`: both sides
 * MAC the two certificate fingerprints under a key stretched from the code on
 * this screen, so a machine in the middle — which shows each side a different
 * certificate — cannot make the proofs agree.
 */
object Pairing {
    const val PROOF_LEN = 32
    private const val CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    private const val CODE_LEN = 12
    private const val KDF_ROUNDS = 100_000
    private val KDF_SALT = "moreland-pairing-v1".toByteArray()
    val HOST_LABEL = "moreland-pair-host".toByteArray()
    val DEVICE_LABEL = "moreland-pair-device".toByteArray()

    /** A fresh one-time code, e.g. `K7QD-M2XF-9WHP`. */
    fun newCode(): String {
        val random = SecureRandom()
        return (0 until CODE_LEN).map { CODE_ALPHABET[random.nextInt(CODE_ALPHABET.length)] }
            .joinToString("")
    }

    fun display(code: String): String = code.chunked(4).joinToString("-")

    private fun key(code: String): ByteArray {
        val spec = PBEKeySpec(code.toCharArray(), KDF_SALT, KDF_ROUNDS, 256)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }

    fun proof(code: String, label: ByteArray, host: ByteArray, device: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key(code), "HmacSHA256"))
        mac.update(label)
        mac.update(host)
        mac.update(device)
        return mac.doFinal()
    }

    fun verify(
        code: String,
        label: ByteArray,
        host: ByteArray,
        device: ByteArray,
        received: ByteArray,
    ): Boolean = MessageDigest.isEqual(proof(code, label, host, device), received)
}

/** Fingerprints of the hosts this tablet has been paired with. */
class PairedHosts(context: Context) {
    private val prefs = context.getSharedPreferences("paired_hosts", Context.MODE_PRIVATE)

    @Synchronized
    fun contains(fingerprint: ByteArray): Boolean =
        DeviceIdentity.hex(fingerprint) in prefs.getStringSet(KEY, emptySet())!!

    @Synchronized
    fun isEmpty(): Boolean = prefs.getStringSet(KEY, emptySet())!!.isEmpty()

    @Synchronized
    fun add(fingerprint: ByteArray) {
        val all = prefs.getStringSet(KEY, emptySet())!!.toMutableSet()
        all.add(DeviceIdentity.hex(fingerprint))
        prefs.edit().putStringSet(KEY, all).apply()
    }

    private companion object {
        const val KEY = "fingerprints"
    }
}
