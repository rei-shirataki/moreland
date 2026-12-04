// SPDX-License-Identifier: Apache-2.0

package com.moreland.display

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.util.Log
import java.io.DataInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.Semaphore
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * Accepts the host over Wi-Fi: TLS with a certificate on each side, no adb.
 *
 * A host is accepted only if its certificate was paired. The one exception is
 * the pairing exchange itself, open only while a code is on screen, and that
 * proves knowledge of the code before anything is trusted.
 */
class DirectServer(
    context: Context,
    private val stream: VideoStream,
    private val onStateChanged: () -> Unit,
) {
    private companion object {
        const val TAG = "Moreland"
        const val HANDSHAKE_TIMEOUT_MS = 10_000
        const val MAX_CONCURRENT_CONNECTIONS = 4
    }

    private val appContext = context.applicationContext
    private val hosts = PairedHosts(appContext)
    private val nsd = appContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val connectionSlots = Semaphore(MAX_CONCURRENT_CONNECTIONS)
    private val pairLock = Any()
    private val advertiseLock = Any()

    @Volatile private var running = false
    @Volatile private var server: ServerSocket? = null
    @Volatile private var registration: NsdManager.RegistrationListener? = null

    /** The code being shown, or null when not pairing. */
    @Volatile var pairingCode: String? = null
        private set

    /** Pair with the next host that proves it knows the code. */
    fun startPairing() {
        pairingCode = Pairing.newCode()
        advertise()
        onStateChanged()
    }

    private fun stopPairing() {
        pairingCode = null
        advertise()
        onStateChanged()
    }

    fun start() {
        if (running) return
        running = true
        if (hosts.isEmpty()) pairingCode = Pairing.newCode()
        Thread(::acceptLoop, "moreland-direct").start()
    }

    fun stop() {
        running = false
        runCatching { server?.close() }
        synchronized(advertiseLock) {
            registration?.let { runCatching { nsd.unregisterService(it) } }
            registration = null
        }
    }

    /** Whether any host is paired, for the idle screen. */
    fun hasPairedHost(): Boolean = !hosts.isEmpty()

    private fun sslContext(): SSLContext {
        DeviceIdentity.certificate()
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            .apply { init(DeviceIdentity.keyStore(), null) }
        val trust = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
                // Unknown certificates get through the handshake only while
                // pairing; `handle` then refuses everything but the pairing role.
                val known = hosts.contains(DeviceIdentity.sha256(chain[0].encoded))
                if (!known && pairingCode == null) {
                    throw CertificateException("host is not paired")
                }
            }

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) =
                throw CertificateException("this side is the server")

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, arrayOf(trust), null) }
    }

    private fun acceptLoop() {
        while (running) {
            var listener: SSLServerSocket? = null
            try {
                // Create unbound so SO_REUSEADDR takes effect before bind().
                listener = sslContext().serverSocketFactory
                    .createServerSocket() as SSLServerSocket
                listener.reuseAddress = true
                listener.needClientAuth = true
                listener.enabledProtocols = arrayOf("TLSv1.3")
                listener.bind(InetSocketAddress(Protocol.DIRECT_PORT))
                server = listener
                Log.i(TAG, "direct: listening on ${Protocol.DIRECT_PORT}")
                // Advertise only after the socket is bound so the host never
                // races mDNS against bind() and enters a retry backoff.
                advertise()
                while (running) {
                    val socket = listener.accept() as SSLSocket
                    if (!connectionSlots.tryAcquire()) {
                        Log.w(TAG, "direct: too many concurrent connections; rejecting")
                        runCatching { socket.close() }
                        continue
                    }
                    Thread({
                        try {
                            handle(socket)
                        } finally {
                            connectionSlots.release()
                        }
                    }, "moreland-direct-conn").start()
                }
            } catch (e: Exception) {
                if (!running) return
                Log.w(TAG, "direct: accept loop error: ${e.message}")
                runCatching { Thread.sleep(1000) }
            } finally {
                runCatching { listener?.close() }
                if (server === listener) server = null
            }
        }
    }

    private fun handle(socket: SSLSocket) {
        var keepOpen = false
        try {
            socket.tcpNoDelay = true
            socket.soTimeout = HANDSHAKE_TIMEOUT_MS
            socket.startHandshake()
            val host = socket.session.peerCertificates[0].encoded.let(DeviceIdentity::sha256)
            val input = socket.inputStream
            val role = input.read()
            val paired = hosts.contains(host)
            when {
                role == Protocol.ROLE_PAIRING -> pair(socket, host)
                !paired -> Log.w(TAG, "direct: refusing an unpaired host")
                role == Protocol.ROLE_CONTROL -> {
                    socket.soTimeout = 0
                    stream.attachControl(socket, host)
                    keepOpen = true
                }
                role == Protocol.ROLE_VIDEO -> {
                    socket.soTimeout = 0
                    // Blocks for the whole session; the socket is closed when it ends.
                    stream.runDirect(socket, host)
                }
                else -> Log.w(TAG, "direct: unknown role $role")
            }
        } catch (e: Exception) {
            Log.w(TAG, "direct: connection ended: ${e.message}")
        } finally {
            if (!keepOpen) runCatching { socket.close() }
        }
    }

    private fun pair(socket: SSLSocket, host: ByteArray) {
        val received = ByteArray(Pairing.PROOF_LEN)
        DataInputStream(socket.inputStream).readFully(received)

        synchronized(pairLock) {
            val code = pairingCode ?: throw IOException("not pairing")
            val device = DeviceIdentity.fingerprint()

            // One attempt per code: a wrong guess burns it.
            if (!Pairing.verify(code, Pairing.HOST_LABEL, host, device, received)) {
                Log.w(TAG, "direct: wrong pairing code; issuing a new one")
                startPairing()
                return
            }
            hosts.add(host)
            socket.outputStream.write(Pairing.proof(code, Pairing.DEVICE_LABEL, host, device))
            socket.outputStream.flush()
            Log.i(TAG, "direct: paired with a new host")
            stopPairing()
        }
    }

    /** (Re)publish this tablet over mDNS, with or without the pairing flag. */
    private fun advertise() {
        synchronized(advertiseLock) {
            if (!running) return
            registration?.let { runCatching { nsd.unregisterService(it) } }
            val info = NsdServiceInfo().apply {
                serviceName = Build.MODEL.replace(Regex("[^A-Za-z0-9 _-]"), "")
                serviceType = Protocol.MDNS_SERVICE
                port = Protocol.DIRECT_PORT
                setAttribute("fp", DeviceIdentity.hex(DeviceIdentity.fingerprint()))
                if (pairingCode != null) setAttribute("pairing", "1")
            }
            val listener = object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(info: NsdServiceInfo) {
                    Log.i(TAG, "direct: advertising as ${info.serviceName}")
                }

                override fun onRegistrationFailed(info: NsdServiceInfo, error: Int) {
                    Log.w(TAG, "direct: mDNS registration failed ($error)")
                }

                override fun onServiceUnregistered(info: NsdServiceInfo) {}
                override fun onUnregistrationFailed(info: NsdServiceInfo, error: Int) {}
            }
            registration = listener
            runCatching { nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener) }
                .onFailure { Log.w(TAG, "direct: mDNS registration failed: ${it.message}") }
        }
    }
}
