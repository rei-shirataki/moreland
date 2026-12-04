// SPDX-License-Identifier: Apache-2.0

package com.moreland.display

import android.media.MediaCodec
import android.media.MediaFormat
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.Build
import android.util.Log
import android.view.Surface
import android.os.Build as AndroidBuild
import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

/**
 * Accepts one host connection at a time on an abstract Unix socket, decodes the
 * H.264 stream, and renders to whatever surface is currently attached.
 *
 * The host reaches this socket via `adb forward tcp:27183 localabstract:<name>`,
 * so nothing here touches Android's TCP stack or `netd`. The daemon picks a
 * fresh name per session, and only adbd's own connections are accepted.
 *
 * **Exactly one instance may exist per process.** The socket name is a
 * process-wide resource: a second instance cannot bind it and will spin on
 * `Address already in use` while the first — possibly holding a stale surface —
 * keeps answering connections. So the surface is a *property* of this object,
 * swapped as the view's surface comes and goes, rather than a constructor
 * argument that would tie the stream's lifetime to the surface's.
 */
class VideoStream(private val socketName: String) {

    private companion object {
        const val TAG = "Moreland"
        const val INPUT_TIMEOUT_MS = 2000L
        const val SURFACE_WAIT_MS = 5000L
        const val MAX_QUEUED_MOVES = 256
        const val MAX_STAMPS = 256
        /** Decoder rebuilds allowed per window before the session is given up on. */
        const val MAX_DECODER_RECOVERIES = 3
        const val RECOVERY_WINDOW_MS = 30_000L
    }

    @Volatile private var running = false
    @Volatile private var surface: Surface? = null
    /** The live decoder, so its output surface can be swapped in place. */
    @Volatile private var codec: MediaCodec? = null
    @Volatile private var serverSocket: LocalServerSocket? = null
    @Volatile private var client: Closeable? = null
    /** Direct (Wi-Fi) control connection and its authenticated host fingerprint. */
    private val controlLock = Any()
    @Volatile private var control: Socket? = null
    @Volatile private var controlHost: ByteArray? = null
    /** Ensures USB and direct Wi-Fi cannot drive the decoder concurrently. */
    private val sessionLock = ReentrantLock()
    /** Size to report in the device info; set by the activity. */
    @Volatile var sizeProvider: () -> Pair<Int, Int> = { 1920 to 1200 }
    @Volatile private var thread: Thread? = null
    @Volatile private var ackThread: Thread? = null
    /** Set by the codec callback when the decoder died; the session loop rebuilds it. */
    @Volatile private var decoderFailed = false
    /** Monotonic counter so late callbacks from a released codec are ignored. */
    @Volatile private var codecGeneration: Long = 0

    private val freeInputs = LinkedBlockingQueue<Int>()
    /** Encoded device-to-host messages, written by one thread so they never interleave. */
    private val outgoing = LinkedBlockingQueue<ByteArray>()
    /** Clock readings for a frame on its way through the decoder. */
    private class Stamp(val receivedNs: Long, val queuedNs: Long) {
        @Volatile var readyNs = 0L
    }
    /** In-flight frames by presentation timestamp (microseconds). */
    private val stamps = ConcurrentHashMap<Long, Stamp>()
    /** When the previous frame reached the screen, for the interval between. */
    @Volatile private var lastRenderedNs = 0L
    /** Latest display size, resent at the start of every connection. */
    @Volatile private var displaySize: Pair<Int, Int>? = null

    /** Contacts the host believes are down, so they can be lifted if the view goes away. */
    private val activeTouches = BooleanArray(Protocol.MAX_TOUCH_SLOTS)

    /** Frame rate of the current stream, or 0 before one starts. */
    @Volatile private var streamFps = 0

    /** True only while a connection is being served; touches are dropped otherwise. */
    @Volatile var connected = false; private set

    @Volatile var framesDecoded: Long = 0; private set
    @Volatile var lastError: String? = null; private set

    /**
     * Attach or detach the render target. Safe to call at any time.
     *
     * Surfaces churn far more than you would expect — immersive-sticky mode
     * recreates them whenever the user touches the screen and the system bars
     * flash in and out. Tearing the session down for that meant a single tap on
     * the tablet killed the stream, so instead the decoder's output surface is
     * swapped in place with `setOutputSurface`, and the session survives.
     *
     * Detaching does **not** close the socket. Frames still arrive and are
     * decoded; they are simply discarded instead of rendered until a surface
     * comes back.
     */
    fun setSurface(surface: Surface?) {
        this.surface = surface
        if (surface != null) requestFrameRate(surface, streamFps)
        val codec = this.codec ?: return
        if (surface != null && surface.isValid) {
            runCatching { codec.setOutputSurface(surface) }
                .onFailure { Log.w(TAG, "setOutputSurface failed: ${it.message}") }
        }
    }

    /**
     * Tell the system this surface shows a fixed-rate source, so it can run the
     * panel at a matching refresh. A 60 fps stream on a 90 Hz panel holds
     * frames for an uneven one or two refreshes each, which looks like
     * micro-stutter; at 60 Hz every frame lasts exactly one refresh.
     */
    private fun requestFrameRate(surface: Surface, fps: Int) {
        if (fps <= 0 || !surface.isValid || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                surface.setFrameRate(
                    fps.toFloat(),
                    Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE,
                    Surface.CHANGE_FRAME_RATE_ALWAYS,
                )
            } else {
                surface.setFrameRate(fps.toFloat(), Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE)
            }
        }.onFailure { Log.w(TAG, "setFrameRate failed: ${it.message}") }
    }

    /**
     * Forward one contact to the host. Safe from any thread; never blocks.
     *
     * [x] and [y] are already normalised to `0..Protocol.TOUCH_EXTENT` across
     * the streamed image.
     */
    fun sendTouch(action: Int, slot: Int, x: Int, y: Int) {
        if (!connected || slot !in 0 until Protocol.MAX_TOUCH_SLOTS) return
        synchronized(activeTouches) {
            when (action) {
                Protocol.TOUCH_DOWN -> activeTouches[slot] = true
                Protocol.TOUCH_UP -> {
                    if (!activeTouches[slot]) return
                    activeTouches[slot] = false
                }
                else -> if (!activeTouches[slot]) return
            }
        }
        // A move is superseded by the next one. Shed them rather than let a
        // stalled socket build a backlog that then plays back as lag.
        if (action == Protocol.TOUCH_MOVE && outgoing.size > MAX_QUEUED_MOVES) return
        outgoing.offer(Protocol.encodeTouch(action, slot, x, y))
    }

    /** Lift every contact the host still thinks is down. */
    fun releaseTouches() {
        synchronized(activeTouches) {
            for (slot in activeTouches.indices) {
                if (activeTouches[slot]) {
                    activeTouches[slot] = false
                    outgoing.offer(Protocol.encodeTouch(Protocol.TOUCH_UP, slot, 0, 0))
                }
            }
        }
    }

    /**
     * `ro.board.platform`, which is what the host tunes by (`hi6250`); it is not
     * `Build.BOARD`. Empty when it cannot be read.
     */
    private fun boardPlatform(): String = runCatching {
        val process = ProcessBuilder("getprop", "ro.board.platform").start()
        process.inputStream.bufferedReader().use { it.readText().trim() }
    }.getOrDefault(AndroidBuild.BOARD)

    /** Take the host's control connection and tell it about this tablet. */
    fun attachControl(socket: Socket, host: ByteArray) {
        val (width, height) = displaySize ?: sizeProvider()
        socket.getOutputStream().apply {
            write(Protocol.encodeInfo(width, height, boardPlatform()))
            flush()
        }
        val previous = synchronized(controlLock) {
            val prev = control
            control = socket
            controlHost = host.copyOf()
            prev
        }
        runCatching { previous?.close() }
    }

    /** Serve one direct session: frames in on [video], acks and touches out on the control socket. */
    fun runDirect(video: Socket, host: ByteArray) {
        val activeControl = synchronized(controlLock) {
            val current = control ?: throw IOException("no control connection")
            val expectedHost = controlHost
            if (expectedHost == null || !MessageDigest.isEqual(expectedHost, host)) {
                throw IOException("video connection host does not match control connection")
            }
            current
        }
        if (!sessionLock.tryLock()) {
            throw IOException("another session is already active")
        }
        client = video
        try {
            session(video.getInputStream(), activeControl.getOutputStream())
        } finally {
            client = null
            runCatching { activeControl.close() }
            synchronized(controlLock) {
                if (this.control === activeControl) {
                    this.control = null
                    this.controlHost = null
                }
            }
            sessionLock.unlock()
        }
    }

    /**
     * Tell the host the display is now this size, so it can resize the virtual
     * output to match. Safe to call at any time; the latest size is also sent
     * when a host connects.
     */
    fun reportDisplaySize(width: Int, height: Int) {
        displaySize = width to height
        if (client != null) outgoing.offer(Protocol.encodeOrientation(width, height))
    }

    fun start() {
        if (running) return
        running = true
        thread = Thread(::acceptLoop, "moreland-stream").apply { start() }
    }

    fun stop() {
        running = false
        val server = serverSocket
        val activeClient = client
        val activeControl = synchronized(controlLock) {
            val prev = control
            control = null
            controlHost = null
            prev
        }
        val streamThread = thread
        val writerThread = ackThread
        thread = null
        ackThread = null
        runCatching { activeClient?.close() }
        runCatching { activeControl?.close() }
        streamThread?.interrupt()
        writerThread?.interrupt()
        // Closing a LocalServerSocket does not reliably wake a thread parked
        // in accept(), and a thread left there keeps the socket name bound,
        // so a later instance in this process could never listen. Perform the
        // throwaway wake-up connect off the UI thread before closing the server.
        Thread({
            runCatching { LocalSocket().use { it.connect(LocalSocketAddress(socketName)) } }
            runCatching { server?.close() }
        }, "moreland-stop").start()
    }

    private fun acceptLoop() {
        while (running) {
            try {
                LocalServerSocket(socketName).use { server ->
                    serverSocket = server
                    Log.i(TAG, "listening on localabstract:$socketName")
                    while (running) {
                        val socket = server.accept()
                        val uid = runCatching { socket.peerCredentials.uid }.getOrDefault(-1)
                        if (!Protocol.isTrustedPeer(uid)) {
                            Log.w(TAG, "refusing connection from uid $uid; only adb may connect")
                            runCatching { socket.close() }
                            continue
                        }
                        Log.i(TAG, "host connected")
                        if (!sessionLock.tryLock()) {
                            Log.w(TAG, "refusing adb connection: another session is already active")
                            runCatching { socket.close() }
                            continue
                        }
                        client = socket
                        try {
                            runCatching { session(socket.inputStream, socket.outputStream) }
                                .onFailure {
                                    lastError = it.message ?: it.javaClass.simpleName
                                    Log.w(TAG, "session ended: $it", it)
                                }
                        } finally {
                            runCatching { socket.close() }
                            client = null
                            sessionLock.unlock()
                        }
                    }
                }
            } catch (e: Exception) {
                if (!running) return
                lastError = e.message
                Log.w(TAG, "accept loop error: ${e.message}")
                runCatching { Thread.sleep(500) }
            } finally {
                serverSocket = null
            }
        }
        Log.i(TAG, "accept loop exited")
    }

    /** Wait briefly for a usable surface; the host may connect before the view is ready. */
    private fun awaitSurface(): Surface {
        val deadline = System.currentTimeMillis() + SURFACE_WAIT_MS
        while (System.currentTimeMillis() < deadline) {
            val current = surface
            if (current != null && current.isValid) return current
            Thread.sleep(50)
        }
        throw IOException(
            "no valid surface after ${SURFACE_WAIT_MS}ms — " +
                "is the screen on and this app in the foreground?"
        )
    }

    private fun session(socketInput: InputStream, output: OutputStream) {
        val input = DataInputStream(socketInput.buffered(256 * 1024))

        val header = Protocol.readStreamHeader(input)
        Log.i(TAG, "stream ${header.width}x${header.height}@${header.framerate} ${header.mime}")

        val target = awaitSurface()
        streamFps = header.framerate
        requestFrameRate(target, streamFps)
        freeInputs.clear()
        outgoing.clear()
        stamps.clear()
        lastRenderedNs = 0L
        // A new connection means a new injector on the host, with nothing down.
        synchronized(activeTouches) { activeTouches.fill(false) }

        var codec = configureCodec(header, target)
        this.codec = codec
        displaySize?.let { (w, h) -> outgoing.offer(Protocol.encodeOrientation(w, h)) }
        startAckWriter(output)
        connected = true

        var streamHeader = header
        var awaitKeyframe = false
        val recoveries = ArrayDeque<Long>()
        decoderFailed = false
        try {
            var scratch = ByteArray(256 * 1024)
            while (running) {
                val frame = when (val next = Protocol.readMessage(input)) {
                    is Protocol.Message.Frame -> next.header
                    is Protocol.Message.Header -> {
                        // The host resized the picture; the next frame it
                        // sends is a keyframe from a new encoder.
                        val h = next.header
                        Log.i(TAG, "stream ${h.width}x${h.height}@${h.framerate} ${h.mime}")
                        codecGeneration++
                        this.codec = null
                        runCatching { codec.stop() }
                        runCatching { codec.release() }
                        freeInputs.clear()
                        stamps.clear()
                        lastRenderedNs = 0L
                        streamHeader = h
                        streamFps = h.framerate
                        decoderFailed = false
                        awaitKeyframe = false
                        val nextSurface = awaitSurface()
                        requestFrameRate(nextSurface, streamFps)
                        codec = configureCodec(h, nextSurface)
                        this.codec = codec
                        continue
                    }
                }
                if (frame.length > scratch.size) {
                    scratch = ByteArray(frame.length)
                }
                Protocol.readFully(input, scratch, frame.length)
                val receivedNs = System.nanoTime()

                if (decoderFailed) {
                    // The decoder died (some hardware decoders assert on a bad
                    // access unit). Rebuild it in place rather than dropping the
                    // connection, which costs seconds of host-side setup. Give
                    // up if it keeps dying, so a broken decoder cannot spin.
                    decoderFailed = false
                    val now = System.currentTimeMillis()
                    while (recoveries.isNotEmpty() && now - recoveries.first() > RECOVERY_WINDOW_MS) {
                        recoveries.removeFirst()
                    }
                    if (recoveries.size >= MAX_DECODER_RECOVERIES) {
                        throw IOException("decoder failed $MAX_DECODER_RECOVERIES times in ${RECOVERY_WINDOW_MS / 1000}s")
                    }
                    recoveries.addLast(now)
                    Log.w(TAG, "rebuilding decoder after error")
                    codecGeneration++
                    this.codec = null
                    runCatching { codec.stop() }
                    runCatching { codec.release() }
                    freeInputs.clear()
                    stamps.clear()
                    lastRenderedNs = 0L
                    codec = configureCodec(streamHeader, awaitSurface())
                    this.codec = codec
                    // Nothing before the next keyframe can be decoded.
                    awaitKeyframe = true
                    outgoing.offer(Protocol.encodeKeyframeRequest())
                }
                if (awaitKeyframe) {
                    if (!frame.keyframe) continue
                    awaitKeyframe = false
                }

                val index = freeInputs.poll(INPUT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                if (index == null) {
                    Log.w(TAG, "decoder starved of input buffers; dropping frame")
                    continue
                }
                val inputBuffer = codec.getInputBuffer(index) ?: continue
                if (frame.length > inputBuffer.capacity()) {
                    Log.w(
                        TAG,
                        "frame of ${frame.length} bytes exceeds decoder input buffer " +
                            "(${inputBuffer.capacity()}); dropping and requesting keyframe"
                    )
                    freeInputs.offer(index)
                    awaitKeyframe = true
                    outgoing.offer(Protocol.encodeKeyframeRequest())
                    continue
                }
                inputBuffer.clear()
                inputBuffer.put(scratch, 0, frame.length)

                val flags = if (frame.keyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                // MediaCodec timestamps are microseconds; the wire uses nanoseconds.
                val ptsUs = frame.ptsNs / 1000
                if (stamps.size > MAX_STAMPS) stamps.clear()
                stamps[ptsUs] = Stamp(receivedNs, System.nanoTime())
                codec.queueInputBuffer(index, 0, frame.length, ptsUs, flags)
            }
        } finally {
            connected = false
            codecGeneration++
            this.codec = null
            runCatching { codec.stop() }
            runCatching { codec.release() }
            val writer = ackThread
            ackThread = null
            writer?.interrupt()
            runCatching { output.close() }
            runCatching { writer?.join(1000) }
        }
    }

    /**
     * Low-latency hints, most to least aggressive. Some decoders reject a
     * format outright (`Error 0xfffffc0e`, ERROR_UNSUPPORTED) when a hint they
     * do not implement is present, and some (e.g. Exynos at 2560x1600@90)
     * refuse to start with `KEY_OPERATING_RATE`, so each attempt drops one and
     * the first that starts wins. A stream with no hints is slower but still
     * correct.
     */
    private enum class Hints {
        LOW_LATENCY_AND_VENDOR,
        REALTIME_WITH_OPERATING_RATE,
        REALTIME_ONLY,
        NONE,
    }

    private fun configureCodec(header: Protocol.StreamHeader, target: Surface): MediaCodec {
        var failure: Exception? = null
        for (hints in Hints.entries) {
            try {
                return configureCodec(header, target, hints)
            } catch (e: Exception) {
                Log.w(TAG, "decoder config with $hints failed: $e")
                failure = e
            }
        }
        throw failure ?: IOException("no decoder configuration succeeded")
    }

    private fun configureCodec(
        header: Protocol.StreamHeader,
        target: Surface,
        hints: Hints,
    ): MediaCodec {
        val format = MediaFormat.createVideoFormat(header.mime, header.width, header.height)

        if (hints == Hints.LOW_LATENCY_AND_VENDOR && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            format.setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
        }
        if (hints != Hints.NONE) {
            // Realtime priority lets decoders without a low-latency mode (e.g.
            // OMX.IMG.MSVDX, which rejects KEY_LOW_LATENCY) stop scheduling for
            // throughput over latency.
            format.setInteger(MediaFormat.KEY_PRIORITY, 0)
        }
        if (hints == Hints.LOW_LATENCY_AND_VENDOR || hints == Hints.REALTIME_WITH_OPERATING_RATE) {
            format.setInteger(MediaFormat.KEY_OPERATING_RATE, header.framerate)
        }
        // Vendor low-latency extensions for Qualcomm and Samsung Exynos decoders
        // that do not honour or declare standard KEY_LOW_LATENCY.
        if (hints == Hints.LOW_LATENCY_AND_VENDOR) {
            runCatching { format.setInteger("vendor.qti-ext-dec-low-latency.enable", 1) }
            runCatching { format.setInteger("vendor.rtc-ext-dec-low-latency.enable", 1) }
        }

        val generation = ++codecGeneration
        val codec = MediaCodec.createDecoderByType(header.mime)
        try {
            codec.setCallback(object : MediaCodec.Callback() {
                override fun onInputBufferAvailable(codec: MediaCodec, index: Int) {
                    if (codecGeneration != generation) return
                    freeInputs.offer(index)
                }

                override fun onOutputBufferAvailable(
                    codec: MediaCodec,
                    index: Int,
                    info: MediaCodec.BufferInfo,
                ) {
                    if (codecGeneration != generation) return
                    // Render only while a surface is attached; otherwise release
                    // without rendering so the buffer is recycled rather than the
                    // session failing. Render first, account after; the
                    // acknowledgement is queued so this callback never blocks.
                    val readyNs = System.nanoTime()
                    stamps[info.presentationTimeUs]?.readyNs = readyNs
                    val render = surface?.isValid == true
                    // Pass a render time (now) instead of a bare flag so the
                    // frame is queued for the next vsync explicitly rather than
                    // at whatever point the release happens to land.
                    runCatching {
                        if (render) {
                            codec.releaseOutputBuffer(index, readyNs)
                        } else {
                            codec.releaseOutputBuffer(index, false)
                        }
                    }.onSuccess {
                        if (render) {
                            framesDecoded++
                            outgoing.offer(Protocol.encodeAck(info.presentationTimeUs * 1000))
                        }
                    }
                }

                override fun onError(codec: MediaCodec, e: MediaCodec.CodecException) {
                    if (codecGeneration != generation) return
                    lastError = e.message
                    // A transient error (typically a resource briefly unavailable)
                    // clears on its own; decoding carries on, as it did before.
                    if (e.isTransient) {
                        Log.w(TAG, "transient codec error: ${e.message}", e)
                        return
                    }
                    Log.e(TAG, "codec error: ${e.message}", e)
                    // Anything else needs the codec rebuilt. Flag it for the
                    // session loop, which owns the codec and does so on the
                    // next frame without dropping the connection.
                    decoderFailed = true
                }

                override fun onOutputFormatChanged(codec: MediaCodec, format: MediaFormat) {
                    Log.i(TAG, "output format: $format")
                }
            })

            // Fires when the frame actually reaches the panel, with the clock
            // reading from that moment. This is the only honest "displayed"
            // time: releasing the buffer merely schedules it for the next vsync.
            codec.setOnFrameRenderedListener({ _, ptsUs, renderedNs ->
                if (codecGeneration != generation) return@setOnFrameRenderedListener
                // `renderedNs` is when the frame reached the screen, on the
                // System.nanoTime() clock the stamps use.
                val stamp = stamps.remove(ptsUs) ?: return@setOnFrameRenderedListener
                val previous = lastRenderedNs
                lastRenderedNs = renderedNs
                outgoing.offer(
                    Protocol.encodeTiming(
                        ptsUs = ptsUs,
                        queueWaitUs = ((stamp.queuedNs - stamp.receivedNs) / 1000).coerceAtLeast(0),
                        decodeUs = ((stamp.readyNs - stamp.queuedNs) / 1000).coerceAtLeast(0),
                        displayWaitUs = ((renderedNs - stamp.readyNs) / 1000).coerceAtLeast(0),
                        renderIntervalUs = if (previous == 0L) 0 else ((renderedNs - previous) / 1000).coerceAtLeast(0),
                    )
                )
            }, null)

            codec.configure(format, target, null, 0)
            codec.start()
        } catch (e: Exception) {
            runCatching { codec.release() }
            throw e
        }
        Log.i(TAG, "decoder started: ${codec.name} ($hints)")
        return codec
    }

    /**
     * Sends acknowledgements and touches on a dedicated thread so a slow or
     * blocked write can never stall a decoder callback or the UI thread.
     */
    private fun startAckWriter(output: OutputStream) {
        ackThread = Thread({
            try {
                while (running && !Thread.currentThread().isInterrupted) {
                    val message = outgoing.poll(500, TimeUnit.MILLISECONDS) ?: continue
                    output.write(message)
                    output.flush()
                }
            } catch (e: Exception) {
                Log.w(TAG, "ack writer stopped: ${e.message}")
            }
        }, "moreland-ack").apply { start() }
    }
}
