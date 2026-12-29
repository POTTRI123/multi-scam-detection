package com.example.multispamdetector

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

class ScamVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var running = false

    private val serviceScope =
        CoroutineScope(
            SupervisorJob() + Dispatchers.IO
        )

    companion object {

        private const val TAG = "ScamVpnService"

        private const val VPN_ADDRESS = "10.0.0.2"
        private const val VPN_DNS = "10.0.0.1"

        private const val UPSTREAM_DNS = "8.8.8.8"
        private const val DNS_PORT = 53
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int
    ): Int {

        if (!com.example.multispamdetector.automation.ScanScheduler.get(this).isEnabled(com.example.multispamdetector.automation.ScanModule.WEBSITE)) {
            stopSelf()
            return START_NOT_STICKY
        }

        Log.d(
            TAG,
            "Stage 2E VPN service starting"
        )

        if (!running) {
            startVpn()
        }

        return START_STICKY
    }

    private fun startVpn() {

        try {

            val builder =
                Builder()
                    .setSession(
                        "Multi Scam Detector"
                    )
                    .addAddress(
                        VPN_ADDRESS,
                        32
                    )
                    .addDnsServer(
                        VPN_DNS
                    )

            vpnInterface =
                builder.establish()

            if (vpnInterface == null) {

                Log.e(
                    TAG,
                    "VPN establish failed"
                )

                return
            }

            running = true

            Log.d(
                TAG,
                "VPN established successfully"
            )

            serviceScope.launch {
                processVpnTraffic()
            }

        } catch (e: Exception) {

            Log.e(
                TAG,
                "VPN start error: ${e.message}",
                e
            )
        }
    }

    private fun processVpnTraffic() {

        val vpn =
            vpnInterface ?: return

        try {

            val input =
                FileInputStream(
                    vpn.fileDescriptor
                )

            val output =
                FileOutputStream(
                    vpn.fileDescriptor
                )

            val buffer =
                ByteArray(32767)

            while (running) {

                val length =
                    input.read(buffer)

                if (length <= 0) {
                    continue
                }

                Log.d(
                    TAG,
                    "Packet received: $length bytes"
                )

                val packet =
                    buffer.copyOf(length)

                analyzePacket(
                    packet,
                    output
                )
            }

            input.close()
            output.close()

        } catch (e: Exception) {

            if (running) {

                Log.e(
                    TAG,
                    "VPN traffic error: ${e.message}",
                    e
                )
            }
        }
    }

    private fun analyzePacket(
        packet: ByteArray,
        vpnOutput: FileOutputStream
    ) {

        if (packet.isEmpty()) {
            return
        }

        val firstByte =
            packet[0].toInt() and 0xFF

        val version =
            (firstByte shr 4) and 0x0F

        Log.d(
            TAG,
            "Packet version=$version size=${packet.size}"
        )

        when (version) {

            4 -> {

                Log.d(
                    TAG,
                    "IPv4 packet detected"
                )

                analyzeIpv4(
                    packet,
                    vpnOutput
                )
            }

            6 -> {

                Log.d(
                    TAG,
                    "IPv6 packet detected"
                )

                analyzeIpv6(
                    packet
                )
            }

            else -> {

                Log.d(
                    TAG,
                    "Unknown IP version: $version"
                )
            }
        }
    }

    // =========================================================
    // IPv4
    // =========================================================

    private fun analyzeIpv4(
        packet: ByteArray,
        vpnOutput: FileOutputStream
    ) {

        if (packet.size < 20) {

            Log.d(
                TAG,
                "IPv4 packet too short"
            )

            return
        }

        val firstByte =
            packet[0].toInt() and 0xFF

        val ihl =
            (firstByte and 0x0F) * 4

        if (ihl < 20) {

            Log.d(
                TAG,
                "Invalid IPv4 header length"
            )

            return
        }

        if (packet.size < ihl + 8) {

            Log.d(
                TAG,
                "IPv4 packet too short for UDP"
            )

            return
        }

        val protocol =
            packet[9].toInt() and 0xFF

        Log.d(
            TAG,
            "IPv4 protocol=$protocol"
        )

        if (protocol != 17) {

            Log.d(
                TAG,
                "IPv4 packet is not UDP"
            )

            return
        }

        val sourcePort =
            readUnsignedShort(
                packet,
                ihl
            )

        val destinationPort =
            readUnsignedShort(
                packet,
                ihl + 2
            )

        Log.d(
            TAG,
            "IPv4 UDP sourcePort=$sourcePort destinationPort=$destinationPort"
        )

        if (destinationPort != DNS_PORT) {

            Log.d(
                TAG,
                "IPv4 UDP packet is not DNS"
            )

            return
        }

        val dnsStart =
            ihl + 8

        if (dnsStart >= packet.size) {
            return
        }

        val dnsQuery =
            packet.copyOfRange(
                dnsStart,
                packet.size
            )

        val domain =
            extractDnsName(
                dnsQuery
            )

        if (!domain.isNullOrBlank()) {

            Log.d(
                TAG,
                "IPv4 DNS domain detected: $domain"
            )

            checkDomainWithApi(
                domain
            )
        } else {

            Log.d(
                TAG,
                "IPv4 DNS packet received but domain could not be extracted"
            )
        }

        forwardDnsQuery(
            packet,
            dnsQuery,
            vpnOutput
        )
    }

    // =========================================================
    // IPv6
    // =========================================================

    private fun analyzeIpv6(
        packet: ByteArray
    ) {

        if (packet.size < 40) {

            Log.d(
                TAG,
                "IPv6 packet too short"
            )

            return
        }

        var nextHeader =
            packet[6].toInt() and 0xFF

        var offset = 40

        Log.d(
            TAG,
            "IPv6 initial nextHeader=$nextHeader"
        )

        /*
         * IPv6 extension headers:
         *
         * 0  = Hop-by-Hop Options
         * 43 = Routing
         * 44 = Fragment
         * 60 = Destination Options
         */
        while (
            nextHeader == 0 ||
            nextHeader == 43 ||
            nextHeader == 44 ||
            nextHeader == 60
        ) {

            if (
                offset + 2 >
                packet.size
            ) {

                Log.d(
                    TAG,
                    "IPv6 extension header incomplete"
                )

                return
            }

            val extensionNextHeader =
                packet[offset]
                    .toInt() and 0xFF

            if (nextHeader == 44) {

                /*
                 * IPv6 Fragment header
                 * is always 8 bytes.
                 */
                if (
                    offset + 8 >
                    packet.size
                ) {

                    Log.d(
                        TAG,
                        "IPv6 fragment header incomplete"
                    )

                    return
                }

                offset += 8

            } else {

                /*
                 * Extension header length:
                 *
                 * (length + 1) * 8
                 */
                val headerLength =
                    (
                            (
                                    packet[offset + 1]
                                        .toInt() and 0xFF
                                    ) + 1
                            ) * 8

                if (
                    offset + headerLength >
                    packet.size
                ) {

                    Log.d(
                        TAG,
                        "Invalid IPv6 extension header length"
                    )

                    return
                }

                offset += headerLength
            }

            nextHeader =
                extensionNextHeader

            Log.d(
                TAG,
                "IPv6 extension skipped, nextHeader=$nextHeader offset=$offset"
            )
        }

        /*
         * UDP protocol number = 17
         */
        if (nextHeader != 17) {

            Log.d(
                TAG,
                "IPv6 final protocol=$nextHeader, not UDP"
            )

            return
        }

        if (
            offset + 8 >
            packet.size
        ) {

            Log.d(
                TAG,
                "IPv6 UDP header missing"
            )

            return
        }

        val sourcePort =
            readUnsignedShort(
                packet,
                offset
            )

        val destinationPort =
            readUnsignedShort(
                packet,
                offset + 2
            )

        Log.d(
            TAG,
            "IPv6 UDP sourcePort=$sourcePort destinationPort=$destinationPort"
        )

        if (
            destinationPort != DNS_PORT
        ) {

            Log.d(
                TAG,
                "IPv6 UDP packet is not DNS"
            )

            return
        }

        val dnsStart =
            offset + 8

        if (
            dnsStart >= packet.size
        ) {
            return
        }

        val dnsQuery =
            packet.copyOfRange(
                dnsStart,
                packet.size
            )

        val domain =
            extractDnsName(
                dnsQuery
            )

        if (!domain.isNullOrBlank()) {

            Log.d(
                TAG,
                "IPv6 DNS domain detected: $domain"
            )

            checkDomainWithApi(
                domain
            )

        } else {

            Log.d(
                TAG,
                "IPv6 DNS packet received but domain could not be extracted"
            )
        }
    }

    // =========================================================
    // DNS DOMAIN EXTRACTION
    // =========================================================

    private fun extractDnsName(
        dns: ByteArray
    ): String? {

        /*
         * DNS header is 12 bytes.
         */
        if (dns.size < 13) {
            return null
        }

        val labels =
            mutableListOf<String>()

        var position = 12

        while (
            position < dns.size
        ) {

            val labelLength =
                dns[position]
                    .toInt() and 0xFF

            position++

            /*
             * End of DNS name.
             */
            if (labelLength == 0) {
                break
            }

            /*
             * DNS compression pointer.
             */
            if (
                labelLength and 0xC0 ==
                0xC0
            ) {

                Log.d(
                    TAG,
                    "DNS compression pointer encountered"
                )

                break
            }

            /*
             * DNS label maximum length = 63.
             */
            if (
                labelLength > 63
            ) {

                return null
            }

            if (
                position + labelLength >
                dns.size
            ) {

                return null
            }

            val label =
                String(
                    dns,
                    position,
                    labelLength,
                    Charsets.UTF_8
                )

            labels.add(label)

            position += labelLength
        }

        if (labels.isEmpty()) {
            return null
        }

        return labels
            .joinToString(".")
            .lowercase()
            .trimEnd('.')
    }

    // =========================================================
    // CHECK DOMAIN WITH FLASK API
    // =========================================================

    private fun checkDomainWithApi(
        domain: String
    ) {

        serviceScope.launch {

            try {

                val url =
                    "https://$domain"

                Log.d(
                    TAG,
                    "Checking website: $url"
                )

                // 1. On-Device Standalone Detection (No API Key Required)
                val localResult =
                    WebsiteDetector.detectUrl(
                        url
                    )

                val prediction =
                    localResult.prediction

                val confidence =
                    localResult.confidence ?: 90.0

                val reasons =
                    localResult.message

                Log.d(
                    TAG,
                    "Website on-device result: $prediction, confidence=$confidence"
                )

                WebsiteNotificationHelper.showResult(
                    this@ScamVpnService,
                    url,
                    prediction,
                    confidence,
                    reasons
                )

            } catch (e: Exception) {

                Log.e(
                    TAG,
                    "Website API error for $domain: ${e.message}",
                    e
                )
            }
        }
    }

    // =========================================================
    // FORWARD IPv4 DNS QUERY
    // =========================================================

    private fun forwardDnsQuery(
        originalPacket: ByteArray,
        dnsQuery: ByteArray,
        vpnOutput: FileOutputStream
    ) {

        var socket: DatagramSocket? = null

        try {

            socket =
                DatagramSocket()

            /*
             * Prevent DNS socket from going
             * back through our own VPN.
             */
            protect(socket)

            val upstreamAddress =
                InetAddress.getByName(
                    UPSTREAM_DNS
                )

            val request =
                DatagramPacket(
                    dnsQuery,
                    dnsQuery.size,
                    upstreamAddress,
                    DNS_PORT
                )

            socket.send(request)

            val responseBuffer =
                ByteArray(4096)

            val response =
                DatagramPacket(
                    responseBuffer,
                    responseBuffer.size
                )

            socket.soTimeout = 3000

            socket.receive(
                response
            )

            val dnsResponse =
                response.data.copyOf(
                    response.length
                )

            val responsePacket =
                buildIpv4UdpPacket(
                    originalPacket,
                    dnsResponse
                )

            vpnOutput.write(
                responsePacket
            )

            vpnOutput.flush()

            Log.d(
                TAG,
                "DNS response forwarded"
            )

        } catch (e: Exception) {

            Log.e(
                TAG,
                "DNS forwarding error: ${e.message}"
            )

        } finally {

            socket?.close()
        }
    }

    // =========================================================
    // BUILD IPv4 DNS RESPONSE
    // =========================================================

    private fun buildIpv4UdpPacket(
        requestPacket: ByteArray,
        dnsResponse: ByteArray
    ): ByteArray {

        val ipHeaderLength =
            (
                    requestPacket[0]
                        .toInt() and 0x0F
                    ) * 4

        val udpHeaderLength = 8

        val totalLength =
            ipHeaderLength +
                    udpHeaderLength +
                    dnsResponse.size

        val result =
            ByteArray(
                totalLength
            )

        /*
         * Copy IPv4 header.
         */
        System.arraycopy(
            requestPacket,
            0,
            result,
            0,
            ipHeaderLength
        )

        /*
         * Swap IPv4 addresses.
         */
        for (i in 0 until 4) {

            result[12 + i] =
                requestPacket[16 + i]

            result[16 + i] =
                requestPacket[12 + i]
        }

        /*
         * Total IPv4 packet length.
         */
        result[2] =
            (
                    (totalLength shr 8) and 0xFF
                    ).toByte()

        result[3] =
            (
                    totalLength and 0xFF
                    ).toByte()

        val udpStart =
            ipHeaderLength

        /*
         * Swap UDP source/destination ports.
         */
        result[udpStart] =
            requestPacket[
                udpStart + 2
            ]

        result[udpStart + 1] =
            requestPacket[
                udpStart + 3
            ]

        result[udpStart + 2] =
            requestPacket[
                udpStart
            ]

        result[udpStart + 3] =
            requestPacket[
                udpStart + 1
            ]

        val udpLength =
            udpHeaderLength +
                    dnsResponse.size

        result[udpStart + 4] =
            (
                    (udpLength shr 8) and 0xFF
                    ).toByte()

        result[udpStart + 5] =
            (
                    udpLength and 0xFF
                    ).toByte()

        /*
         * UDP checksum = 0.
         */
        result[udpStart + 6] = 0
        result[udpStart + 7] = 0

        /*
         * Copy DNS response.
         */
        System.arraycopy(
            dnsResponse,
            0,
            result,
            udpStart +
                    udpHeaderLength,
            dnsResponse.size
        )

        /*
         * Recalculate IPv4 checksum.
         */
        result[10] = 0
        result[11] = 0

        val checksum =
            ipv4Checksum(
                result,
                0,
                ipHeaderLength
            )

        result[10] =
            (
                    (checksum shr 8) and 0xFF
                    ).toByte()

        result[11] =
            (
                    checksum and 0xFF
                    ).toByte()

        return result
    }

    // =========================================================
    // IPv4 CHECKSUM
    // =========================================================

    private fun ipv4Checksum(
        data: ByteArray,
        offset: Int,
        length: Int
    ): Int {

        var sum = 0

        var position = offset

        while (
            position <
            offset + length
        ) {

            val high =
                data[position]
                    .toInt() and 0xFF

            val low =
                if (
                    position + 1 <
                    offset + length
                ) {

                    data[position + 1]
                        .toInt() and 0xFF

                } else {

                    0
                }

            sum +=
                (high shl 8) or low

            while (
                (sum shr 16) != 0
            ) {

                sum =
                    (sum and 0xFFFF) +
                            (sum ushr 16)
            }

            position += 2
        }

        return sum.inv() and 0xFFFF
    }

    // =========================================================
    // READ 16-BIT VALUE
    // =========================================================

    private fun readUnsignedShort(
        data: ByteArray,
        position: Int
    ): Int {

        return (
                (
                        (data[position]
                            .toInt() and 0xFF) shl 8
                        ) or
                        (
                                data[position + 1]
                                    .toInt() and 0xFF
                                )
                )
    }

    // =========================================================
    // STOP VPN
    // =========================================================

    override fun onDestroy() {

        Log.d(
            TAG,
            "Stage 2E VPN service stopped"
        )

        running = false

        vpnInterface?.close()

        vpnInterface = null

        super.onDestroy()
    }
}