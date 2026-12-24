package com.astrix.rangelink.wifi

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiNetworkSpecifier
import android.system.ErrnoException
import android.system.OsConstants
import android.util.Log
import com.astrix.rangelink.BuildConfig
import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.NoRouteToHostException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLProtocolException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

class AndroidWifiSetupClient(context: Context) {
    private val connectivityManager = context.applicationContext.getSystemService(
        ConnectivityManager::class.java,
    )

    suspend fun configure(
        claim: VerifiedWifiSetupClaim,
        targetSsid: String,
        targetPassword: String,
        timeoutMillis: Long = 120_000,
    ): WifiSetupResult = withContext(Dispatchers.IO) {
        configureOnIoDispatcher(claim, targetSsid, targetPassword, timeoutMillis)
    }

    private suspend fun configureOnIoDispatcher(
        claim: VerifiedWifiSetupClaim,
        targetSsid: String,
        targetPassword: String,
        timeoutMillis: Long,
    ): WifiSetupResult {
        if (timeoutMillis <= 0) return WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.TIMEOUT)
        val deadline = System.nanoTime() + timeoutMillis * 1_000_000
        val callback = SetupNetworkCallback()
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .setNetworkSpecifier(
                WifiNetworkSpecifier.Builder()
                    .setSsid(claim.setupSsid)
                    // Physical setup uses an open AP; board identity is still
                    // verified by the pinned HTTPS connection below.
                    .build(),
            )
            .build()
        return try {
            connectivityManager.requestNetwork(request, callback)
            val network = withTimeoutOrNull(timeoutMillis) { callback.await() }
                ?: return WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.TIMEOUT)
            val remaining = (deadline - System.nanoTime()) / 1_000_000
            if (remaining <= 0) return WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.TIMEOUT)
            withTimeoutOrNull(remaining) {
                configureOnNetwork(network, claim, targetSsid, targetPassword, deadline, callback)
            } ?: WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.TIMEOUT)
        } catch (_: LocalNetworkPolicyBlockedException) {
            WifiSetupResult.Unavailable(
                WifiSetupResult.Unavailable.Reason.LOCAL_NETWORK_POLICY_BLOCKED,
            )
        } catch (_: SecurityException) {
            WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.PERMISSION)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            WifiSetupResult.Unavailable(classifyWifiSetupTransportFailure(error))
        } finally {
            runCatching { connectivityManager.unregisterNetworkCallback(callback) }
        }
    }

    private suspend fun configureOnNetwork(
        network: Network,
        claim: VerifiedWifiSetupClaim,
        targetSsid: String,
        targetPassword: String,
        deadline: Long,
        callback: SetupNetworkCallback,
    ): WifiSetupResult {
        callback.requireAvailable()
        val verifier = runCatching { BoardTlsVerifier(claim) }.getOrElse {
            if (BuildConfig.INTEGRATION_BUILD) {
                Log.i(TAG, "HTTPS verifier initialization failed")
            }
            return WifiSetupResult.Unavailable(
                WifiSetupResult.Unavailable.Reason.BOARD_IDENTITY_MISMATCH,
            )
        }
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS session request starting")
        var controllerClaimRequired = false
        val sessionText = request(
            network, verifier, "/v1/session", detectLocalPolicyBlock = true,
            onResponse = { response ->
                controllerClaimRequired = response.getHeaderField(
                    "X-RangeLink-Controller-Claim-Required",
                ) == "1"
            },
        )
            ?: return WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.NETWORK)
        val session = WifiSetupProtocol.parseSession(sessionText)
            ?: return WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.PROTOCOL)
        if (!MessageDigest.isEqual(session.boardId, claim.boardIdCopy())) {
            return WifiSetupResult.Unavailable(
                WifiSetupResult.Unavailable.Reason.BOARD_IDENTITY_MISMATCH,
            )
        }
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS session verified")
        callback.requireAvailable()
        val submitted = request(
            network = network,
            verifier = verifier,
            path = "/v1/wifi",
            method = "POST",
            token = WifiSetupProtocol.run { session.csrf.toHex() },
            body = WifiSetupProtocol.encodeSubmission(targetSsid, targetPassword),
        ) ?: return WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.NETWORK)
        if (submitted != "{\"accepted\":true}") {
            return WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.PROTOCOL)
        }
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS Wi-Fi submission accepted")
        while (System.nanoTime() < deadline) {
            delay(500)
            callback.requireAvailable()
            val statusText = try {
                request(network, verifier, "/v1/status", token = WifiSetupProtocol.run { session.csrf.toHex() })
            } catch (error: WifiSetupTransportException) {
                if (error.reason != WifiSetupResult.Unavailable.Reason.NETWORK &&
                    error.reason != WifiSetupResult.Unavailable.Reason.TIMEOUT) throw error
                null
            } ?: continue
            val status = WifiSetupProtocol.parseStatus(statusText) ?: return WifiSetupResult.Unavailable(
                WifiSetupResult.Unavailable.Reason.PROTOCOL,
            )
            if (status.status == "CONNECTED") {
                if (BuildConfig.INTEGRATION_BUILD) {
                    Log.i(TAG, "HTTPS Wi-Fi connected status received")
                }
                return if (controllerClaimRequired) WifiSetupResult.ConnectedAwaitingController
                    else WifiSetupResult.Connected
            }
            if (status.status == "FAILED" || status.status == "RATE_LIMITED") {
                val failure = runCatching { WifiSetupFailure.valueOf(status.failure) }
                    .getOrDefault(WifiSetupFailure.INTERNAL_RETRY)
                return WifiSetupResult.BoardRejected(failure)
            }
        }
        return WifiSetupResult.Unavailable(WifiSetupResult.Unavailable.Reason.TIMEOUT)
    }

    private fun request(
        network: Network,
        verifier: BoardTlsVerifier,
        path: String,
        method: String = "GET",
        token: String? = null,
        body: ByteArray? = null,
        detectLocalPolicyBlock: Boolean = false,
        onResponse: ((HttpURLConnection) -> Unit)? = null,
    ): String? = try {
        val connection = network.openConnection(
            URL("https://192.168.4.1$path"),
        ) as HttpsURLConnection
        try {
            connection.sslSocketFactory = verifier.socketFactory
            connection.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, session -> verifier.verify(session) }
            connection.requestMethod = method
            connection.connectTimeout = 5_000
            connection.readTimeout = 5_000
            connection.useCaches = false
            token?.let { connection.setRequestProperty("X-RangeLink-Setup-Token", it) }
            if (body != null) {
                connection.doOutput = true
                connection.setFixedLengthStreamingMode(body.size)
                connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                connection.outputStream.use { it.write(body) }
            }
            if (connection.responseCode !in HttpURLConnection.HTTP_OK until 300) {
                if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS response rejected")
                null
            } else {
                onResponse?.invoke(connection)
                connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                    val buffer = CharArray(513)
                    var count = 0
                    while (count < buffer.size) {
                        val read = reader.read(buffer, count, buffer.size - count)
                        if (read < 0) break
                        count += read
                    }
                    if (count > 512) throw WifiSetupTransportException(WifiSetupResult.Unavailable.Reason.PROTOCOL)
                    String(buffer, 0, count)
                }
            }
        } finally {
            connection.disconnect()
        }
    } catch (error: SSLPeerUnverifiedException) {
        if (BuildConfig.INTEGRATION_BUILD) {
            Log.i(TAG, "HTTPS board identity verification failed")
        }
        throw WifiSetupTransportException(classifyWifiSetupTransportFailure(error))
    } catch (error: SSLHandshakeException) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS TLS handshake failed")
        throw WifiSetupTransportException(classifyWifiSetupTransportFailure(error))
    } catch (error: SSLProtocolException) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS TLS protocol failed")
        throw WifiSetupTransportException(classifyWifiSetupTransportFailure(error))
    } catch (_: SSLException) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS TLS session failed")
        null
    } catch (error: SocketTimeoutException) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS request timed out")
        throw WifiSetupTransportException(classifyWifiSetupTransportFailure(error))
    } catch (_: ConnectException) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS connection refused")
        null
    } catch (_: NoRouteToHostException) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS board route unavailable")
        null
    } catch (error: SocketException) {
        if (detectLocalPolicyBlock && isLocalNetworkPolicyBlock(error)) {
            if (BuildConfig.INTEGRATION_BUILD) {
                Log.i(TAG, "HTTPS socket blocked by local network policy")
            }
            throw LocalNetworkPolicyBlockedException()
        }
        if (BuildConfig.INTEGRATION_BUILD) {
            val category = error.message.orEmpty().lowercase()
            when {
                "permission denied" in category -> Log.i(TAG, "HTTPS socket permission denied")
                "broken pipe" in category -> Log.i(TAG, "HTTPS socket broken pipe")
                "connection reset" in category -> Log.i(TAG, "HTTPS socket connection reset")
                "socket closed" in category || "socket is closed" in category ->
                    Log.i(TAG, "HTTPS socket closed")
                "network is unreachable" in category ->
                    Log.i(TAG, "HTTPS socket network unreachable")
                else -> Log.i(TAG, "HTTPS socket failed unclassified")
            }
        }
        null
    } catch (_: EOFException) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS server closed connection")
        null
    } catch (error: SecurityException) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS request permission denied")
        throw WifiSetupTransportException(classifyWifiSetupTransportFailure(error))
    } catch (error: WifiSetupTransportException) {
        throw error
    } catch (_: IOException) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS transport failed")
        null
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        if (BuildConfig.INTEGRATION_BUILD) Log.i(TAG, "HTTPS unexpected failure")
        null
    }

    private class SetupNetworkCallback : ConnectivityManager.NetworkCallback() {
        private val available = CompletableDeferred<Network>()
        @Volatile private var lost = false

        override fun onAvailable(network: Network) { available.complete(network) }
        override fun onUnavailable() {
            available.completeExceptionally(WifiSetupTransportException(
                WifiSetupResult.Unavailable.Reason.SETUP_AP_NOT_FOUND,
            ))
        }
        override fun onLost(network: Network) {
            lost = true
            available.completeExceptionally(WifiSetupTransportException(
                WifiSetupResult.Unavailable.Reason.NETWORK,
            ))
        }
        fun requireAvailable() {
            if (lost) throw WifiSetupTransportException(WifiSetupResult.Unavailable.Reason.NETWORK)
        }
        suspend fun await(): Network = available.await()
    }

    private companion object {
        const val TAG = "RangeLinkWifiSetup"

        fun isLocalNetworkPolicyBlock(error: SocketException): Boolean {
            var cause: Throwable? = error
            repeat(4) {
                if (cause is ErrnoException && cause.errno == OsConstants.EPERM) return true
                cause = cause?.cause
            }
            val message = error.message.orEmpty()
            return "EPERM" in message || "Operation not permitted" in message
        }
    }

    private class LocalNetworkPolicyBlockedException : IOException()
}
