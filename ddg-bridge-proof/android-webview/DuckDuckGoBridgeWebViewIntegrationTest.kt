/*
 * Copyright (c) 2026 OpenAI research harness.
 *
 * Controlled Android WebView integration test. The page response is injected
 * by this test's WebViewClient; it is NOT fetched from a DuckDuckGo server.
 */
package com.duckduckgo.subscriptions.impl.messaging

import android.annotation.SuppressLint
import android.os.SystemClock
import android.util.Log
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.duckduckgo.app.statistics.pixels.Pixel
import com.duckduckgo.common.utils.CurrentTimeProvider
import com.duckduckgo.common.utils.DefaultDispatcherProvider
import com.duckduckgo.common.utils.plugins.PluginPoint
import com.duckduckgo.contentscopescripts.api.ContentScopeJsMessageHandlersPlugin
import com.duckduckgo.contentscopescripts.impl.ContentScopeScriptsFeature
import com.duckduckgo.contentscopescripts.impl.CoreContentScopeScripts
import com.duckduckgo.contentscopescripts.impl.messaging.ContentScopeScriptsJsMessaging
import com.duckduckgo.di.scopes.ActivityScope
import com.duckduckgo.duckchat.api.DuckAiHostProvider
import com.duckduckgo.feature.toggles.api.FakeFeatureToggleFactory
import com.duckduckgo.feature.toggles.api.Toggle.State
import com.duckduckgo.js.messaging.api.JsMessageCallback
import com.duckduckgo.js.messaging.impl.RealJsMessageHelper
import com.duckduckgo.navigation.api.GlobalActivityStarter
import com.duckduckgo.subscriptions.impl.AccessTokenResult
import com.duckduckgo.subscriptions.impl.SubscriptionsFeature
import com.duckduckgo.subscriptions.impl.SubscriptionsManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayInputStream
import java.lang.reflect.Proxy
import java.time.LocalDateTime
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Exercises the real Android JS-interface dispatcher and subscription callback path.
 *
 * The "attacker page" is deliberately synthetic: shouldInterceptRequest serves
 * test-owned HTML at an HTTPS DuckDuckGo-looking URL without contacting that host.
 * This proves the Android-side authorization and callback behavior only. It does
 * not prove that a remote attacker can host content on a production subdomain.
 */
@SuppressLint("SetJavaScriptEnabled")
@RunWith(AndroidJUnit4::class)
class DuckDuckGoBridgeWebViewIntegrationTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val dispatcherProvider = DefaultDispatcherProvider()
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val webViews = mutableListOf<WebView>()

    @After
    fun tearDown() {
        onMain {
            webViews.forEach { it.stopLoading(); it.destroy() }
            webViews.clear()
        }
        appScope.coroutineContext[SupervisorJob]?.let { /* scope is process-local to this test class */ }
    }

    @Test
    fun controlledDuckDuckGoSubdomainPageReceivesSyntheticTokenThroughRealNativePath() {
        val fixture = createFixture("sub.duckduckgo.com")
        try {
            assertTrue(
                "test-owned HTML was not intercepted",
                fixture.intercepted.await(TIMEOUT_SECONDS, TimeUnit.SECONDS),
            )
            assertTrue(
                "test page did not finish loading",
                fixture.pageFinished.await(TIMEOUT_SECONDS, TimeUnit.SECONDS),
            )
            assertTrue("test canary HTML did not execute", awaitBoolean(fixture.webView, PAGE_MARKER_CHECK))
            assertTrue(
                "native getAuthAccessToken callback did not reach the page",
                awaitBoolean(fixture.webView, TOKEN_CALLBACK_CHECK),
            )
            assertEquals("the mocked token source should be called once", 1, fixture.accessTokenCalls.get())

            Log.i(
                LOG_TAG,
                "PASS allowed-origin: origin=https://sub.duckduckgo.com; interceptedTestHtml=true; " +
                    "nativeSubscriptionsHandler=true; realTokenHelper=true; realJsResponse=true; " +
                    "syntheticTokenReturned=true; productionRemoteOriginProven=false",
            )
        } finally {
            destroy(fixture.webView)
        }
    }

    @Test
    fun lookalikeHostDoesNotReachSubscriptionsTokenHelper() {
        val fixture = createFixture("duckduckgo.com.attacker.test")
        try {
            assertTrue(
                "test-owned HTML was not intercepted",
                fixture.intercepted.await(TIMEOUT_SECONDS, TimeUnit.SECONDS),
            )
            assertTrue(
                "test page did not finish loading",
                fixture.pageFinished.await(TIMEOUT_SECONDS, TimeUnit.SECONDS),
            )
            assertTrue("test canary HTML did not execute", awaitBoolean(fixture.webView, PAGE_MARKER_CHECK))
            assertTrue(
                "untrusted lookalike host did not receive the expected native method-not-found response",
                awaitBoolean(fixture.webView, BLOCKED_CALLBACK_CHECK),
            )
            assertEquals("untrusted origin must not call the token manager", 0, fixture.accessTokenCalls.get())

            Log.i(
                LOG_TAG,
                "PASS denied-origin: origin=https://duckduckgo.com.attacker.test; " +
                    "nativeHandlerRejected=true; tokenHelperCalls=0",
            )
        } finally {
            destroy(fixture.webView)
        }
    }

    private data class Fixture(
        val webView: WebView,
        val intercepted: CountDownLatch,
        val pageFinished: CountDownLatch,
        val accessTokenCalls: AtomicInteger,
    )

    private fun createFixture(host: String): Fixture {
        val cssFeature = FakeFeatureToggleFactory.create(ContentScopeScriptsFeature::class.java).apply {
            optimizeContentScopeMessaging().setRawStoredState(State(enable = true))
            bridgeOriginCheck().setRawStoredState(State(enable = true))
        }
        val subscriptionsFeature = FakeFeatureToggleFactory.create(SubscriptionsFeature::class.java).apply {
            duckAISubscriptionMessaging().setRawStoredState(State(enable = true))
        }

        val accessTokenCalls = AtomicInteger()
        val manager = Proxy.newProxyInstance(
            SubscriptionsManager::class.java.classLoader,
            arrayOf(SubscriptionsManager::class.java),
        ) { proxy, method, _ ->
            when (method.name) {
                "getAccessToken" -> {
                    accessTokenCalls.incrementAndGet()
                    AccessTokenResult.Success(SYNTHETIC_ACCESS_TOKEN)
                }
                "toString" -> "SyntheticSubscriptionsManager"
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> false
                else -> throw AssertionError("Unexpected SubscriptionsManager call: ${method.name}")
            }
        } as SubscriptionsManager

        val activityStarter = Proxy.newProxyInstance(
            GlobalActivityStarter::class.java.classLoader,
            arrayOf(GlobalActivityStarter::class.java),
        ) { _, method, _ ->
            when (method.returnType) {
                java.lang.Boolean.TYPE -> false
                java.lang.Integer.TYPE -> 0
                java.lang.Long.TYPE -> 0L
                java.lang.Void.TYPE -> null
                else -> null
            }
        } as GlobalActivityStarter

        val subscriptionsHelper = RealSubscriptionsJSHelper(
            manager,
            subscriptionsFeature,
            activityStarter,
            dispatcherProvider,
        )

        val coreScripts = object : CoreContentScopeScripts {
            override fun getScript(isDesktopMode: Boolean?, activeExperiments: List<com.duckduckgo.feature.toggles.api.Toggle>): String = ""
            override fun isEnabled(): Boolean = true
            override val secret: String = MESSAGE_SECRET
            override val javascriptInterface: String = JS_INTERFACE_NAME
            override val callbackName: String = JS_CALLBACK_NAME
        }

        val duckAiHostProvider = object : DuckAiHostProvider {
            override fun getHost(): String = "duck.ai"
        }
        val subscriptionsPlugin = SubscriptionsContentScopeJsMessageHandler(duckAiHostProvider)
        val pluginPoint = object : PluginPoint<ContentScopeJsMessageHandlersPlugin> {
            override fun getPlugins(): Collection<ContentScopeJsMessageHandlersPlugin> = listOf(subscriptionsPlugin)
        }

        val jsMessageHelper = RealJsMessageHelper(appScope, dispatcherProvider)
        val messaging = ContentScopeScriptsJsMessaging(
            jsMessageHelper,
            dispatcherProvider,
            coreScripts,
            pluginPoint,
            cssFeature,
            NoOpPixel,
            appScope,
            TestTimeProvider,
        )

        val callback = object : JsMessageCallback() {
            override fun process(featureName: String, method: String, id: String?, data: org.json.JSONObject?) {
                val response = runBlocking {
                    subscriptionsHelper.processJsCallbackMessage(featureName, method, id, data, null)
                }
                response?.let(messaging::onResponse)
            }
        }

        val intercepted = CountDownLatch(1)
        val pageFinished = CountDownLatch(1)
        val pageUrl = "https://$host$PAGE_PATH"
        val html = controlledHtml()
        val webView = onMain {
            WebView(context).apply {
                settings.javaScriptEnabled = true
                webViewClient = object : WebViewClient() {
                    override fun shouldInterceptRequest(
                        view: WebView,
                        request: WebResourceRequest,
                    ): WebResourceResponse? {
                        val uri = request.url
                        if (uri.host == host && uri.path == PAGE_PATH) {
                            intercepted.countDown()
                            return WebResourceResponse(
                                "text/html",
                                "UTF-8",
                                ByteArrayInputStream(html.toByteArray(Charsets.UTF_8)),
                            )
                        }
                        return null
                    }

                    override fun onPageFinished(view: WebView, url: String) {
                        if (url == pageUrl) pageFinished.countDown()
                    }
                }
            }
        }
        webViews += webView
        messaging.register(webView, callback)
        onMain { webView.loadUrl(pageUrl) }

        return Fixture(webView, intercepted, pageFinished, accessTokenCalls)
    }

    private fun controlledHtml(): String = """
        <!doctype html>
        <html>
        <head><meta charset="utf-8"><title>Controlled bridge fixture</title></head>
        <body>
          <script>
            window.__testPageMarker = "DDG_CONTROLLED_HTML_FIXTURE";
            window.__nativeResponse = null;
            window["$JS_CALLBACK_NAME"] = function(secret, response) {
              if (secret === "$MESSAGE_SECRET") window.__nativeResponse = response;
            };
            window.addEventListener("load", function() {
              var message = {
                context: "contentScopeScripts",
                featureName: "subscriptions",
                method: "getAuthAccessToken",
                id: "controlled-webview-proof",
                params: {}
              };
              window["$JS_INTERFACE_NAME"].process(JSON.stringify(message), "$MESSAGE_SECRET");
            });
          </script>
        </body>
        </html>
    """.trimIndent()

    private fun awaitBoolean(webView: WebView, expression: String): Boolean {
        val deadline = SystemClock.uptimeMillis() + TIMEOUT_MILLIS
        while (SystemClock.uptimeMillis() < deadline) {
            if (evaluateBoolean(webView, expression)) return true
            SystemClock.sleep(POLL_MILLIS)
        }
        return false
    }

    private fun evaluateBoolean(webView: WebView, expression: String): Boolean {
        val result = AtomicReference<String?>()
        val completed = CountDownLatch(1)
        onMain {
            webView.evaluateJavascript(expression) {
                result.set(it)
                completed.countDown()
            }
        }
        assertTrue("evaluateJavascript did not complete", completed.await(TIMEOUT_SECONDS, TimeUnit.SECONDS))
        return result.get() == "true"
    }

    private fun destroy(webView: WebView) {
        onMain {
            webView.stopLoading()
            webView.destroy()
            webViews.remove(webView)
        }
    }

    private fun <T> onMain(block: () -> T): T {
        val result = AtomicReference<Result<T>?>(null)
        instrumentation.runOnMainSync {
            result.set(runCatching(block))
        }
        return result.get()!!.getOrThrow()
    }

    private object NoOpPixel : Pixel {
        override fun fire(pixel: Pixel.PixelName, parameters: Map<String, String>, encodedParameters: Map<String, String>, type: Pixel.PixelType) = Unit
        override fun fire(pixelName: String, parameters: Map<String, String>, encodedParameters: Map<String, String>, type: Pixel.PixelType) = Unit
        override fun enqueueFire(pixel: Pixel.PixelName, parameters: Map<String, String>, encodedParameters: Map<String, String>, type: Pixel.PixelType) = Unit
        override fun enqueueFire(pixelName: String, parameters: Map<String, String>, encodedParameters: Map<String, String>, type: Pixel.PixelType) = Unit
    }

    private object TestTimeProvider : CurrentTimeProvider {
        override fun elapsedRealtime(): Long = SystemClock.elapsedRealtime()
        override fun currentTimeMillis(): Long = System.currentTimeMillis()
        override fun localDateTimeNow(): LocalDateTime = LocalDateTime.now()
    }

    private companion object {
        const val LOG_TAG = "DDG_BRIDGE_E2E"
        const val MESSAGE_SECRET = "controlled-test-secret"
        const val JS_INTERFACE_NAME = "ddgNativeBridge"
        const val JS_CALLBACK_NAME = "ddgNativeCallback"
        const val SYNTHETIC_ACCESS_TOKEN = "SYNTHETIC_PRIVACYPRO_TOKEN_DO_NOT_USE"
        const val PAGE_PATH = "/bridge-proof"
        const val PAGE_MARKER_CHECK = "window.__testPageMarker === 'DDG_CONTROLLED_HTML_FIXTURE'"
        const val TOKEN_CALLBACK_CHECK =
            "window.__nativeResponse && window.__nativeResponse.result && " +
                "window.__nativeResponse.result.accessToken === '$SYNTHETIC_ACCESS_TOKEN'"
        const val BLOCKED_CALLBACK_CHECK =
            "window.__nativeResponse && window.__nativeResponse.error && " +
                "window.__nativeResponse.error.code === -32601"
        const val TIMEOUT_SECONDS = 10L
        const val TIMEOUT_MILLIS = 10_000L
        const val POLL_MILLIS = 50L
    }
}
