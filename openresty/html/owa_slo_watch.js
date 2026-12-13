// owa_slo_watch.js
//
// Lightweight client-side session watcher for OWA OIDC Back-Channel Logout.
// Polls /owa/slo-status on tab focus/visibility and every 10s while visible.
// When the OIDC session has been revoked (HTTP 401), immediately hides cached
// OWA content and redirects to /owa/ to trigger fresh Keycloak authentication.
(function () {
    "use strict";

    var STATUS_URL = "/owa/slo-status";
    var POLL_MS = 5000;
    var DEDUPE_MS = 250;       // Collapse simultaneous visibilitychange + focus events
    var FOLLOWUP_MS = 1500;    // Catch in-flight IdP back-channel POST if user switches tabs immediately
    var CHANNEL_NAME = "msxproxy_owa_slo";
    var STORAGE_KEY = "msxproxy_owa_slo_logout";

    var signedOut = false;
    var inFlight = false;
    var lastCheck = 0;
    var timer = null;
    var followupTimer = null;
    var channel = null;

    function triggerLogout(broadcast) {
        if (signedOut) {
            return;
        }
        signedOut = true;
        if (timer) {
            clearInterval(timer);
            timer = null;
        }
        if (followupTimer) {
            clearTimeout(followupTimer);
            followupTimer = null;
        }

        if (broadcast) {
            try {
                if (channel) {
                    channel.postMessage("logout");
                }
            } catch (_) {}
            try {
                window.localStorage.setItem(STORAGE_KEY, String(Date.now()));
            } catch (_) {}
        }

        // Immediately hide cached OWA UI while redirecting to login.
        try {
            var overlay = document.createElement("div");
            overlay.setAttribute("role", "alert");
            overlay.style.cssText =
                "position:fixed;inset:0;z-index:2147483647;" +
                "display:flex;align-items:center;justify-content:center;" +
                "background:#ffffff;color:#222222;" +
                "font:16px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;";
            overlay.textContent = "Signed out. Redirecting to login\u2026";
            (document.body || document.documentElement).appendChild(overlay);
        } catch (_) {}

        window.location.replace("/owa/");
    }

    function checkSession(scheduleFollowup) {
        if (signedOut || inFlight) {
            return;
        }
        var now = Date.now();
        if (now - lastCheck < DEDUPE_MS) {
            return;
        }
        inFlight = true;
        lastCheck = now;

        fetch(STATUS_URL, {
            method: "GET",
            credentials: "same-origin",
            cache: "no-store",
            redirect: "manual"
        }).then(function (res) {
            inFlight = false;
            if (res.status === 401) {
                triggerLogout(true);
            } else if (scheduleFollowup && !signedOut && document.visibilityState === "visible") {
                if (followupTimer) {
                    clearTimeout(followupTimer);
                }
                followupTimer = setTimeout(function () {
                    followupTimer = null;
                    if (document.visibilityState === "visible") {
                        checkSession(false);
                    }
                }, FOLLOWUP_MS);
            }
        }).catch(function () {
            // Ignore transient network errors (e.g. sleep/wake, Wi-Fi switch).
            inFlight = false;
        });
    }

    function startPolling() {
        if (timer || signedOut) {
            return;
        }
        timer = setInterval(function () {
            if (document.visibilityState === "visible") {
                checkSession(false);
            }
        }, POLL_MS);
    }

    function onActivate() {
        checkSession(true);
        startPolling();
    }

    document.addEventListener("visibilitychange", function () {
        if (document.visibilityState === "visible") {
            onActivate();
        } else {
            if (timer) {
                clearInterval(timer);
                timer = null;
            }
            if (followupTimer) {
                clearTimeout(followupTimer);
                followupTimer = null;
            }
        }
    });

    window.addEventListener("focus", onActivate);
    window.addEventListener("pageshow", onActivate);

    try {
        if (typeof BroadcastChannel === "function") {
            channel = new BroadcastChannel(CHANNEL_NAME);
            channel.onmessage = function (ev) {
                if (ev && ev.data === "logout") {
                    triggerLogout(false);
                }
            };
        }
    } catch (_) {}

    window.addEventListener("storage", function (ev) {
        if (ev && ev.key === STORAGE_KEY) {
            triggerLogout(false);
        }
    });

    if (document.visibilityState === "visible") {
        startPolling();
    }
})();
