-- owaslo.lua
--
-- OIDC Back-Channel Logout 1.0 (https://openid.net/specs/openid-connect-backchannel-1_0.html)
-- handler and session revocation store for OWA (/owa).
--
-- Keycloak POSTs a signed `logout_token` JWT to `/owa/backchannel-logout` when a
-- user logs out on Keycloak (e.g. via the Account Console or admin revocation).
-- Because `owaauth.lua` uses `hash_storage_key = true` on `lua-resty-session`,
-- SHM session entries cannot be deleted without the browser cookie; instead we
-- record the revoked `sid` (or `sub` + timestamp when `sid` is absent) in the
-- `owa_revoked` shared dict and destroy the session on the user's next request.
--
-- Storage is isolated behind small helpers (`store_revoked_sid`,
-- `store_revoked_sub`, `is_revoked`) so a future multi-node deployment (e.g.
-- DNS round-robin) can swap `ngx.shared.owa_revoked` for `resty.redis` (Valkey)
-- without changing `owaauth.lua` or `webmail.conf`.

local resty_openidc = require("resty.openidc")
local resty_jwt     = require("resty.jwt")
local config        = require("config")
local metrics       = require("metrics")

local type          = type
local tostring      = tostring
local tonumber      = tonumber
local math_max      = math.max
local string_find   = string.find
local string_gsub   = string.gsub
local string_lower  = string.lower
local string_match  = string.match
local string_sub    = string.sub

local M = {}

local LOGOUT_EVENT       = "http://schemas.openid.net/event/backchannel-logout"
local DEFAULT_TTL        = 12 * 3600 -- 12 hours (covers typical Keycloak SSO session max)
local DEFAULT_MAX_AGE    = 300       -- 5 minutes max logout_token age
local DEFAULT_LEEWAY     = 60        -- 1 minute allowed clock skew

-- Streaming HTML injection constants for /owa/slo-watch.js
local HEAD_OVERLAP       = 16
local WATCH_SCRIPT_TAG   = '<script src="/owa/slo-watch.js" defer></script>'

local function get_dict()
    local ngx = _G.ngx
    return ngx and ngx.shared and ngx.shared.owa_revoked or nil
end

local function aud_matches(aud, expected)
    if type(aud) == "string" then
        return aud == expected
    elseif type(aud) == "table" then
        for i = 1, #aud do
            if aud[i] == expected then
                return true
            end
        end
    end
    return false
end

local function get_header_lower(headers, name)
    if type(headers) ~= "table" then
        return nil
    end
    local val = headers[name]
    if type(val) == "table" then
        val = val[1]
    end
    if type(val) ~= "string" then
        return nil
    end
    return string_lower(val)
end

-- Validate OIDC Back-Channel Logout 1.0 claims on an already signature-verified
-- logout_token payload.
--
-- Returns:
--   ok (boolean), err (string|nil)
function M.validate_logout_claims(claims, expected_issuer, expected_client_id, now, max_age, leeway)
    if type(claims) ~= "table" then
        return false, "invalid logout_token payload"
    end

    if not expected_issuer or claims.iss ~= expected_issuer then
        return false, "issuer mismatch"
    end

    if not expected_client_id or not aud_matches(claims.aud, expected_client_id) then
        return false, "audience mismatch"
    end

    -- Spec §2.4: a logout token MUST NOT contain a nonce claim
    if claims.nonce ~= nil then
        return false, "logout_token must not contain nonce"
    end

    -- Spec §2.4: jti is REQUIRED
    if type(claims.jti) ~= "string" or claims.jti == "" then
        return false, "missing jti claim"
    end

    -- Spec §2.4: iat is REQUIRED
    local iat = tonumber(claims.iat)
    if not iat then
        return false, "missing or invalid iat claim"
    end

    now     = now or (_G.ngx and _G.ngx.time and _G.ngx.time()) or 0
    max_age = max_age or DEFAULT_MAX_AGE
    leeway  = math_max(0, tonumber(leeway) or DEFAULT_LEEWAY)

    if iat > now + leeway then
        return false, "iat is in the future"
    end
    if now - iat > max_age + leeway then
        return false, "logout_token too old"
    end

    -- Spec §2.4: events MUST contain the backchannel-logout member as a JSON object
    if type(claims.events) ~= "table" or type(claims.events[LOGOUT_EVENT]) ~= "table" then
        return false, "missing backchannel-logout event"
    end

    -- Spec §2.4: at least one of sid or sub MUST be present
    local has_sid = type(claims.sid) == "string" and claims.sid ~= ""
    local has_sub = type(claims.sub) == "string" and claims.sub ~= ""
    if not has_sid and not has_sub then
        return false, "missing sid and sub claims"
    end

    return true, nil
end

-- Record a revoked Keycloak session ID (`sid`).
function M.store_revoked_sid(sid, ttl, now)
    local dict = get_dict()
    if not dict then
        return false, "lua_shared_dict owa_revoked is not configured"
    end
    local ts = now or (_G.ngx and _G.ngx.time and _G.ngx.time()) or 1
    local ok, err = dict:set("sid:" .. sid, ts, ttl or DEFAULT_TTL)
    return ok == true, err
end

-- Record a subject-wide revocation (`sub`) for sessions issued at or before `revoked_at`.
function M.store_revoked_sub(sub, revoked_at, ttl)
    local dict = get_dict()
    if not dict then
        return false, "lua_shared_dict owa_revoked is not configured"
    end
    local key = "sub:" .. sub
    local raw_prev = dict:get(key)
    local prev = tonumber(raw_prev) or 0
    local ts = math_max(prev, tonumber(revoked_at) or 1)
    local ok, err = dict:set(key, ts, ttl or DEFAULT_TTL)
    return ok == true, err
end

-- Guard against jti replay. Returns true if jti is fresh and recorded, false if already seen.
function M.mark_jti_seen(jti, ttl)
    local dict = get_dict()
    if not dict then
        return false, "lua_shared_dict owa_revoked is not configured"
    end
    local ok, err = dict:add("jti:" .. jti, 1, ttl or (DEFAULT_MAX_AGE + DEFAULT_LEEWAY))
    if not ok then
        if err == "exists" then
            return false, "replay"
        end
        return false, err
    end
    return true, nil
end

-- Check whether an OWA session's JWT claims have been revoked via back-channel logout.
function M.is_revoked(claims)
    if type(claims) ~= "table" then
        return false
    end

    local dict = get_dict()
    if not dict then
        return false
    end

    local sid = claims.sid or claims.session_state
    if type(sid) == "string" and sid ~= "" then
        if dict:get("sid:" .. sid) ~= nil then
            return true
        end
    end

    local sub = claims.sub
    if type(sub) == "string" and sub ~= "" then
        local raw_revoked = dict:get("sub:" .. sub)
        local revoked_at = tonumber(raw_revoked)
        if revoked_at then
            -- Use auth_time if present (reflects original login), else token iat.
            -- Fail closed if neither timestamp is present.
            local issued_at = tonumber(claims.auth_time) or tonumber(claims.iat)
            if not issued_at or issued_at <= revoked_at then
                return true
            end
        end
    end

    return false
end

-- Decide whether the current request is a top-level browser navigation
-- (where a 302 redirect triggers fresh OIDC login cleanly) vs. an OWA
-- background XHR/API request (where 401 avoids CORS errors on redirect).
function M.is_browser_navigation()
    local ngx = _G.ngx
    local method = ngx.req and ngx.req.get_method and ngx.req.get_method() or "GET"
    if method ~= "GET" and method ~= "HEAD" then
        return false
    end

    local headers = ngx.req and ngx.req.get_headers and ngx.req.get_headers() or {}
    local fetch_mode = get_header_lower(headers, "sec-fetch-mode")
    if fetch_mode == "navigate" then
        return true
    elseif fetch_mode and fetch_mode ~= "" then
        return false
    end

    local xrw = get_header_lower(headers, "x-requested-with")
    if xrw == "xmlhttprequest" then
        return false
    end

    local accept = get_header_lower(headers, "accept") or ""
    if string_find(accept, "text/html", 1, true) then
        return true
    end

    return false
end

-- Destroy the revoked session, force-close the client keepalive connection
-- (so any NTLM-pinned owa_upstream socket is torn down immediately), and
-- either redirect top-level navigations to re-authenticate or return 401 for XHR.
function M.reject_revoked_session(session)
    local ngx = _G.ngx

    if session and type(session.destroy) == "function" then
        local ok, derr = pcall(session.destroy, session)
        if not ok then
            ngx.log(ngx.WARN, "owaslo: session:destroy() failed: ", tostring(derr))
        end
    end

    if ngx.var then
        ngx.var.ntlm_key = ""
    end
    ngx.header["Cache-Control"] = "no-store"
    ngx.header["Connection"]    = "close"

    if M.is_browser_navigation() then
        local target = (ngx.var and ngx.var.request_uri) or "/owa/"
        return ngx.redirect(target, ngx.HTTP_MOVED_TEMPORARILY)
    end

    ngx.status = ngx.HTTP_UNAUTHORIZED
    ngx.header.content_type = "text/plain"
    ngx.say("Session revoked")
    return ngx.exit(ngx.HTTP_UNAUTHORIZED)
end

local function send_response(status, body)
    local ngx = _G.ngx
    ngx.status = status
    ngx.header["Cache-Control"] = "no-store"
    ngx.header["Pragma"]        = "no-cache"
    if body then
        ngx.header.content_type = "text/plain"
        ngx.say(body)
    end
    return ngx.exit(status)
end

-- Content handler for `POST /owa/backchannel-logout`.
function M.handle_backchannel_logout()
    local ngx = _G.ngx

    local method = ngx.req.get_method()
    if method ~= "POST" then
        ngx.header["Allow"] = "POST"
        return send_response(ngx.HTTP_NOT_ALLOWED, "Method Not Allowed")
    end

    local headers = ngx.req.get_headers()
    local ct = get_header_lower(headers, "content-type") or ""
    if not string_find(ct, "application/x-www-form-urlencoded", 1, true) then
        metrics.inc("msxproxy_owa_slo_total", { result = "invalid" })
        return send_response(ngx.HTTP_BAD_REQUEST, "invalid content-type")
    end

    ngx.req.read_body()
    local args, post_err = ngx.req.get_post_args(10)
    if not args or post_err then
        ngx.log(ngx.WARN, "owaslo: failed to parse POST body: ", tostring(post_err))
        metrics.inc("msxproxy_owa_slo_total", { result = "invalid" })
        return send_response(ngx.HTTP_BAD_REQUEST, "invalid request body")
    end

    local logout_token = args.logout_token
    if type(logout_token) ~= "string" or logout_token == "" then
        metrics.inc("msxproxy_owa_slo_total", { result = "invalid" })
        return send_response(ngx.HTTP_BAD_REQUEST, "missing logout_token")
    end

    local oidc_cfg = config.oidc or {}
    local owa_cfg  = oidc_cfg.owa or {}
    local issuer   = (oidc_cfg.local_issuer or ""):gsub("/+$", "")
    local leeway   = math_max(0, tonumber(oidc_cfg.leeway) or DEFAULT_LEEWAY)
    if issuer == "" or not owa_cfg.client_id or owa_cfg.client_id == "" then
        ngx.log(ngx.ERR, "owaslo: OIDC owa configuration incomplete")
        metrics.inc("msxproxy_owa_slo_total", { result = "error" })
        return send_response(ngx.HTTP_INTERNAL_SERVER_ERROR, "misconfigured")
    end

    local oidc_opts = {
        discovery = issuer .. "/.well-known/openid-configuration",
        accept_unsupported_alg = false,
        iat_slack = leeway,
        cache_segment = "webmail:owa",
    }
    if owa_cfg.token_signing_alg_values_expected then
        oidc_opts.token_signing_alg_values_expected = owa_cfg.token_signing_alg_values_expected
    end

    local discovery, disc_err = resty_openidc.get_discovery_doc(oidc_opts)
    if not discovery or disc_err then
        ngx.log(ngx.ERR, "owaslo: OIDC discovery failed: ", tostring(disc_err))
        metrics.inc("msxproxy_owa_slo_total", { result = "error" })
        return send_response(ngx.HTTP_SERVICE_UNAVAILABLE, "discovery unavailable")
    end

    local claims, verify_err = resty_openidc.jwt_verify(logout_token, oidc_opts)
    if not claims or verify_err then
        ngx.log(ngx.WARN, "owaslo: logout_token verification failed: ", tostring(verify_err))
        metrics.inc("msxproxy_owa_slo_total", { result = "invalid" })
        return send_response(ngx.HTTP_BAD_REQUEST, "invalid logout_token")
    end

    local expected_issuer = discovery.issuer or issuer
    local max_age = owa_cfg.slo_max_token_age or DEFAULT_MAX_AGE
    local now     = ngx.time()

    local valid, claim_err = M.validate_logout_claims(
        claims, expected_issuer, owa_cfg.client_id, now, max_age, leeway
    )
    if not valid then
        ngx.log(ngx.WARN, "owaslo: logout_token claim check failed: ", tostring(claim_err))
        metrics.inc("msxproxy_owa_slo_total", { result = "invalid" })
        return send_response(ngx.HTTP_BAD_REQUEST, claim_err)
    end

    local jti_ok, jti_err = M.mark_jti_seen(claims.jti, max_age + leeway)
    if not jti_ok then
        if jti_err == "replay" then
            ngx.log(ngx.WARN, "owaslo: replayed logout_token jti=", claims.jti)
            metrics.inc("msxproxy_owa_slo_total", { result = "invalid" })
            return send_response(ngx.HTTP_BAD_REQUEST, "replayed logout_token")
        end
        ngx.log(ngx.ERR, "owaslo: failed to record jti: ", tostring(jti_err))
        metrics.inc("msxproxy_owa_slo_total", { result = "error" })
        return send_response(ngx.HTTP_INTERNAL_SERVER_ERROR, "storage error")
    end

    local ttl = owa_cfg.slo_revocation_ttl or DEFAULT_TTL
    local stored, store_err
    if type(claims.sid) == "string" and claims.sid ~= "" then
        stored, store_err = M.store_revoked_sid(claims.sid, ttl, now)
        if stored then
            ngx.log(ngx.INFO, "owaslo: revoked OWA session sid=", claims.sid)
        end
    else
        stored, store_err = M.store_revoked_sub(claims.sub, tonumber(claims.iat) or now, ttl)
        if stored then
            ngx.log(ngx.INFO, "owaslo: revoked OWA sessions for sub=", claims.sub)
        end
    end

    if not stored then
        ngx.log(ngx.ERR, "owaslo: failed to store revocation: ", tostring(store_err))
        metrics.inc("msxproxy_owa_slo_total", { result = "error" })
        return send_response(ngx.HTTP_INTERNAL_SERVER_ERROR, "storage error")
    end

    metrics.inc("msxproxy_owa_slo_total", { result = "ok" })
    return send_response(ngx.HTTP_OK)
end

-- Handler for `GET /owa/slo-status` (dispatched from owaauth.lua).
-- Lightweight, local-only session liveness check polled by /owa/slo-watch.js.
-- Never proxies to Exchange or calls s4u2api; returns 204 when valid, 401 when
-- missing or revoked (destroying the local session and closing keepalive).
function M.handle_slo_status(opts, session_opts)
    local ngx = _G.ngx

    local method = ngx.req.get_method()
    if method ~= "GET" and method ~= "HEAD" then
        ngx.header["Allow"] = "GET, HEAD"
        return send_response(ngx.HTTP_NOT_ALLOWED, "Method Not Allowed")
    end

    local res, err, _, session = resty_openidc.authenticate(opts, nil, "deny", session_opts)

    if err or not res or not res.access_token then
        if ngx.var then
            ngx.var.ntlm_key = ""
        end
        ngx.header["Connection"] = "close"
        return send_response(ngx.HTTP_UNAUTHORIZED, "unauthenticated")
    end

    local jwt_obj = resty_jwt:load_jwt(res.access_token)
    local claims  = jwt_obj and jwt_obj.payload or nil

    if M.is_revoked(claims) then
        if session and type(session.destroy) == "function" then
            local ok, derr = pcall(session.destroy, session)
            if not ok then
                ngx.log(ngx.WARN, "owaslo: session:destroy() failed in slo-status: ", tostring(derr))
            end
        end
        if ngx.var then
            ngx.var.ntlm_key = ""
        end
        metrics.inc("msxproxy_auth_total", { method = "owa", result = "slo_revoked" })
        ngx.header["Connection"] = "close"
        return send_response(ngx.HTTP_UNAUTHORIZED, "revoked")
    end

    return send_response(ngx.HTTP_NO_CONTENT)
end

-- Determine whether the current URI is an OWA/ECP HTML shell document that
-- should have `/owa/slo-watch.js` injected before `</head>`.
function M.should_inject_watch(uri)
    if type(uri) ~= "string" or uri == "" then
        return false
    end
    local u = string_lower(uri)
    if u == "/owa" or u == "/owa/" or u == "/owa/default.aspx" then
        return true
    end
    if u == "/ecp" or u == "/ecp/" or u == "/ecp/default.aspx" then
        return true
    end
    -- Explicit-logon mailbox shell: /owa/<mailbox>/ or /owa/<mailbox>/default.aspx
    if string_match(u, "^/owa/[^/]+/$") or string_match(u, "^/owa/[^/]+/default%.aspx$") then
        return true
    end
    return false
end

-- Called during access_by_lua after OWA authentication succeeds.
-- Flags HTML shell requests and clears Accept-Encoding so Exchange returns
-- uncompressed HTML that body_filter can stream-inject safely.
function M.prepare_request()
    local ngx = _G.ngx
    local uri = ngx.var and ngx.var.uri
    if not M.should_inject_watch(uri) then
        return false
    end

    if ngx.ctx then
        ngx.ctx.owa_inject_slo_watch = true
    end
    if ngx.req and ngx.req.clear_header then
        ngx.req.clear_header("Accept-Encoding")
    end
    return true
end

-- Called during header_filter_by_lua.
-- Verifies the response is uncompressed 200 text/html and clears Content-Length / ETag.
function M.header_filter()
    local ngx = _G.ngx
    local ctx = ngx.ctx
    if not ctx or not ctx.owa_inject_slo_watch then
        return
    end

    if ngx.status ~= 200 then
        ctx.owa_inject_slo_watch = false
        return
    end

    local enc = get_header_lower(ngx.header, "content-encoding")
        or get_header_lower(ngx.header, "Content-Encoding")
    if enc and enc ~= "" and enc ~= "identity" then
        ctx.owa_inject_slo_watch = false
        return
    end

    local ct = get_header_lower(ngx.header, "content-type")
        or get_header_lower(ngx.header, "Content-Type")
    if not ct or not string_find(ct, "text/html", 1, true) then
        ctx.owa_inject_slo_watch = false
        return
    end

    ngx.header.content_length = nil
    ngx.header.etag = nil
end

local function inject_before_head_close(data)
    local lower = string_lower(data)
    local s, e = string_find(lower, "</head>", 1, true)
    if not s then
        return data, false
    end
    local original_tag = string_sub(data, s, e)
    local replaced = string_sub(data, 1, s - 1)
        .. WATCH_SCRIPT_TAG
        .. original_tag
        .. string_sub(data, e + 1)
    return replaced, true
end

-- Called during body_filter_by_lua.
-- Streams chunks with a tiny 16-byte overlap until the first `</head>` is
-- rewritten, then passes all remaining chunks through untouched.
function M.body_filter()
    local ngx = _G.ngx
    local ctx = ngx.ctx
    if not ctx or not ctx.owa_inject_slo_watch or ctx.owa_slo_injected then
        return
    end

    local chunk = ngx.arg[1]
    local eof   = ngx.arg[2]

    local data = (ctx.owa_slo_tail or "") .. (chunk or "")

    if eof then
        ctx.owa_slo_tail = nil
        if data ~= "" then
            local replaced, did_inject = inject_before_head_close(data)
            ctx.owa_slo_injected = did_inject
            ngx.arg[1] = replaced
        else
            ngx.arg[1] = ""
        end
        ngx.arg[2] = true
        return
    end

    if data == "" then
        ngx.arg[1] = nil
        return
    end

    local replaced, did_inject = inject_before_head_close(data)
    if did_inject then
        ctx.owa_slo_injected = true
        ctx.owa_slo_tail = nil
        ngx.arg[1] = replaced
        return
    end

    if #data <= HEAD_OVERLAP then
        ctx.owa_slo_tail = data
        ngx.arg[1] = nil
    else
        local cut = #data - HEAD_OVERLAP
        ngx.arg[1] = string_sub(data, 1, cut)
        ctx.owa_slo_tail = string_sub(data, cut + 1)
    end
end

return M
