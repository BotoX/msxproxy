-- msxauth.lua

-- Modules
local authorization = require("authorization")
local config        = require("config")
local keycloak      = require("keycloak")
local s4u2api       = require("s4u2api")
local resty_sha256  = require("resty.sha256")
local resty_aes     = require("resty.aes")
local openssl_mac   = require("resty.openssl.mac")
local resty_string  = require("resty.string")
local resty_jwt     = require("resty.jwt")
local resty_openidc = require("resty.openidc")
local resty_lock    = require("resty.lock")
local cjson         = require("cjson")
local bit           = require("bit")
local ratelimit     = require("ratelimit")
local metrics       = require("metrics")

-- Locals for performance
local ngx           = ngx
local tostring      = tostring
local tonumber      = tonumber
local string_sub    = string.sub
local string_lower  = string.lower
local string_format = string.format
local string_match  = string.match
local string_find   = string.find
local band, bor     = bit.band, bit.bor
local min, max      = math.min, math.max

-- Configuration / secrets (loaded from openresty/lua/config.lua)
local MSX_TENANT_ID      = config.oidc.msx_tenant_id
local OIDC_MSX           = "https://sts.windows.net/" .. MSX_TENANT_ID .. "/"
local OIDC_LOCAL         = config.oidc.local_issuer:gsub("/+$", "")
local OIDC_AUDIENCE      = config.oidc.audience
local OIDC_LEEWAY        = max(0, tonumber(config.oidc.leeway) or 60)
local AUTH_CLIENT_ID     = config.oidc.direct_grant.client_id
local AUTH_CLIENT_SECRET = config.oidc.direct_grant.client_secret
local AUTH_TIMEOUT       = config.oidc.direct_grant.timeout or 5000

local HOST_WEBMAIL       = config.hosts.webmail
local HOST_EXCHANGE      = config.hosts.exchange
local HOST_AUTODISCOVER  = config.hosts.autodiscover

local MAC_KEY = ngx.decode_base64(config.mac_key_b64 or "")

-- Optional ActiveSync DeviceID enrollment fake server (activesync-enroll)
local AS_ENROLL_CFG      = config.activesync_enroll or {}
local AS_ENROLL_ENABLED  = (AS_ENROLL_CFG.enabled == true)
local AS_ENROLL_TTL      = AS_ENROLL_CFG.cache_ttl or 10

-- Strip internal enrollment header so external clients can never spoof it
ngx.req.set_header("X-Enroll-User", nil)

-- Are we inside the corporate network or VPN?
local is_trustedNetwork = ((ngx.var.is_trustedNetwork or "") == "1")

-- Test users
local is_testIP = ((ngx.var.is_testIP or "") == "1")

-- Is the client talking to the AutoDiscover endpoint?
local is_AutoDiscover = ((ngx.var.is_AutoDiscover or "") ~= "")
local is_AutoDiscoverXML = ((ngx.var.is_AutoDiscover or "") == "xml")
local is_AutoDiscoverJSON = ((ngx.var.is_AutoDiscover or "") == "json")
local is_AutoDiscoverSVC = ((ngx.var.is_AutoDiscover or "") == "svc")

local is_RPC = ((ngx.var.is_RPC or "") == "1")

-- Check if the client connection is NTLM-pinned to exchange_upstream for the current $ntlm_key
local function is_exchange_pinned()
    return (ngx.var.ntlm_pinned_exchange_upstream or "") ~= ""
end

local bearer_local = ((ngx.var.bearer_local or "") == "1")

local AUTH_BEARER_MSX = 1
local AUTH_BEARER_LOCAL = 2
local AUTH_NTLM = 4
local AUTH_BASIC = 8

local CHALLENGES = {
    bearer_msx = 'Bearer client_id="00000002-0000-0ff1-ce00-000000000000", trusted_issuers="00000001-0000-0000-c000-000000000000@' .. MSX_TENANT_ID .. '", token_types="app_asserted_user_v1 service_asserted_app_v1", authorization_uri="https://login.windows.net/common/oauth2/authorize"',
    bearer_local = 'Bearer client_id="not_implemented", authorization_uri="' .. OIDC_LOCAL .. '/protocol/openid-connect/auth"',
    basic  = 'Basic realm="%s"',
    negotiate = 'Negotiate',
    ntlm = 'NTLM'
}

local function string_startswith(str, start)
   return string_sub(str, 1, #start) == start
end

local function abort(status, auth, msg, failed)
    ngx.status = status

    if status == 401 or status == 403 then
        ngx.var.ntlm_key = ""
    end

    ngx.log(ngx.ERR, "abort(" .. (status or "") .. "," .. (auth or "") .. "," .. (msg or "") .. ")")

    if failed then
        local banned, retry_after = ratelimit.on_failure(ngx.var.remote_addr)
        if banned then
            local retry_str = tostring(math.ceil(retry_after))
            ngx.status = 429
            ngx.header["Retry-After"] = retry_str
            ngx.header.content_type = "text/plain"
            ngx.say("Too many failed attempts. Try again in " .. retry_str .. " seconds.")
            return ngx.exit(429)
        end
    end

    if status == 401 and auth then
        local auth_headers = {}
        if band(auth, AUTH_BEARER_MSX) ~= 0 then
            table.insert(auth_headers, CHALLENGES.bearer_msx)
        end
        if band(auth, AUTH_BEARER_LOCAL) ~= 0 then
            table.insert(auth_headers, CHALLENGES.bearer_local)
        end
        if band(auth, AUTH_NTLM) ~= 0 then
            table.insert(auth_headers, CHALLENGES.negotiate)
            table.insert(auth_headers, CHALLENGES.ntlm)
        end
        if band(auth, AUTH_BASIC) ~= 0 then
            local basic_auth = string_format(CHALLENGES.basic, ngx.var.host)
            table.insert(auth_headers, basic_auth)
        end
        ngx.header["WWW-Authenticate"] = auth_headers
    end

    if msg then
        ngx.header.content_type = "text/plain"
        ngx.say(msg)
    end

    return ngx.exit(status)
end

-- User-Agent parsing
local ua = ngx.var.http_user_agent or ""

--
if false then
    local req = {}
    req["host"] = ngx.var.host
    req["uri"] = ngx.var.uri
    req["headers"] = ngx.req.get_headers()
    req["time"] = ngx.req.start_time()
    req["method"] = ngx.req.get_method()
    req["get_args"] = ngx.req.get_uri_args()
    ngx.req.read_body()

    ngx.log(ngx.CRIT, cjson.encode(req));
    ngx.log(ngx.CRIT, ngx.req.get_body_data(2048));
end
--

-- Skype for Business
local ua_Skype = string_find(ua, "Skype for Business", 1, true) or string_startswith(ua, "Yealink")
if ua_Skype and is_trustedNetwork then
    return
end

if is_AutoDiscoverSVC and is_trustedNetwork then
    return
end

-- Microsoft Office/Outlook
local ua_Microsoft = string_startswith(ua, "Microsoft ") or string_startswith(ua, "ExchangeServicesClient") or ua == "MSRPC"
local ua_MacOutlook = string_startswith(ua, "MacOutlook")

local ModernAuth = not (is_RPC or ua_Microsoft or ua_MacOutlook or ua_Skype)
if ModernAuth then
    ngx.header["X-OAuth-Enabled"] = "True"
    ngx.var.ModernAuth = "1"
end

if is_AutoDiscoverXML then
    local ua_Thunderbird = string_find(ua, "Thunderbird", 1, true)
    if ua_Thunderbird then
        ngx.status = 200
        ngx.header.content_type = 'text/xml; charset=utf-8'
        ngx.say([[<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
    </Account>
  </Response>
</Autodiscover>]])
        return ngx.exit(ngx.HTTP_OK)
    end
end

if is_AutoDiscoverJSON then
    local raw_proto = ngx.var.arg_protocol
    ngx.header.content_type = "application/json; charset=utf-8"

    if (raw_proto or "") == "" then
        ngx.status = ngx.HTTP_BAD_REQUEST
        ngx.say([[{"ErrorCode":"MandatoryParameterMissing","ErrorMessage":"A valid value must be provided for the query parameter \u0027Protocol\u0027"}]])
        return ngx.exit(ngx.HTTP_BAD_REQUEST)
    end

    local proto_key = string_lower(raw_proto)
    local target_host = (ModernAuth or is_testIP) and HOST_WEBMAIL or HOST_EXCHANGE
    local templates = {
        default        = [[{"Protocol":"%s","Url":"https://]] .. target_host .. [[/api"}]],
        ews            = [[{"Protocol":"%s","Url":"https://]] .. target_host .. [[/EWS/Exchange.asmx"}]],
        activesync     = [[{"Protocol":"%s","Url":"https://]] .. target_host .. [[/Microsoft-Server-ActiveSync"}]],
        autodiscoverv1 = [[{"Protocol":"%s","Url":"https://]] .. HOST_AUTODISCOVER .. [[/autodiscover/autodiscover.xml"}]]
    }

    local template = templates[proto_key] or templates.default
    local response = string_format(template, raw_proto)

    ngx.say(response)
    return ngx.exit(ngx.HTTP_OK)
end

-- Check if ip address is banned (before is_pinned so banned IPs cannot reuse pinned sockets)
local banned, retry_after = ratelimit.check(ngx.var.remote_addr)
if banned then
    metrics.inc("msxproxy_auth_total", { method = "any", result = "429" })
    local retry_str = tostring(math.ceil(retry_after))
    ngx.header["Retry-After"] = retry_str
    return abort(429, nil, "Too many failed attempts. Try again in " .. retry_str .. " seconds.")
end

-- Authorization Header
local auth_method, auth_payload = authorization.split_header(ngx.var.http_authorization)

-- Skip re-auth logic only for already-pinned trusted-network NTLM/Negotiate passthrough
-- connections (unkeyed pins). Keyed pins (Basic/Bearer) are validated against $ntlm_key below.
if is_trustedNetwork and (auth_method == nil or auth_method == "ntlm" or auth_method == "negotiate") then
    if is_exchange_pinned() then
        metrics.inc("msxproxy_auth_total", { method = "pinned", result = "ok" })
        return
    end
end

-- Basic Auth = Mail Password
local auth_flags = AUTH_BASIC

-- NTLM/Negotiate within trusted networks
if is_trustedNetwork and not ModernAuth then
    auth_flags = bor(auth_flags, AUTH_NTLM)
end

-- Bearer if client requests it
if auth_method == "bearer" and ModernAuth then
--  local ua_Apple = string_find(ua, "Mac OS X", 1, true) or (string_find(ua, "Mail", 1, true) == 1 and string_find(ua, "Darwin", 1, true))
    auth_flags = bor(auth_flags, AUTH_BEARER_MSX)
end

if (auth_method or "") == "" then
    return abort(401, auth_flags, "Unauthorized: No credentials")
end

if (auth_payload or "") == "" then
    return abort(401, auth_flags, "Unauthorized: empty auth payload")
end

--
-- Authorization: Bearer
--
if auth_method == "bearer" then
    local jwt_obj = resty_jwt:load_jwt(auth_payload)
    if not jwt_obj.valid then
        return abort(401, auth_flags, "Unauthorized: Invalid JWT", false)
    end
    local jwt_iss = jwt_obj.payload["iss"]

    -- Our Microsoft tenant (Entra ID) issued this token ->
    if jwt_iss == OIDC_MSX then
        local opts = {
            discovery = OIDC_MSX:gsub("/+$", "") .. "/.well-known/openid-configuration",
            token_signing_alg_values_expected = { "RS256" },
            accept_unsupported_alg = false,
            iat_slack = OIDC_LEEWAY,
            introspection_enable_negative_cache = true,
            cache_segment = "msxauth:msx"
        }
        local res, err = resty_openidc.bearer_jwt_verify(opts)

        if err then
            metrics.inc("msxproxy_auth_total", { method = "bearer_msx", result = "401" })
            return abort(401, auth_flags, "Unauthorized:" .. err, false)
        end

        -- Microsoft issued JWT is valid, passthrough to exchange.
        metrics.inc("msxproxy_auth_total", { method = "bearer_msx", result = "ok" })
        return
    end

    -- Our on-premise OIDC IdP (Keycloak) issued this token ->
    if jwt_iss == OIDC_LOCAL then
        local opts = {
            discovery = OIDC_LOCAL:gsub("/+$", "") .. "/.well-known/openid-configuration",
            token_signing_alg_values_expected = { "RS256" },
            accept_unsupported_alg = false,
            iat_slack = OIDC_LEEWAY,
            introspection_enable_negative_cache = true,
            cache_segment = "msxauth:uni"
        }
        local res, err, access_token = resty_openidc.bearer_jwt_verify(opts)

        if err then
            metrics.inc("msxproxy_auth_total", { method = "bearer_local", result = "401" })
            return abort(401, auth_flags, "Unauthorized:" .. err, false)
        end

        local upn = res.krb5_principal
        if not upn then
            metrics.inc("msxproxy_auth_total", { method = "bearer_local", result = "500" })
            return abort(500, nil, "Internal Server Error.\nkrb5_principal not found in claims.")
        end

        ngx.var.ntlm_key = "bearer:" .. upn
        if is_exchange_pinned() then
            ngx.req.set_header("Authorization", "")
            metrics.inc("msxproxy_auth_total", { method = "pinned", result = "ok" })
            return
        end

        s4u2api.impersonate(upn, access_token)
        metrics.inc("msxproxy_auth_total", { method = "bearer_local", result = "ok" })
        return
    end

    metrics.inc("msxproxy_auth_total", { method = "bearer", result = "401" })
    return abort(401, auth_flags, "Unauthorized: Unknown Issuer\niss: " .. tostring(jwt_iss), false)
end


--
-- Authorization: Negotiate / NTLM
--
if auth_method == "negotiate" or auth_method == "ntlm" then
    -- Passthrough legacy auth to exchange on trusted networks
    if is_trustedNetwork then
        metrics.inc("msxproxy_auth_total", { method = "ntlm", result = "ok" })
        return
    end

    metrics.inc("msxproxy_auth_total", { method = "ntlm", result = "403" })
    return abort(403, nil, "Legacy authentication not allowed from this network.")
end


--
-- Authorization: Basic
--
local username, password, err = authorization.basic(auth_payload)
if not username or not password then
    return abort(401, auth_flags, "Unauthorized: " .. err)
end

local is_ActiveSync = (string_lower(ngx.var.uri or "") == "/microsoft-server-activesync")
local is_activesync_enroll = (AS_ENROLL_ENABLED and is_ActiveSync)
local as_device_id   = is_activesync_enroll and (ngx.var.arg_DeviceId or ngx.var.arg_deviceid or "") or ""
local as_device_type = is_activesync_enroll and (ngx.var.arg_DeviceType or ngx.var.arg_devicetype or "") or ""

local function enc_and_cache_keys(trustedNetwork, username, password, asEnroll, deviceId, deviceType)
    local mac, err = openssl_mac.new(MAC_KEY, "HMAC", nil, "sha256")
    if not mac then
        return nil, nil, err
    end

    mac:update(trustedNetwork and "T" or "t")
    mac:update("\0")
    mac:update(asEnroll and "E" or "e")
    mac:update("\0")
    mac:update(asEnroll and (deviceId or "") or "")
    mac:update("\0")
    mac:update(asEnroll and (deviceType or "") or "")
    mac:update("\0")
    mac:update(username)
    mac:update("\0")
    mac:update(password)
    mac:update("\0")

    local raw_mac, err = mac:final()
    if not raw_mac then
        return nil, nil, err
    end

    local enc_key = resty_sha256:new()
    enc_key:update(raw_mac)
    enc_key:update("encryption_key")
    enc_key = enc_key:final()

    local cache_key = resty_sha256:new()
    cache_key:update(raw_mac)
    cache_key:update("cache_key")
    cache_key = cache_key:final()
    cache_key = resty_string.to_hex(cache_key)

    return enc_key, cache_key, nil
end

local cache = ngx.shared.auth_cache
local enc_key, cache_key, err = enc_and_cache_keys(
    is_trustedNetwork,
    username,
    password,
    is_activesync_enroll,
    as_device_id,
    as_device_type
)

if not enc_key or not cache_key or err then
    ngx.log(ngx.ERR, "Failed to generate security keys: ", err)
    return abort(500, nil, "Internal Server Error.")
end

-- Bind NTLM upstream pin to this credential fingerprint; reuse if already pinned for same credentials
ngx.var.ntlm_key = "basic:" .. cache_key
if is_exchange_pinned() then
    ngx.req.set_header("Authorization", "")
    metrics.inc("msxproxy_auth_total", { method = "pinned", result = "ok" })
    return
end

-- Create AES object using enc_key
-- Note: resty.aes automatically handles salt generation and prepending
local aes_obj, err = resty_aes:new(enc_key)
if not aes_obj then
    ngx.log(ngx.ERR, "Failed to init AES for decryption: ", err)
    return abort(500, nil, "Internal Server Error.")
end

local api_json
local api_obj
local cached = false
local api_lock
local api_locked

-- Helper function to attempt cache lookup and decryption
local function get_from_cache(key, aes)
    local encrypted_json = cache:get(key)
    if encrypted_json then
        local json_str = aes:decrypt(encrypted_json)
        if json_str then
            local obj = cjson.decode(json_str)
            return json_str, obj
        else
            ngx.log(ngx.ERR, "Failed to decrypt data. Key mismatch or corrupted cache.")
        end
    end
    return nil, nil
end

local function release_lock()
    if api_lock and api_locked then
        api_lock:unlock()
        api_locked = nil
    end
end

-- 1. Cached: Decrypt json from cache and use it as auth result
api_json, api_obj = get_from_cache(cache_key, aes_obj)
if api_obj then
    cached = true
    metrics.inc("msxproxy_auth_cache_total", { result = "hit" })
end

-- 2. Not cached: lock for cache misses
if not cached then
    api_lock, err = resty_lock:new("locks", {
        timeout = 5,  -- Wait up to 5s for lock
        exptime = 10  -- Lock expires automatically after 10s if process dies
    })

    if api_lock then
        api_locked, err = api_lock:lock("msxauth:" .. cache_key)
    end

    if api_locked then
        -- 3. Double-Check Cache (Another request might have populated it while we waited)
        api_json, api_obj = get_from_cache(cache_key, aes_obj)
        if api_obj then
            cached = true
            release_lock()
        end
    else
        ngx.log(ngx.WARN, "Failed to acquire lock for ", cache_key, ": ", err)
    end
end

-- 4. Really not cached: validate credentials via Keycloak Direct Grant ONCE
if not cached then
    metrics.inc("msxproxy_auth_cache_total", { result = "miss" })
    local kc_opts = {}
    if ua ~= "" then
        kc_opts.user_agent = ua
    end
    if is_activesync_enroll then
        kc_opts.activesync_enroll = true
        kc_opts.device_id         = as_device_id
        kc_opts.device_type       = as_device_type
    end
    api_obj = keycloak.authenticate_basic({
        discovery     = OIDC_LOCAL .. "/.well-known/openid-configuration",
        audience      = OIDC_AUDIENCE,
        leeway        = OIDC_LEEWAY,
        client_id     = AUTH_CLIENT_ID,
        client_secret = AUTH_CLIENT_SECRET,
        cache_segment = "msxauth:uni",
        timeout       = AUTH_TIMEOUT,
    }, username, password, ngx.var.remote_addr, is_trustedNetwork, kc_opts)

    api_json = cjson.encode(api_obj)
end

local impersonate = api_obj["impersonate"]
if impersonate then
    -- Cache impersonate result
    if not cached then
        local ttl = (impersonate["exp"] or 0) - ngx.time()
        if ttl > 0 then
            ttl = min(ttl, 3600)
            local encrypted_json = aes_obj:encrypt(api_json)
            local ok, err = cache:set(cache_key, encrypted_json, ttl)
            if not ok then
                ngx.log(ngx.ERR, "Failed to store encrypted data in cache: ", err)
            end
        end

        release_lock()
        ratelimit.on_success(ngx.var.remote_addr)
    end

    s4u2api.impersonate(impersonate["upn"], impersonate["jwt"])
    metrics.inc("msxproxy_auth_total", { method = "basic", result = "ok" })
    return

elseif api_obj["enroll"] then
    local enroll_ = api_obj["enroll"]
    -- Short cache TTL covers the multi-request ActiveSync sync handshake
    -- without delaying real mail access after the user enrolls their device.
    if not cached then
        local ttl = (enroll_["exp"] or 0) - ngx.time()
        if ttl > 0 then
            ttl = min(ttl, AS_ENROLL_TTL)
            local encrypted_json = aes_obj:encrypt(api_json)
            local ok, err = cache:set(cache_key, encrypted_json, ttl)
            if not ok then
                ngx.log(ngx.ERR, "Failed to store encrypted enroll data in cache: ", err)
            end
        end

        release_lock()
        ratelimit.on_success(ngx.var.remote_addr)
    end

    local user_payload = cjson.encode({
        subject = enroll_["subject"] or username,
        email   = enroll_["email"] or "",
        name    = enroll_["name"] or "",
    })
    ngx.req.set_header("Authorization", nil)
    ngx.req.set_header("X-Enroll-User", ngx.encode_base64(user_payload))
    metrics.inc("msxproxy_auth_total", { method = "basic", result = "enroll" })
    return ngx.exec("@activesync_enroll")

elseif api_obj["abort"] then
    local abort_ = api_obj["abort"]
    -- Cache abort result
    if not cached then
        local ttl = (abort_["exp"] or 0) - ngx.time()
        if ttl > 0 then
            ttl = min(ttl, 3600)
            local encrypted_json = aes_obj:encrypt(api_json)
            local ok, err = cache:set(cache_key, encrypted_json, ttl)
            if not ok then
                ngx.log(ngx.ERR, "Failed to store encrypted data in cache: ", err)
            end
        end

        release_lock()
    end

    metrics.inc("msxproxy_auth_total", { method = "basic", result = tostring(abort_["code"]) })
    return abort(abort_["code"], auth_flags, abort_["msg"], (not cached and abort_["code"] == 401))
end

release_lock()
ngx.log(ngx.ERR, "Auth unhandled response: ", api_json)
return abort(500, nil, "Internal Server Error.\nUnhandled Auth State")
