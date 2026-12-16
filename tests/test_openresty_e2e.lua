-- test_openresty_e2e.lua
--
-- End-to-end execution tests of openresty/lua/msxauth.lua and openresty/lua/owaauth.lua
-- under a full mocked OpenResty ngx runtime.
--
-- Exercises actual request dispatch, security boundaries, cache isolation between
-- trusted/untrusted networks, pinned socket header stripping, rate-limit interaction,
-- Bearer issuer routing, Autodiscover, and OWA session handling.

local root = arg[0]:match("^(.*)/tests/test_openresty_e2e%.lua$") or "."
package.path = root .. "/openresty/lua/?.lua;" .. package.path

local b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local function encode_base64(data)
    return ((data:gsub('.', function(x)
        local r, b = '', x:byte()
        for i = 8, 1, -1 do r = r .. (b % 2 ^ i - b % 2 ^ (i - 1) > 0 and '1' or '0') end
        return r
    end) .. '0000'):gsub('%d%d%d?%d?%d?%d?', function(x)
        if #x < 6 then return '' end
        local c = 0
        for i = 1, 6 do c = c + (x:sub(i, i) == '1' and 2 ^ (6 - i) or 0) end
        return b64chars:sub(c + 1, c + 1)
    end) .. ({ '', '==', '=' })[#data % 3 + 1])
end

local function decode_base64(data)
    if type(data) ~= "string" then return nil end
    data = data:gsub("%s+", "")
    if #data % 4 ~= 0 then return nil end
    if data:match("[^A-Za-z0-9+/=]") then return nil end
    local out = {}
    for i = 1, #data, 4 do
        local a, b, c, d = data:sub(i,i), data:sub(i+1,i+1), data:sub(i+2,i+2), data:sub(i+3,i+3)
        local ia = (b64chars:find(a, 1, true) or 1) - 1
        local ib = (b64chars:find(b, 1, true) or 1) - 1
        local ic = c == "=" and 0 or ((b64chars:find(c, 1, true) or 1) - 1)
        local id = d == "=" and 0 or ((b64chars:find(d, 1, true) or 1) - 1)
        local n = ia * 262144 + ib * 4096 + ic * 64 + id
        table.insert(out, string.char(math.floor(n / 65536) % 256))
        if c ~= "=" then table.insert(out, string.char(math.floor(n / 256) % 256)) end
        if d ~= "=" then table.insert(out, string.char(n % 256)) end
    end
    return table.concat(out)
end

-- Simple deterministic JSON encode/decode for test tables (supports nested objects/strings/numbers/bools)
local function json_encode(v)
    local t = type(v)
    if t == "string" then return string.format("%q", v)
    elseif t == "number" or t == "boolean" then return tostring(v)
    elseif t == "table" then
        local parts = {}
        for k, val in pairs(v) do
            table.insert(parts, string.format("%q:%s", tostring(k), json_encode(val)))
        end
        table.sort(parts)
        return "{" .. table.concat(parts, ",") .. "}"
    end
    return "null"
end

-- Store round-tripped objects by JSON string so decode returns exact tables
local json_registry = {}
local mock_cjson = {
    encode = function(obj)
        local s = json_encode(obj)
        json_registry[s] = obj
        return s
    end,
    decode = function(s)
        return json_registry[s]
    end,
}

local fake_now = 1700000000
local function make_shared_dict()
    local store = {}
    local dict = {}
    function dict:get(k)
        local e = store[k]
        if not e then return nil, nil end
        if e.exp and e.exp <= fake_now then store[k] = nil; return nil, nil end
        return e.val, e.flags
    end
    function dict:set(k, v, ttl, flags)
        store[k] = { val = v, flags = flags or 0, exp = (ttl and ttl > 0) and (fake_now + ttl) or nil }
        return true, nil, false
    end
    function dict:add(k, v, ttl, flags)
        if self:get(k) ~= nil then
            return false, "exists", false
        end
        return self:set(k, v, ttl, flags)
    end
    function dict:incr(k, delta, init, init_ttl)
        local cur = self:get(k)
        if cur == nil then
            if init == nil then return nil, "not found" end
            local nv = init + delta
            self:set(k, nv, init_ttl, 0)
            return nv, nil
        end
        store[k].val = store[k].val + delta
        return store[k].val, nil
    end
    function dict:delete(k) store[k] = nil end
    function dict:get_keys()
        local ks = {}
        for k in pairs(store) do if self:get(k) ~= nil then table.insert(ks, k) end end
        return ks
    end
    function dict:_clear() store = {} end
    return dict
end

-- Sentinel exception thrown by ngx.exit() / ngx.exec() to accurately halt script execution like OpenResty
local EXIT_TAG = {}
local function make_ngx(vars)
    local req_headers = {}
    if vars._req_headers then
        for k, v in pairs(vars._req_headers) do
            req_headers[k] = v
        end
    end
    local cleared_req_headers = {}
    local resp_headers = {}
    local body_chunks = {}
    local exited_code = nil
    local exec_target = nil
    local redirect_target = nil
    local uri_args = vars._uri_args or {}
    local post_args = vars._post_args or {}
    local method = vars._method or "GET"

    local n
    local ntlm_conn = vars._ntlm_conn -- optional stateful { pins = { [upstream] = key } }
    local req_ntlm_key = nil
    local req_has_ntlm_key = false
    local var_proxy = setmetatable({}, {
        __index = function(_, k)
            if ntlm_conn then
                local up = k:match("^ntlm_pinned_(.+)$")
                if up then
                    local pinned_key = ntlm_conn.pins[up]
                    if pinned_key ~= nil and pinned_key == (req_ntlm_key or "") then
                        return "42"
                    end
                    return ""
                elseif k == "ntlm_key" then
                    if req_has_ntlm_key then return req_ntlm_key or "" end
                    return ""
                end
            end
            return vars[k]
        end,
        __newindex = function(_, k, v)
            if k == "ntlm_key" then
                req_has_ntlm_key = true
                req_ntlm_key = (v == nil) and "" or tostring(v)
                vars[k] = req_ntlm_key
                if ntlm_conn and req_ntlm_key == "" then
                    for up, pk in pairs(ntlm_conn.pins) do
                        if pk ~= "" then
                            ntlm_conn.pins[up] = nil
                        end
                    end
                end
            else
                vars[k] = v
            end
        end,
    })

    n = {
        ERR = 4, WARN = 5, INFO = 7, ALERT = 2, CRIT = 2,
        HTTP_OK = 200, HTTP_NO_CONTENT = 204, HTTP_MOVED_TEMPORARILY = 302,
        HTTP_BAD_REQUEST = 400, HTTP_UNAUTHORIZED = 401,
        HTTP_NOT_ALLOWED = 405, HTTP_INTERNAL_SERVER_ERROR = 500,
        HTTP_SERVICE_UNAVAILABLE = 503,
        status = 200,
        var = var_proxy,
        ctx = {},
        arg = {},
        header = resp_headers,
        shared = _G._TEST_SHARED,
        time = function() return fake_now end,
        log = function() end,
        decode_base64 = decode_base64,
        encode_base64 = encode_base64,
        encode_args = function(t) return "" end,
        say = function(s) table.insert(body_chunks, tostring(s) .. "\n"); return 1 end,
        print = function(s) table.insert(body_chunks, tostring(s)); return 1 end,
        exit = function(code)
            exited_code = code
            error({ tag = EXIT_TAG, code = code })
        end,
        exec = function(target)
            exec_target = target
            error({ tag = EXIT_TAG, exec = target })
        end,
        redirect = function(target, status)
            redirect_target = target
            exited_code = status or 302
            n.status = exited_code
            error({ tag = EXIT_TAG, redirect = target, code = exited_code })
        end,
        req = {
            set_header = function(k, v) req_headers[k] = v end,
            clear_header = function(k) cleared_req_headers[k] = true; req_headers[k] = nil end,
            get_headers = function() return req_headers end,
            get_uri_args = function() return uri_args end,
            get_method = function() return method end,
            read_body = function() end,
            get_post_args = function() return post_args, nil end,
        },
        _state = function()
            return {
                exited = exited_code,
                exec_target = exec_target,
                redirect_target = redirect_target,
                status = n.status,
                ctx = n.ctx,
                vars = vars,
                resp_headers = resp_headers,
                req_headers = req_headers,
                cleared_req_headers = cleared_req_headers,
                body = table.concat(body_chunks),
            }
        end,
    }
    return n
end

_G._TEST_SHARED = {
    auth_cache    = make_shared_dict(),
    auth_failures = make_shared_dict(),
    metrics       = make_shared_dict(),
    locks         = make_shared_dict(),
    owa_revoked   = make_shared_dict(),
}
_G.ngx = make_ngx({})

-- Deterministic hash / MAC / AES mocks (key-sensitive so wrong password NEVER decrypts!)
package.loaded["cjson"] = mock_cjson
package.loaded["cjson.safe"] = mock_cjson
package.loaded["resty.string"] = {
    to_hex = function(s)
        return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
    end,
}
package.loaded["resty.sha256"] = {
    new = function()
        local buf = {}
        return {
            update = function(_, s) table.insert(buf, s) end,
            final  = function() return "SHA(" .. table.concat(buf, "|") .. ")" end,
        }
    end,
}
package.loaded["resty.openssl.mac"] = {
    new = function(key)
        local buf = { tostring(key) }
        return {
            update = function(_, s) table.insert(buf, s) end,
            final  = function() return "MAC(" .. table.concat(buf, "|") .. ")" end,
        }
    end,
}
package.loaded["resty.aes"] = {
    new = function(_, key)
        return {
            encrypt = function(_, pt) return key .. "::ENC::" .. pt end,
            decrypt = function(_, ct)
                local prefix = key .. "::ENC::"
                if ct:sub(1, #prefix) == prefix then
                    return ct:sub(#prefix + 1)
                end
                return nil
            end,
        }
    end,
}
package.loaded["resty.lock"] = {
    new = function()
        return {
            lock   = function() return 0, nil end,
            unlock = function() return true, nil end,
        }
    end,
}
package.loaded["config"] = {
    hosts = {
        webmail      = "webmail.uni-graz.at",
        exchange     = "email.uni-graz.at",
        autodiscover = "autodiscover.uni-graz.at",
    },
    oidc = {
        msx_tenant_id = "a7c865db-16d5-4de3-8c05-b1e99d713376",
        local_issuer  = "https://login.uni-graz.at/auth/realms/UniGraz",
        audience      = "https_webmail.uni-graz.at",
        direct_grant  = {
            client_id     = "https_webmail.uni-graz.at_DirectGrant",
            client_secret = "test_direct_grant_secret",
            timeout       = 5000,
        },
        owa = {
            client_id      = "https_webmail.uni-graz.at",
            client_secret  = "test_owa_secret",
            redirect_uri   = "/owa/redirect_uri",
            logout_path    = "/owa/logout",
            session_secret = "test_session_secret",
        },
    },
    mac_key_b64 = encode_base64("0123456789abcdef0123456789abcdef"),
    s4u2api = { host = "127.0.0.1", port = 7777, spn = "http", timeout = 5000 },
}

-- Controllable mocks for s4u2api, keycloak, resty.jwt, resty.openidc
local impersonate_calls = {}
package.loaded["s4u2api"] = {
    impersonate = function(upn, jwt)
        table.insert(impersonate_calls, { upn = upn, jwt = jwt })
    end,
}

local kc_calls = 0
local kc_handler = nil
package.loaded["keycloak"] = {
    authenticate_basic = function(cfg, u, p, ip, trusted, opts)
        kc_calls = kc_calls + 1
        return kc_handler(cfg, u, p, ip, trusted, opts)
    end,
}

local mock_jwt_loaded = { valid = true, payload = {} }
package.loaded["resty.jwt"] = {
    load_jwt = function(_, tok) return mock_jwt_loaded end,
}

local mock_bearer_verify = nil
local mock_owa_auth = nil
local mock_discovery_doc = { issuer = "https://login.uni-graz.at/auth/realms/UniGraz" }
local mock_jwt_verify = nil
package.loaded["resty.openidc"] = {
    bearer_jwt_verify = function(opts) return mock_bearer_verify(opts) end,
    authenticate = function(opts, target, unauth, sess_opts) return mock_owa_auth(opts, sess_opts) end,
    get_discovery_doc = function(opts) return mock_discovery_doc, nil end,
    jwt_verify = function(tok, opts) return mock_jwt_verify(tok, opts) end,
}

local msxauth_chunk = assert(loadfile(root .. "/openresty/lua/msxauth.lua"))
local owaauth_chunk = assert(loadfile(root .. "/openresty/lua/owaauth.lua"))

local function run_script(chunk, vars)
    impersonate_calls = {}
    local n = make_ngx(vars)
    _G.ngx = n
    -- Reload ratelimit/metrics? They capture ngx in upvalues; update _G.ngx is not enough if cached!
    -- Clear modules that capture `local ngx = ngx` so they pick up the fresh per-request ngx mock.
    package.loaded["ratelimit"] = nil
    package.loaded["metrics"] = nil
    local ok, err = pcall(chunk)
    if not ok then
        if type(err) == "table" and err.tag == EXIT_TAG then
            return n._state(), impersonate_calls
        end
        error(err)
    end
    return n._state(), impersonate_calls
end

local passed = 0
local function check(name, cond, msg)
    if not cond then
        error("[FAIL] " .. name .. (msg and (": " .. msg) or ""), 2)
    end
    passed = passed + 1
    print("[PASS] " .. name)
end

-- ── 1. Unauthenticated 401 & WWW-Authenticate challenges ─────────────────────
do
    local st = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.10",
        host = "webmail.uni-graz.at",
        http_user_agent = "AppleMail/1.0",
    })
    check("unauth external -> 401 Basic only",
        st.exited == 401 and #st.resp_headers["WWW-Authenticate"] == 1
        and st.resp_headers["WWW-Authenticate"][1]:find('Basic realm="webmail.uni-graz.at"', 1, true) ~= nil)

    local st2 = run_script(msxauth_chunk, {
        remote_addr = "10.1.2.3",
        is_trustedNetwork = "1",
        host = "webmail.uni-graz.at",
        http_user_agent = "Microsoft Office/16.0",
    })
    check("unauth trusted Outlook -> 401 with Negotiate, NTLM, Basic",
        st2.exited == 401 and #st2.resp_headers["WWW-Authenticate"] == 3)
end

-- ── 2. External NTLM / Negotiate smuggling blocked (403) ─────────────────────
for _, hdr in ipairs({ "NTLM dHlwZTE=", "nTlM dHlwZTE=", "Negotiate dGlja2V0" }) do
    local st, imp = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.10",
        is_trustedNetwork = "0",
        http_authorization = hdr,
        http_user_agent = "curl/8.0",
    })
    check("external " .. hdr .. " -> 403", st.exited == 403 and #imp == 0)
end

-- ── 3. Trusted vs Untrusted Basic auth_cache isolation ───────────────────────
do
    _G._TEST_SHARED.auth_cache:_clear()
    _G._TEST_SHARED.auth_failures:_clear()
    kc_calls = 0

    kc_handler = function(cfg, u, p, ip, trusted)
        if trusted then
            return { impersonate = { upn = "alice@UNI.AT", jwt = "tok_internal", aud = cfg.audience, exp = fake_now + 600 } }
        else
            return { abort = { code = 403, msg = "Insufficient authentication: use special mail password", exp = fake_now + 60 } }
        end
    end

    local basic_alice = "Basic " .. encode_base64("alice:RegularPassword!")

    -- Login from trusted network succeeds and populates auth_cache
    local st_in, imp_in = run_script(msxauth_chunk, {
        remote_addr = "10.0.0.5",
        is_trustedNetwork = "1",
        http_authorization = basic_alice,
        http_user_agent = "GenericClient",
    })
    check("trusted Basic login succeeds & calls s4u2api", st_in.exited == nil and #imp_in == 1 and imp_in[1].upn == "alice@UNI.AT")

    -- SAME credentials from untrusted external network MUST NOT hit internal cache entry!
    local st_ext, imp_ext = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.55",
        is_trustedNetwork = "0",
        http_authorization = basic_alice,
        http_user_agent = "GenericClient",
    })
    check("external Basic with same regular password blocked (403, no cache bleed!)",
        st_ext.exited == 403 and #imp_ext == 0 and kc_calls == 2)

    -- Repeat trusted request hits cache (kc_calls stays 2)
    local st_hit, imp_hit = run_script(msxauth_chunk, {
        remote_addr = "10.0.0.5",
        is_trustedNetwork = "1",
        http_authorization = basic_alice,
        http_user_agent = "GenericClient",
    })
    check("repeat trusted Basic hits encrypted cache without calling Keycloak",
        st_hit.exited == nil and #imp_hit == 1 and kc_calls == 2)
end

-- ── 4. Pinned connection header stripping & rate-limit ban enforcement ───────
do
    _G._TEST_SHARED.auth_failures:_clear()

    -- Pinned with Basic header -> strips Authorization before proxy_pass
    local st_pin, imp_pin = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.77",
        ntlm_pinned_exchange_upstream = "42",
        http_authorization = "Basic " .. encode_base64("alice:pw"),
    })
    check("pinned conn strips Basic Authorization header",
        st_pin.exited == nil and st_pin.req_headers["Authorization"] == "" and #imp_pin == 0)

    -- Pinned on trusted network with NTLM/Negotiate header -> preserves Authorization
    for _, hdr in ipairs({ "NTLM dHlwZTM=", "Negotiate dGlja2V0" }) do
        local st_pin_ntlm = run_script(msxauth_chunk, {
            remote_addr = "10.0.0.77",
            is_trustedNetwork = "1",
            ntlm_pinned_exchange_upstream = "42",
            http_authorization = hdr,
        })
        check("trusted pinned conn preserves " .. hdr .. " Authorization header",
            st_pin_ntlm.exited == nil and st_pin_ntlm.req_headers["Authorization"] == nil)
    end

    -- Pinned on untrusted external network with NTLM/Negotiate header -> blocked with 403!
    for _, hdr in ipairs({ "NTLM dHlwZTM=", "Negotiate dGlja2V0" }) do
        local st_pin_ext, imp_pin_ext = run_script(msxauth_chunk, {
            remote_addr = "203.0.113.77",
            is_trustedNetwork = "0",
            ntlm_pinned_exchange_upstream = "42",
            http_authorization = hdr,
        })
        check("untrusted pinned conn blocks " .. hdr .. " with 403",
            st_pin_ext.exited == 403 and #imp_pin_ext == 0)
    end

    -- Trigger 15 fresh 401s (distinct bad passwords so cache misses) -> 15th becomes 429
    kc_handler = function()
        return { abort = { code = 401, msg = "Unauthorized: Incorrect username or password.", exp = fake_now + 60 } }
    end
    local attacker_ip = "198.51.100.99"
    for i = 1, 14 do
        local st_f = run_script(msxauth_chunk, {
            remote_addr = attacker_ip,
            http_authorization = "Basic " .. encode_base64("alice:bad" .. i),
        })
        assert(st_f.exited == 401, "expected 401 on attempt " .. i)
    end
    local st_15 = run_script(msxauth_chunk, {
        remote_addr = attacker_ip,
        http_authorization = "Basic " .. encode_base64("alice:bad15"),
    })
    check("15th Basic auth failure triggers 429 with Retry-After",
        st_15.exited == 429 and st_15.resp_headers["Retry-After"] ~= nil)

    -- Even with ntlm_pinned_exchange_upstream set, banned IP MUST get 429!
    local st_banned_pin = run_script(msxauth_chunk, {
        remote_addr = attacker_ip,
        ntlm_pinned_exchange_upstream = "10",
        http_authorization = "Basic " .. encode_base64("alice:good"),
    })
    check("banned IP blocked with 429 even on pinned socket", st_banned_pin.exited == 429)
end

-- ── 5. Bearer JWT routing (Entra ID vs Keycloak vs Unknown/nil issuer) ───────
do
    -- Unknown/nil issuer -> 401 (no nil concatenation crash!)
    mock_jwt_loaded = { valid = true, payload = {} }
    local st_nil = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.10",
        http_authorization = "Bearer fake.jwt.nil",
    })
    check("Bearer with nil iss returns 401 without crashing", st_nil.exited == 401)

    -- Microsoft Entra ID -> verified & passed through WITHOUT s4u2api
    mock_jwt_loaded = { valid = true, payload = { iss = "https://sts.windows.net/a7c865db-16d5-4de3-8c05-b1e99d713376/" } }
    mock_bearer_verify = function() return { sub = "msxuser" }, nil end
    local st_msx, imp_msx = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.10",
        http_authorization = "Bearer msx.jwt.tok",
    })
    check("Bearer Entra ID passes through without s4u2api", st_msx.exited == nil and #imp_msx == 0)

    -- Local Keycloak JWT -> verified & calls s4u2api.impersonate
    mock_jwt_loaded = { valid = true, payload = { iss = "https://login.uni-graz.at/auth/realms/UniGraz" } }
    mock_bearer_verify = function() return { krb5_principal = "bob@UNI.AT" }, nil, "kc.jwt.tok" end
    local st_kc, imp_kc = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.10",
        http_authorization = "Bearer kc.jwt.tok",
    })
    check("Bearer Keycloak calls s4u2api.impersonate",
        st_kc.exited == nil and #imp_kc == 1 and imp_kc[1].upn == "bob@UNI.AT")
end

-- ── 6. Autodiscover Thunderbird XML must call ngx.exit(200) ──────────────────
do
    local st_tb = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.10",
        is_AutoDiscover = "xml",
        http_user_agent = "Mozilla/5.0 Thunderbird/128.0",
    })
    check("Autodiscover Thunderbird XML exits cleanly with 200 (no proxy_pass fallthrough)",
        st_tb.exited == 200 and st_tb.body:find("<Autodiscover", 1, true) ~= nil)
end

-- ── 7. owaauth.lua end-to-end ────────────────────────────────────────────────
do
    -- Unpinned OWA -> calls s4u2api.impersonate
    mock_owa_auth = function() return { access_token = "owa.tok" }, nil end
    mock_jwt_loaded = { valid = true, payload = { krb5_principal = "carol@UNI.AT" } }
    local st_owa1, imp_owa1 = run_script(owaauth_chunk, { ntlm_pinned_owa_upstream = "" })
    check("owaauth unpinned calls s4u2api.impersonate",
        st_owa1.exited == nil and #imp_owa1 == 1 and imp_owa1[1].upn == "carol@UNI.AT")

    -- Pinned OWA -> strips Authorization & skips s4u2api
    local st_owa2, imp_owa2 = run_script(owaauth_chunk, { ntlm_pinned_owa_upstream = "150" })
    check("owaauth pinned strips Authorization and skips s4u2api",
        st_owa2.exited == nil and st_owa2.req_headers["Authorization"] == "" and #imp_owa2 == 0)

    -- Missing krb5_principal -> 500
    mock_jwt_loaded = { valid = true, payload = {} }
    local st_owa3, imp_owa3 = run_script(owaauth_chunk, { ntlm_pinned_owa_upstream = "" })
    check("owaauth missing krb5_principal returns 500", st_owa3.exited == 500 and #imp_owa3 == 0)

    -- OIDC error -> 500
    mock_owa_auth = function() return nil, "discovery failed" end
    local st_owa4 = run_script(owaauth_chunk, { ntlm_pinned_owa_upstream = "" })
    check("owaauth OIDC error returns 500", st_owa4.exited == 500)

    -- OWA logout rewrite integration (prepare_request called for both pinned & unpinned)
    mock_owa_auth = function() return { access_token = "owa.tok" }, nil end
    mock_jwt_loaded = { valid = true, payload = { krb5_principal = "carol@UNI.AT" } }

    local st_sd = run_script(owaauth_chunk, {
        ntlm_pinned_owa_upstream = "150",
        uri = "/owa/sessiondata.ashx",
        _req_headers = { ["Accept-Encoding"] = "gzip, deflate, br" },
    })
    check("owaauth flags pinned /owa/sessiondata.ashx for logout rewrite & clears Accept-Encoding",
        st_sd.exited == nil
        and st_sd.ctx.owa_rewrite_logout == true
        and st_sd.cleared_req_headers["Accept-Encoding"] == true
        and st_sd.req_headers["Accept-Encoding"] == nil)

    local st_svc = run_script(owaauth_chunk, {
        ntlm_pinned_owa_upstream = "",
        uri = "/owa/shared@uni-graz.at/service.svc",
        _uri_args = { action = "GetOwaUserConfiguration" },
        _req_headers = { ["Accept-Encoding"] = "gzip" },
    })
    check("owaauth flags explicit-logon GetOwaUserConfiguration for logout rewrite",
        st_svc.exited == nil
        and st_svc.ctx.owa_rewrite_logout == true
        and st_svc.cleared_req_headers["Accept-Encoding"] == true)

    local st_find = run_script(owaauth_chunk, {
        ntlm_pinned_owa_upstream = "150",
        uri = "/owa/service.svc",
        _uri_args = { action = "FindItem" },
        _req_headers = { ["Accept-Encoding"] = "gzip" },
    })
    check("owaauth does NOT strip Accept-Encoding on non-config service.svc actions",
        st_find.exited == nil
        and st_find.ctx.owa_rewrite_logout == nil
        and st_find.cleared_req_headers["Accept-Encoding"] == nil
        and st_find.req_headers["Accept-Encoding"] == "gzip")
end

-- ── 8. ActiveSync DeviceID enrollment routing & cache isolation ──────────────
do
    _G._TEST_SHARED.auth_cache:_clear()
    _G._TEST_SHARED.auth_failures:_clear()
    kc_calls = 0

    package.loaded["config"].activesync_enroll = {
        enabled   = true,
        cache_ttl = 10,
    }

    kc_handler = function(cfg, u, p, ip, trusted, opts)
        if opts and opts.activesync_enroll then
            if opts.device_id == "ENROLLED-1" then
                return { impersonate = { upn = "alice@UNI.AT", jwt = "tok_dev", aud = cfg.audience, exp = fake_now + 600 } }
            end
            return {
                enroll = {
                    subject = "alice",
                    email   = "alice@uni-graz.at",
                    name    = "Jürgen Müller",
                    exp     = fake_now + 600,
                }
            }
        end
        return { abort = { code = 403, msg = "Insufficient authentication: use special mail password", exp = fake_now + 60 } }
    end

    local basic_alice = "Basic " .. encode_base64("alice:RegularPassword!")

    -- 8a. Enrolled DeviceId -> impersonate (no exec to @activesync_enroll)
    local st_enr, imp_enr = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.88",
        uri = "/Microsoft-Server-ActiveSync",
        http_authorization = basic_alice,
        arg_DeviceId = "ENROLLED-1",
        arg_DeviceType = "iPhone",
    })
    check("enrolled ActiveSync DeviceId impersonates cleanly",
        st_enr.exited == nil and st_enr.exec_target == nil and #imp_enr == 1 and kc_calls == 1)

    -- 8b. Unenrolled DeviceId with SAME user+password -> MUST NOT hit Device 1's cache!
    local st_new, imp_new = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.88",
        uri = "/Microsoft-Server-ActiveSync",
        http_authorization = basic_alice,
        arg_DeviceId = "UNENROLLED-2",
        arg_DeviceType = "Android",
    })
    local decoded_user = st_new.req_headers["X-Enroll-User"] and decode_base64(st_new.req_headers["X-Enroll-User"]) or ""
    check("unenrolled ActiveSync device execs @activesync_enroll with stripped Authorization & X-Enroll-User",
        st_new.exec_target == "@activesync_enroll"
        and #imp_new == 0
        and kc_calls == 2
        and st_new.req_headers["Authorization"] == nil
        and decoded_user:find("Jürgen Müller", 1, true) ~= nil)

    -- 8c. Second handshake request within 10s hits short enroll cache (kc_calls stays 2)
    local st_new2 = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.88",
        uri = "/Microsoft-Server-ActiveSync",
        http_authorization = basic_alice,
        arg_DeviceId = "UNENROLLED-2",
        arg_DeviceType = "Android",
    })
    check("repeat unenrolled ActiveSync within 10s hits enroll cache",
        st_new2.exec_target == "@activesync_enroll" and kc_calls == 2)

    -- 8d. After 11s enroll cache expires -> re-checks Keycloak
    fake_now = fake_now + 11
    local st_new3 = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.88",
        uri = "/Microsoft-Server-ActiveSync",
        http_authorization = basic_alice,
        arg_DeviceId = "UNENROLLED-2",
        arg_DeviceType = "Android",
    })
    check("enroll cache expires after cache_ttl (10s)",
        st_new3.exec_target == "@activesync_enroll" and kc_calls == 3)

    -- 8e. Non-ActiveSync URI (/EWS/Exchange.asmx) with SAME creds MUST still get 403
    local st_ews, imp_ews = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.88",
        uri = "/EWS/Exchange.asmx",
        http_authorization = basic_alice,
    })
    check("non-ActiveSync URI still returns 403 when activesync_enroll enabled",
        st_ews.exited == 403 and st_ews.exec_target == nil and #imp_ews == 0)

    package.loaded["config"].activesync_enroll = nil
end

-- ── 9. OWA OIDC Back-Channel Logout (owaslo.lua + owaauth.lua) ───────────────
do
    _G._TEST_SHARED.owa_revoked:_clear()
    local owaslo = require("owaslo")
    local slo_chunk = function() return owaslo.handle_backchannel_logout() end
    local LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
    local ISS = "https://login.uni-graz.at/auth/realms/UniGraz"
    local CID = "https_webmail.uni-graz.at"

    local function post_slo(token, extra)
        local vars = {
            _method = "POST",
            _req_headers = { ["content-type"] = "application/x-www-form-urlencoded; charset=UTF-8" },
            _post_args = token ~= nil and { logout_token = token } or {},
        }
        if extra then
            for k, v in pairs(extra) do vars[k] = v end
        end
        return run_script(slo_chunk, vars)
    end

    -- 9a. Method & Content-Type & body validation
    local st_get = run_script(slo_chunk, { _method = "GET" })
    check("backchannel-logout rejects GET with 405 and Cache-Control: no-store",
        st_get.exited == 405
        and st_get.resp_headers["Allow"] == "POST"
        and st_get.resp_headers["Cache-Control"] == "no-store")

    local st_ct = post_slo("tok", { _req_headers = { ["content-type"] = "application/json" } })
    check("backchannel-logout rejects non-form content-type with 400", st_ct.exited == 400)

    local st_missing = post_slo(nil)
    check("backchannel-logout rejects missing logout_token with 400", st_missing.exited == 400)

    -- 9b. Signature failure & spec claim validation
    mock_jwt_verify = function() return nil, "invalid signature" end
    check("backchannel-logout rejects bad JWT signature with 400", post_slo("bad.jwt").exited == 400)

    -- nonce MUST NOT be present (prevents ID token replay)
    mock_jwt_verify = function()
        return { iss = ISS, aud = CID, iat = fake_now, jti = "jti-nonce", nonce = "abc",
                 sid = "sess-bad", events = { [LOGOUT_EVENT] = {} } }, nil
    end
    check("backchannel-logout rejects logout_token containing nonce", post_slo("tok").exited == 400)

    -- Missing backchannel-logout event
    mock_jwt_verify = function()
        return { iss = ISS, aud = CID, iat = fake_now, jti = "jti-noev", sid = "sess-bad", events = {} }, nil
    end
    check("backchannel-logout rejects missing events member", post_slo("tok").exited == 400)

    -- Issuer mismatch
    mock_jwt_verify = function()
        return { iss = "https://evil.example/realms/x", aud = CID, iat = fake_now, jti = "jti-iss",
                 sid = "sess-bad", events = { [LOGOUT_EVENT] = {} } }, nil
    end
    check("backchannel-logout rejects issuer mismatch", post_slo("tok").exited == 400)

    -- Audience mismatch
    mock_jwt_verify = function()
        return { iss = ISS, aud = "other-client", iat = fake_now, jti = "jti-aud",
                 sid = "sess-bad", events = { [LOGOUT_EVENT] = {} } }, nil
    end
    check("backchannel-logout rejects audience mismatch", post_slo("tok").exited == 400)

    -- Missing both sid and sub
    mock_jwt_verify = function()
        return { iss = ISS, aud = CID, iat = fake_now, jti = "jti-nosub",
                 events = { [LOGOUT_EVENT] = {} } }, nil
    end
    check("backchannel-logout rejects token with neither sid nor sub", post_slo("tok").exited == 400)

    -- Too old iat
    mock_jwt_verify = function()
        return { iss = ISS, aud = CID, iat = fake_now - 600, jti = "jti-old",
                 sid = "sess-bad", events = { [LOGOUT_EVENT] = {} } }, nil
    end
    check("backchannel-logout rejects stale logout_token", post_slo("tok").exited == 400)

    -- 9c. Valid sid logout_token (with array aud) -> 200 OK & jti replay rejected
    mock_jwt_verify = function()
        return {
            iss = ISS,
            aud = { "other", CID },
            iat = fake_now,
            jti = "jti-sid-1",
            sub = "user-carol",
            sid = "sess-1",
            events = { [LOGOUT_EVENT] = {} },
        }, nil
    end
    local st_ok = post_slo("valid.sid.jwt")
    check("backchannel-logout accepts valid sid logout_token with 200 and no-store",
        st_ok.exited == 200 and st_ok.resp_headers["Cache-Control"] == "no-store")

    local st_replay = post_slo("valid.sid.jwt")
    check("backchannel-logout rejects replayed jti with 400", st_replay.exited == 400)

    -- 9d. owaauth.lua enforces sid revocation on pinned browser navigation (302 + Connection: close + session:destroy)
    local destroyed_count = 0
    local mock_session = { destroy = function() destroyed_count = destroyed_count + 1 end }
    mock_owa_auth = function() return { access_token = "owa.tok" }, nil, nil, mock_session end
    mock_jwt_loaded = {
        valid = true,
        payload = { krb5_principal = "carol@UNI.AT", sub = "user-carol", sid = "sess-1", iat = fake_now - 10 },
    }
    local st_nav, imp_nav = run_script(owaauth_chunk, {
        ntlm_pinned_owa_upstream = "150",
        uri = "/owa/",
        request_uri = "/owa/",
        _method = "GET",
        _req_headers = { ["sec-fetch-mode"] = "navigate", ["accept"] = "text/html" },
    })
    check("owaauth destroys revoked sid session, closes pinned conn, and redirects browser navigation",
        st_nav.exited == 302
        and st_nav.redirect_target == "/owa/"
        and st_nav.resp_headers["Connection"] == "close"
        and st_nav.resp_headers["Cache-Control"] == "no-store"
        and destroyed_count == 1
        and #imp_nav == 0)

    -- 9e. owaauth.lua returns 401 + Connection: close for OWA background XHR on revoked session
    local st_xhr, imp_xhr = run_script(owaauth_chunk, {
        ntlm_pinned_owa_upstream = "150",
        uri = "/owa/service.svc",
        request_uri = "/owa/service.svc?action=FindItem",
        _method = "POST",
        _req_headers = { ["sec-fetch-mode"] = "cors" },
    })
    check("owaauth returns 401 and closes conn on revoked OWA XHR request",
        st_xhr.exited == 401
        and st_xhr.resp_headers["Connection"] == "close"
        and destroyed_count == 2
        and #imp_xhr == 0)

    -- 9f. Different sid for the SAME user is NOT affected by sid-specific logout
    mock_jwt_loaded = {
        valid = true,
        payload = { krb5_principal = "carol@UNI.AT", sub = "user-carol", sid = "sess-2", iat = fake_now - 10 },
    }
    local st_other_sid, imp_other_sid = run_script(owaauth_chunk, { ntlm_pinned_owa_upstream = "" })
    check("owaauth allows unaffected sid for same sub after sid-specific logout",
        st_other_sid.exited == nil and #imp_other_sid == 1)

    -- 9g. Sub-wide logout (no sid): revokes older sessions, allows newly-issued sessions
    mock_jwt_verify = function()
        return {
            iss = ISS,
            aud = CID,
            iat = fake_now,
            jti = "jti-sub-1",
            sub = "user-carol",
            events = { [LOGOUT_EVENT] = {} },
        }, nil
    end
    check("backchannel-logout accepts sub-only logout_token with 200", post_slo("valid.sub.jwt").exited == 200)

    -- Session issued before sub revocation -> rejected
    mock_jwt_loaded = {
        valid = true,
        payload = { krb5_principal = "carol@UNI.AT", sub = "user-carol", sid = "sess-2", iat = fake_now - 5 },
    }
    local st_sub_old = run_script(owaauth_chunk, {
        ntlm_pinned_owa_upstream = "",
        uri = "/owa/",
        request_uri = "/owa/",
        _method = "GET",
        _req_headers = { ["accept"] = "text/html" },
    })
    check("owaauth rejects older session after sub-wide logout",
        st_sub_old.exited == 302 and destroyed_count == 3)

    -- Brand-new login issued AFTER sub revocation -> allowed
    mock_jwt_loaded = {
        valid = true,
        payload = { krb5_principal = "carol@UNI.AT", sub = "user-carol", sid = "sess-3", iat = fake_now + 1 },
    }
    local st_sub_new, imp_sub_new = run_script(owaauth_chunk, { ntlm_pinned_owa_upstream = "" })
    check("owaauth allows new session issued after sub-wide logout",
        st_sub_new.exited == nil and #imp_sub_new == 1)

    -- 9h. /owa/slo-status endpoint (dispatched directly from owaauth.lua)
    local function run_slo_status(method)
        return run_script(owaauth_chunk, { uri = "/owa/slo-status", _method = method })
    end

    -- Valid session -> 204 No Content (never calls s4u2api)
    local st_s_ok, imp_s_ok = run_slo_status("GET")
    check("slo-status returns 204 for valid active session",
        st_s_ok.exited == 204
        and st_s_ok.resp_headers["Cache-Control"] == "no-store"
        and #imp_s_ok == 0)

    -- Revoked session -> destroys session, 401 + Connection: close
    mock_jwt_loaded = {
        valid = true,
        payload = { krb5_principal = "carol@UNI.AT", sub = "user-carol", sid = "sess-1", iat = fake_now - 10 },
    }
    local st_s_rev, imp_s_rev = run_slo_status("GET")
    check("slo-status returns 401, closes conn, and destroys revoked session",
        st_s_rev.exited == 401
        and st_s_rev.resp_headers["Connection"] == "close"
        and destroyed_count == 4
        and #imp_s_rev == 0)

    -- Unauthenticated -> 401
    mock_owa_auth = function() return nil, "unauthorized" end
    local st_s_unauth = run_slo_status("GET")
    check("slo-status returns 401 when unauthenticated", st_s_unauth.exited == 401)

    -- POST -> 405
    local st_s_post = run_slo_status("POST")
    check("slo-status rejects POST with 405", st_s_post.exited == 405)

    -- 9i. HTML shell injection of /owa/slo-watch.js
    mock_owa_auth = function() return { access_token = "owa.tok" }, nil, nil, mock_session end
    mock_jwt_loaded = {
        valid = true,
        payload = { krb5_principal = "carol@UNI.AT", sub = "user-carol", sid = "sess-3", iat = fake_now + 1 },
    }
    local st_shell = run_script(owaauth_chunk, {
        ntlm_pinned_owa_upstream = "",
        uri = "/owa/",
        _req_headers = { ["Accept-Encoding"] = "gzip" },
    })
    check("owaauth flags /owa/ for slo-watch.js injection & clears Accept-Encoding",
        st_shell.exited == nil
        and st_shell.ctx.owa_inject_slo_watch == true
        and st_shell.cleared_req_headers["Accept-Encoding"] == true)

    check("should_inject_watch matches explicit-logon /owa/shared@uni-graz.at/ and /ecp/",
        owaslo.should_inject_watch("/owa/shared@uni-graz.at/") == true
        and owaslo.should_inject_watch("/ecp/") == true
        and owaslo.should_inject_watch("/owa/service.svc") == false
        and owaslo.should_inject_watch("/owa/prem/15.1.2507.71/scripts/boot.js") == false)

    -- header_filter clears content_length on uncompressed 200 text/html, disables on gzip/json
    local saved_ngx = _G.ngx
    _G.ngx = {
        status = 200,
        ctx = { owa_inject_slo_watch = true },
        header = { ["Content-Type"] = "text/html; charset=utf-8", content_length = "201262", etag = '"abc"' },
    }
    owaslo.header_filter()
    check("owaslo.header_filter keeps flag and clears content_length/etag on 200 text/html",
        _G.ngx.ctx.owa_inject_slo_watch == true
        and _G.ngx.header.content_length == nil
        and _G.ngx.header.etag == nil)

    _G.ngx = {
        status = 200,
        ctx = { owa_inject_slo_watch = true },
        header = { ["Content-Type"] = "text/html; charset=utf-8", ["Content-Encoding"] = "gzip", content_length = "500" },
    }
    owaslo.header_filter()
    check("owaslo.header_filter disables injection on gzipped response",
        _G.ngx.ctx.owa_inject_slo_watch == false and _G.ngx.header.content_length == "500")

    -- body_filter injects <script src="/owa/slo-watch.js" defer></script> across every 2-chunk split boundary
    local html = '<!DOCTYPE html><html><head><title>OWA</title></head><body>ok</head></body></html>'
    local html_expected = '<!DOCTYPE html><html><head><title>OWA</title><script src="/owa/slo-watch.js" defer></script></head><body>ok</head></body></html>'
    local all_html_splits_ok = true
    for split = 1, #html - 1 do
        local ctx = { owa_inject_slo_watch = true }
        local out = {}
        local chunks = { html:sub(1, split), html:sub(split + 1) }
        for i = 1, #chunks do
            _G.ngx = { ctx = ctx, arg = { chunks[i], i == #chunks } }
            owaslo.body_filter()
            if _G.ngx.arg[1] and _G.ngx.arg[1] ~= "" then
                table.insert(out, _G.ngx.arg[1])
            end
        end
        if table.concat(out) ~= html_expected then
            all_html_splits_ok = false
            break
        end
    end
    _G.ngx = saved_ngx
    check("owaslo.body_filter injects slo-watch.js once across every 2-chunk split boundary", all_html_splits_ok)
end

-- ── 10. Unified config.oidc.leeway propagation ───────────────────────────────
do
    local cfg = package.loaded["config"]
    local orig_leeway = cfg.oidc.leeway
    cfg.oidc.leeway = 45

    local seen_owa_slack = nil
    mock_owa_auth = function(opts)
        seen_owa_slack = opts.iat_slack
        return { access_token = "owa.tok" }, nil, nil, nil
    end
    mock_jwt_loaded = {
        valid = true,
        payload = { krb5_principal = "alice@UNI.AT", sub = "user-alice", sid = "sess-leeway", iat = 1700000000 },
    }
    run_script(owaauth_chunk, { ntlm_pinned_owa_upstream = "" })
    check("owaauth passes config.oidc.leeway as iat_slack", seen_owa_slack == 45)

    local seen_bearer_slacks = {}
    mock_bearer_verify = function(opts)
        table.insert(seen_bearer_slacks, opts.iat_slack)
        return { krb5_principal = "alice@UNI.AT" }, nil, "tok"
    end
    mock_jwt_loaded = { valid = true, payload = { iss = "https://sts.windows.net/" .. cfg.oidc.msx_tenant_id .. "/" } }
    run_script(msxauth_chunk, { http_authorization = "Bearer msx.tok", remote_addr = "198.51.100.99" })
    mock_jwt_loaded = { valid = true, payload = { iss = cfg.oidc.local_issuer } }
    run_script(msxauth_chunk, { http_authorization = "Bearer local.tok", remote_addr = "198.51.100.99" })
    check("msxauth passes config.oidc.leeway as iat_slack for both Entra and Keycloak Bearer",
        seen_bearer_slacks[1] == 45 and seen_bearer_slacks[2] == 45)

    local seen_kc_leeway = nil
    kc_handler = function(kc_cfg)
        seen_kc_leeway = kc_cfg.leeway
        return { abort = { code = 401, msg = "nope", exp = 0 } }
    end
    run_script(msxauth_chunk, {
        http_authorization = "Basic " .. encode_base64("leewayuser:pass"),
        remote_addr = "198.51.100.99",
    })
    check("msxauth passes config.oidc.leeway to keycloak.authenticate_basic", seen_kc_leeway == 45)

    local owaslo = require("owaslo")
    local seen_slo_slack = nil
    local now = 1700005000
    mock_jwt_verify = function(_, opts)
        seen_slo_slack = opts.iat_slack
        return {
            iss = cfg.oidc.local_issuer,
            aud = cfg.oidc.owa.client_id,
            iat = now + 35, -- within 45s leeway
            jti = "jti-leeway-ok",
            sid = "sess-leeway-1",
            events = { ["http://schemas.openid.net/event/backchannel-logout"] = {} },
        }, nil
    end
    local function post_slo_at(t)
        local n = make_ngx({
            _method = "POST",
            _req_headers = { ["content-type"] = "application/x-www-form-urlencoded" },
            _post_args = { logout_token = "tok" },
        })
        n.time = function() return t end
        _G.ngx = n
        package.loaded["metrics"] = nil
        pcall(owaslo.handle_backchannel_logout)
        return n._state()
    end
    local st_ok = post_slo_at(now)
    check("owaslo uses config.oidc.leeway for jwt_verify iat_slack and accepts iat within leeway",
        seen_slo_slack == 45 and st_ok.exited == 200)

    mock_jwt_verify = function()
        return {
            iss = cfg.oidc.local_issuer,
            aud = cfg.oidc.owa.client_id,
            iat = now + 50, -- beyond 45s leeway
            jti = "jti-leeway-future",
            sid = "sess-leeway-2",
            events = { ["http://schemas.openid.net/event/backchannel-logout"] = {} },
        }, nil
    end
    local st_bad = post_slo_at(now)
    check("owaslo rejects logout_token iat beyond config.oidc.leeway", st_bad.exited == 400)

    cfg.oidc.leeway = orig_leeway
end

-- ── 11. $ntlm_key identity-bound pinning (OWA + msxauth.lua) ─────────────────
do
    -- 11a. OWA: logout + re-login as a different user on a reused pinned socket
    local owa_conn1 = { pins = {} }
    local owa_conn2 = { pins = {} } -- second browser pooled keepalive socket

    mock_owa_auth = function(opts)
        if _G.ngx.var.uri == opts.logout_path then
            return _G.ngx.redirect("https://login.uni-graz.at/logout", 302)
        end
        return { access_token = "owa.tok" }, nil, nil, nil
    end

    -- Edu user pins both pooled sockets
    mock_jwt_loaded = { valid = true, payload = { krb5_principal = "99tested@STUD.AD.UNI-GRAZ.AT" } }
    local st1, imp1 = run_script(owaauth_chunk, { uri = "/owa/", _ntlm_conn = owa_conn1 })
    check("owaauth sets $ntlm_key to UPN and impersonates on unpinned socket",
        st1.exited == nil and st1.vars.ntlm_key == "99tested@STUD.AD.UNI-GRAZ.AT"
        and #imp1 == 1 and imp1[1].upn == "99tested@STUD.AD.UNI-GRAZ.AT")
    owa_conn1.pins["owa_upstream"] = st1.vars.ntlm_key
    owa_conn2.pins["owa_upstream"] = "99tested@STUD.AD.UNI-GRAZ.AT"

    -- Same edu user reuses pinned socket
    local st2, imp2 = run_script(owaauth_chunk, { uri = "/owa/service.svc", _ntlm_conn = owa_conn1 })
    check("owaauth reuses pinned socket when $ntlm_key matches",
        st2.exited == nil and st2.req_headers["Authorization"] == "" and #imp2 == 0)

    -- Logout on conn1 clears conn1's pin & sends Clear-Site-Data; conn2 stays pinned to edu
    local st_lo, imp_lo = run_script(owaauth_chunk, { uri = "/owa/logout", _ntlm_conn = owa_conn1 })
    check("owaauth /owa/logout clears $ntlm_key (detaches pin) and sends Clear-Site-Data",
        st_lo.exited == 302
        and st_lo.resp_headers["Clear-Site-Data"] == '"cache", "cookies", "storage"'
        and owa_conn1.pins["owa_upstream"] == nil
        and #imp_lo == 0)

    -- Normal user logs in and reuses conn2 (still pinned to edu!): MUST re-impersonate!
    mock_jwt_loaded = { valid = true, payload = { krb5_principal = "bodruzic@PERS.AD.UNI-GRAZ.AT" } }
    local st_sw, imp_sw = run_script(owaauth_chunk, { uri = "/owa/", _ntlm_conn = owa_conn2 })
    check("owaauth switches user on reused pinned socket instead of inheriting previous user",
        st_sw.exited == nil
        and st_sw.vars.ntlm_key == "bodruzic@PERS.AD.UNI-GRAZ.AT"
        and #imp_sw == 1
        and imp_sw[1].upn == "bodruzic@PERS.AD.UNI-GRAZ.AT")
    owa_conn2.pins["owa_upstream"] = st_sw.vars.ntlm_key

    -- Follow-up for normal user on conn2 now reuses the new pin
    local st_sw2, imp_sw2 = run_script(owaauth_chunk, { uri = "/owa/service.svc", _ntlm_conn = owa_conn2 })
    check("owaauth reuses newly pinned socket for switched user",
        st_sw2.exited == nil and st_sw2.req_headers["Authorization"] == "" and #imp_sw2 == 0)

    -- 11b. msxauth.lua: Basic credential switching & missing auth on pinned socket
    _G._TEST_SHARED.auth_cache:_clear()
    _G._TEST_SHARED.auth_failures:_clear()
    kc_handler = function(cfg, u)
        return { impersonate = { upn = u .. "@UNI.AT", jwt = "tok_" .. u, aud = cfg.audience, exp = fake_now + 600 } }
    end

    local ex_conn = { pins = {} }
    local basic_a = "Basic " .. encode_base64("alice:MailPassA!")
    local basic_b = "Basic " .. encode_base64("bob:MailPassB!")

    local st_ba1, imp_ba1 = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.44",
        http_authorization = basic_a,
        _ntlm_conn = ex_conn,
    })
    check("msxauth Basic user A sets basic:$cache_key and impersonates",
        st_ba1.exited == nil and st_ba1.vars.ntlm_key:sub(1, 6) == "basic:" and #imp_ba1 == 1 and imp_ba1[1].upn == "alice@UNI.AT")
    ex_conn.pins["exchange_upstream"] = st_ba1.vars.ntlm_key

    -- Repeat Basic user A reuses pin
    local st_ba2, imp_ba2 = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.44",
        http_authorization = basic_a,
        _ntlm_conn = ex_conn,
    })
    check("msxauth Basic user A reuses pinned socket with stripped Authorization",
        st_ba2.exited == nil and st_ba2.req_headers["Authorization"] == "" and #imp_ba2 == 0)

    -- Basic user B on SAME socket must NOT reuse user A's pin
    local st_bb, imp_bb = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.44",
        http_authorization = basic_b,
        _ntlm_conn = ex_conn,
    })
    check("msxauth Basic user B on same socket re-impersonates as bob",
        st_bb.exited == nil and #imp_bb == 1 and imp_bb[1].upn == "bob@UNI.AT"
        and st_bb.vars.ntlm_key ~= st_ba1.vars.ntlm_key)
    ex_conn.pins["exchange_upstream"] = st_bb.vars.ntlm_key

    -- Dropping Authorization header on a Basic-pinned socket MUST return 401 and detach pin
    local st_drop, imp_drop = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.44",
        _ntlm_conn = ex_conn,
    })
    check("msxauth missing Authorization on Basic-pinned socket returns 401 and detaches pin",
        st_drop.exited == 401 and #imp_drop == 0 and ex_conn.pins["exchange_upstream"] == nil)

    -- 11c. msxauth.lua: Keycloak Bearer switching on same socket
    local br_conn = { pins = {} }
    mock_jwt_loaded = { valid = true, payload = { iss = "https://login.uni-graz.at/auth/realms/UniGraz" } }
    mock_bearer_verify = function() return { krb5_principal = "99tested@STUD.AD.UNI-GRAZ.AT" }, nil, "tok_edu" end
    local st_br1, imp_br1 = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.44",
        http_authorization = "Bearer tok_edu",
        _ntlm_conn = br_conn,
    })
    check("msxauth Bearer edu sets bearer:$upn and impersonates",
        st_br1.exited == nil and st_br1.vars.ntlm_key == "bearer:99tested@STUD.AD.UNI-GRAZ.AT" and #imp_br1 == 1)
    br_conn.pins["exchange_upstream"] = st_br1.vars.ntlm_key

    -- Same Bearer user reuses pin
    local st_br2, imp_br2 = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.44",
        http_authorization = "Bearer tok_edu",
        _ntlm_conn = br_conn,
    })
    check("msxauth Bearer same user reuses pinned socket",
        st_br2.exited == nil and st_br2.req_headers["Authorization"] == "" and #imp_br2 == 0)

    -- Different Bearer user on SAME socket re-impersonates
    mock_bearer_verify = function() return { krb5_principal = "bodruzic@PERS.AD.UNI-GRAZ.AT" }, nil, "tok_pers" end
    local st_br3, imp_br3 = run_script(msxauth_chunk, {
        remote_addr = "203.0.113.44",
        http_authorization = "Bearer tok_pers",
        _ntlm_conn = br_conn,
    })
    check("msxauth Bearer user switch on same socket re-impersonates",
        st_br3.exited == nil and st_br3.vars.ntlm_key == "bearer:bodruzic@PERS.AD.UNI-GRAZ.AT"
        and #imp_br3 == 1 and imp_br3[1].upn == "bodruzic@PERS.AD.UNI-GRAZ.AT")
end

-- ── 12. Real User-Agent forwarding to Keycloak (Basic Auth ROPC only) ────────
do
    _G._TEST_SHARED.auth_cache:_clear()
    _G._TEST_SHARED.auth_failures:_clear()

    -- 12a. msxauth Basic -> passes real User-Agent to keycloak.authenticate_basic
    local seen_kc_ua = nil
    kc_handler = function(cfg, u, p, ip, trusted, opts)
        seen_kc_ua = opts and opts.user_agent
        return { impersonate = { upn = "alice@UNI.AT", jwt = "tok_ua", aud = cfg.audience, exp = fake_now + 600 } }
    end
    run_script(msxauth_chunk, {
        remote_addr = "203.0.113.66",
        http_authorization = "Basic " .. encode_base64("uauser:MailPass123"),
        http_user_agent = "Apple-iPhone15C2/2106.80",
    })
    check("msxauth Basic forwards real User-Agent to keycloak.authenticate_basic",
        seen_kc_ua == "Apple-iPhone15C2/2106.80")

    -- 12b. Server-to-server OIDC calls (Bearer JWKS & OWA) keep OpenResty's own UA
    local seen_bearer_decorator = "sentinel"
    mock_jwt_loaded = { valid = true, payload = { iss = "https://login.uni-graz.at/auth/realms/UniGraz" } }
    mock_bearer_verify = function(opts)
        seen_bearer_decorator = opts.http_request_decorator
        return { krb5_principal = "alice@UNI.AT" }, nil, "tok_ua"
    end
    run_script(msxauth_chunk, {
        remote_addr = "203.0.113.66",
        http_authorization = "Bearer tok_ua",
        http_user_agent = "MacOutlook/16.84",
    })
    check("msxauth Bearer does not override server-to-server OIDC User-Agent",
        seen_bearer_decorator == nil)

    local seen_owa_decorator = "sentinel"
    mock_owa_auth = function(opts)
        seen_owa_decorator = opts.http_request_decorator
        return { access_token = "owa.tok" }, nil, nil, nil
    end
    mock_jwt_loaded = { valid = true, payload = { krb5_principal = "alice@UNI.AT" } }
    run_script(owaauth_chunk, {
        ntlm_pinned_owa_upstream = "",
        http_user_agent = "Mozilla/5.0 (X11; Linux x86_64) Firefox/135.0",
    })
    check("owaauth does not override server-to-server OIDC User-Agent",
        seen_owa_decorator == nil)
end

print("\nALL " .. passed .. " OPENRESTY E2E TESTS PASSED!")
