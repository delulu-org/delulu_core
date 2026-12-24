//! Built-in JavaScript polyfills and toolbelt for sandboxed addons.
//!
//! Provides Web APIs (`fetch`, `Headers`, `Response`, `URL`, `setTimeout`,
//! `atob`/`btoa`, `TextEncoder`, `AbortController`), `cheerio` HTML parsing,
//! and `CryptoJS` deobfuscation without requiring large bundled dependencies.

use std::sync::LazyLock;

static BOOTSTRAP: LazyLock<String> = LazyLock::new(|| {
    let mut s = String::with_capacity(24 * 1024);
    s.push_str(GLOBAL_SHIM);
    s.push_str(CONSOLE_POLYFILL);
    s.push_str(TIMER_POLYFILL);
    s.push_str(BASE64_POLYFILL);
    s.push_str(TEXT_ENCODER_POLYFILL);
    s.push_str(URL_POLYFILL);
    s.push_str(FETCH_POLYFILL);
    s.push_str(ABORT_CONTROLLER_POLYFILL);
    s.push_str(CRYPTO_POLYFILL);
    s.push_str(CHEERIO_POLYFILL);
    s.push_str(REQUIRE_POLYFILL);
    s
});

pub fn generate_polyfill_bootstrap() -> &'static str {
    &BOOTSTRAP
}

const GLOBAL_SHIM: &str = r#"
if (typeof globalThis.global === 'undefined') globalThis.global = globalThis;
if (typeof globalThis.window === 'undefined') globalThis.window = globalThis;
if (typeof globalThis.self === 'undefined') globalThis.self = globalThis;
"#;

const CONSOLE_POLYFILL: &str = r#"
(function() {
    function formatArg(arg) {
        if (arg === null) return 'null';
        if (arg === undefined) return 'undefined';
        if (typeof arg === 'object') {
            try { return JSON.stringify(arg); } catch (e) { return String(arg); }
        }
        return String(arg);
    }
    function formatArgs(args) {
        var out = [];
        for (var i = 0; i < args.length; i++) {
            out.push(formatArg(args[i]));
        }
        return out.join(' ');
    }
    globalThis.console = {
        log: function() {
            if (typeof __native_console_log === 'function') __native_console_log(formatArgs(arguments));
        },
        info: function() {
            if (typeof __native_console_info === 'function') __native_console_info(formatArgs(arguments));
        },
        warn: function() {
            if (typeof __native_console_warn === 'function') __native_console_warn(formatArgs(arguments));
        },
        error: function() {
            if (typeof __native_console_error === 'function') __native_console_error(formatArgs(arguments));
        },
        debug: function() {
            if (typeof __native_console_debug === 'function') __native_console_debug(formatArgs(arguments));
        }
    };
})();
"#;

const TIMER_POLYFILL: &str = r#"
var __plugin_timer_id = 0;
var __plugin_timers = Object.create(null);

if (typeof globalThis.setTimeout === 'undefined') {
    globalThis.setTimeout = function(callback, delay) {
        if (typeof callback !== 'function') throw new TypeError('Callback must be a function');
        var id = ++__plugin_timer_id;
        var args = Array.prototype.slice.call(arguments, 2);
        __plugin_timers[id] = true;
        __plugin_sleep(Number(delay) || 0).then(function() {
            if (!__plugin_timers[id]) return;
            delete __plugin_timers[id];
            try { callback.apply(globalThis, args); } catch (e) { console.error('setTimeout error:', e); }
        });
        return id;
    };
}

if (typeof globalThis.clearTimeout === 'undefined') {
    globalThis.clearTimeout = function(id) { delete __plugin_timers[id]; };
}

if (typeof globalThis.setInterval === 'undefined') {
    globalThis.setInterval = function(callback, delay) {
        if (typeof callback !== 'function') throw new TypeError('Callback must be a function');
        var id = ++__plugin_timer_id;
        var ms = Math.max(1, Number(delay) || 1);
        var args = Array.prototype.slice.call(arguments, 2);
        __plugin_timers[id] = true;
        function tick() {
            __plugin_sleep(ms).then(function() {
                if (!__plugin_timers[id]) return;
                try { callback.apply(globalThis, args); } catch (e) { console.error('setInterval error:', e); }
                if (__plugin_timers[id]) tick();
            });
        }
        tick();
        return id;
    };
}

if (typeof globalThis.clearInterval === 'undefined') {
    globalThis.clearInterval = function(id) { delete __plugin_timers[id]; };
}
"#;

const BASE64_POLYFILL: &str = r#"
if (typeof atob === 'undefined') {
    globalThis.atob = function(str) {
        return __crypto_base64_decode(String(str || ''));
    };
}
if (typeof btoa === 'undefined') {
    globalThis.btoa = function(str) {
        return __crypto_base64_encode(String(str || ''));
    };
}
"#;

const TEXT_ENCODER_POLYFILL: &str = r#"
if (typeof TextEncoder === 'undefined') {
    globalThis.TextEncoder = function() {};
    TextEncoder.prototype.encode = function(str) {
        var hex = __crypto_utf8_to_hex(String(str || ''));
        var bytes = new Uint8Array(hex.length / 2);
        for (var i = 0; i < hex.length; i += 2) {
            bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
        }
        return bytes;
    };
}
if (typeof TextDecoder === 'undefined') {
    globalThis.TextDecoder = function() {};
    TextDecoder.prototype.decode = function(data) {
        var bytes = data instanceof Uint8Array ? data : new Uint8Array(data || 0);
        var hex = '';
        for (var i = 0; i < bytes.length; i++) {
            hex += bytes[i].toString(16).padStart(2, '0');
        }
        return __crypto_hex_to_utf8(hex);
    };
}
"#;

const URL_POLYFILL: &str = r#"
var URLSearchParams = function(init) {
    this._entries = [];
    var self = this;
    if (init && typeof init === 'object' && !Array.isArray(init)) {
        if (init instanceof URLSearchParams) {
            init._entries.forEach(function(e) { self._entries.push({ key: e.key, value: e.value }); });
        } else {
            Object.keys(init).forEach(function(k) { self.append(k, init[k]); });
        }
    } else if (typeof init === 'string') {
        init.replace(/^\?/, '').split('&').forEach(function(pair) {
            if (!pair) return;
            var parts = pair.split('=');
            var key = decodeURIComponent((parts[0] || '').replace(/\+/g, ' '));
            var val = decodeURIComponent((parts.slice(1).join('=') || '').replace(/\+/g, ' '));
            self._entries.push({ key: key, value: val });
        });
    }
};
URLSearchParams.prototype.append = function(name, value) {
    this._entries.push({ key: String(name), value: String(value) });
};
URLSearchParams.prototype.get = function(name) {
    var target = String(name);
    for (var i = 0; i < this._entries.length; i++) {
        if (this._entries[i].key === target) return this._entries[i].value;
    }
    return null;
};
URLSearchParams.prototype.getAll = function(name) {
    var target = String(name);
    var out = [];
    for (var i = 0; i < this._entries.length; i++) {
        if (this._entries[i].key === target) out.push(this._entries[i].value);
    }
    return out;
};
URLSearchParams.prototype.has = function(name) {
    var target = String(name);
    for (var i = 0; i < this._entries.length; i++) {
        if (this._entries[i].key === target) return true;
    }
    return false;
};
URLSearchParams.prototype.set = function(name, value) {
    var target = String(name);
    var strVal = String(value);
    var found = false;
    for (var i = 0; i < this._entries.length; i++) {
        if (this._entries[i].key === target) {
            if (!found) {
                this._entries[i].value = strVal;
                found = true;
            } else {
                this._entries.splice(i, 1);
                i--;
            }
        }
    }
    if (!found) {
        this._entries.push({ key: target, value: strVal });
    }
};
URLSearchParams.prototype.delete = function(name) {
    var target = String(name);
    for (var i = 0; i < this._entries.length; i++) {
        if (this._entries[i].key === target) {
            this._entries.splice(i, 1);
            i--;
        }
    }
};
URLSearchParams.prototype.keys = function() {
    return this._entries.map(function(e) { return e.key; });
};
URLSearchParams.prototype.values = function() {
    return this._entries.map(function(e) { return e.value; });
};
URLSearchParams.prototype.entries = function() {
    return this._entries.map(function(e) { return [e.key, e.value]; });
};
URLSearchParams.prototype.forEach = function(callback, thisArg) {
    for (var i = 0; i < this._entries.length; i++) {
        callback.call(thisArg, this._entries[i].value, this._entries[i].key, this);
    }
};
URLSearchParams.prototype.toString = function() {
    return this._entries.map(function(e) {
        return encodeURIComponent(e.key) + '=' + encodeURIComponent(e.value);
    }).join('&');
};
globalThis.URLSearchParams = URLSearchParams;

var URL = function(urlString, base) {
    var raw = String(urlString || '').trim();
    var full = raw;
    if (base) {
        var bStr = typeof base === 'string' ? base : (base.href || '');
        if (raw.indexOf('//') === 0) {
            // Protocol-relative: //example.com/path
            var pMatch = bStr.match(/^([a-z]+:)/i);
            full = (pMatch ? pMatch[1] : 'https:') + raw;
        } else if (raw.charAt(0) === '/') {
            // Root-relative: /path
            var oMatch = bStr.match(/^(https?:\/\/[^\/]+)/i);
            full = oMatch ? oMatch[1] + raw : raw;
        } else if (raw.charAt(0) === '?') {
            // Query-relative: ?query
            var qMatch = bStr.match(/^(https?:\/\/[^?#]+)/i);
            full = (qMatch ? qMatch[1] : bStr) + raw;
        } else if (raw.charAt(0) === '#') {
            // Hash-relative: #frag
            var hMatch = bStr.match(/^(https?:\/\/[^#]+)/i);
            full = (hMatch ? hMatch[1] : bStr) + raw;
        } else if (!/^[a-z][a-z0-9+.-]*:/i.test(raw)) {
            // Path-relative: subpath/file
            var baseDir = bStr.split('?')[0].split('#')[0];
            full = baseDir.replace(/\/[^\/]*$/, '/') + raw;
        }
    }
    var data;
    try {
        data = JSON.parse(__parse_url(full));
    } catch (e) {
        throw new TypeError("Invalid URL: '" + urlString + "'");
    }
    this.href = full;
    this.protocol = data.protocol;
    this.host = data.host;
    this.hostname = data.hostname;
    this.port = data.port;
    this.pathname = data.pathname;
    this.search = data.search;
    this.hash = data.hash;
    this.origin = data.protocol && data.host ? data.protocol + '//' + data.host : '';
    this.searchParams = new URLSearchParams(data.search || '');
};
URL.prototype.toString = function() { return this.href; };
globalThis.URL = URL;
"#;

const FETCH_POLYFILL: &str = r#"
function __fetch_base64_to_array_buffer(b64) {
    var bin = atob(b64 || '');
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
}

var fetch = async function(url, options) {
    options = options || {};
    if (options.signal && options.signal.aborted) {
        var err = new Error('The operation was aborted.');
        err.name = 'AbortError';
        throw err;
    }

    var method = (options.method || 'GET').toUpperCase();
    var headers = options.headers || {};
    var bodyKind = 'none';
    var bodyVal = '';

    if (options.body != null) {
        if (typeof options.body === 'string') {
            bodyKind = 'text';
            bodyVal = options.body;
        } else if (options.body instanceof ArrayBuffer || (options.body.buffer instanceof ArrayBuffer)) {
            bodyKind = 'base64';
            var u8 = options.body instanceof Uint8Array ? options.body : new Uint8Array(options.body.buffer || options.body);
            var bin = '';
            for (var i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
            bodyVal = btoa(bin);
        } else {
            bodyKind = 'text';
            bodyVal = String(options.body);
        }
    }

    var followRedirects = options.redirect !== 'manual';
    var rawResult = await __native_fetch(
        String(url),
        method,
        JSON.stringify(headers),
        bodyKind,
        bodyVal,
        followRedirects
    );

    var res = JSON.parse(rawResult);
    return {
        ok: res.ok,
        status: res.status,
        statusText: res.statusText,
        url: res.url,
        headers: {
            get: function(name) {
                return res.headers[String(name).toLowerCase()] || null;
            }
        },
        text: async function() { return res.body; },
        json: async function() {
            return JSON.parse(res.body);
        },
        arrayBuffer: async function() {
            return __fetch_base64_to_array_buffer(res.bodyBase64);
        }
    };
};
globalThis.fetch = fetch;
"#;

const ABORT_CONTROLLER_POLYFILL: &str = r#"
if (typeof AbortController === 'undefined') {
    globalThis.AbortSignal = function() { this.aborted = false; };
    globalThis.AbortController = function() {
        this.signal = new AbortSignal();
        this.abort = function() { this.signal.aborted = true; };
    };
}
"#;

const CRYPTO_POLYFILL: &str = r#"
var CryptoJS = {
    enc: {
        Hex: {
            stringify: function(wordArray) {
                return wordArray.toString();
            },
            parse: function(hexStr) {
                return {
                    toString: function() { return String(hexStr || ''); }
                };
            }
        },
        Utf8: {
            stringify: function(wordArray) {
                var hex = wordArray.toString();
                return __crypto_hex_to_utf8(hex);
            },
            parse: function(str) {
                var hex = __crypto_utf8_to_hex(String(str || ''));
                return {
                    toString: function() { return hex; }
                };
            }
        },
        Base64: {
            stringify: function(wordArray) {
                var hex = wordArray.toString();
                var bin = '';
                for (var i = 0; i < hex.length; i += 2) {
                    bin += String.fromCharCode(parseInt(hex.substr(i, 2), 16));
                }
                return btoa(bin);
            },
            parse: function(b64Str) {
                var bin = atob(String(b64Str || ''));
                var hex = '';
                for (var i = 0; i < bin.length; i++) {
                    hex += bin.charCodeAt(i).toString(16).padStart(2, '0');
                }
                return {
                    toString: function() { return hex; }
                };
            }
        }
    },
    MD5: function(message) {
        var msgHex = typeof message === 'string' ? __crypto_utf8_to_hex(message) : (message.toString ? message.toString() : '');
        var resHex = __crypto_digest_hex_raw('MD5', msgHex);
        return {
            toString: function() { return resHex; }
        };
    },
    SHA1: function(message) {
        var msgHex = typeof message === 'string' ? __crypto_utf8_to_hex(message) : (message.toString ? message.toString() : '');
        var resHex = __crypto_digest_hex_raw('SHA1', msgHex);
        return {
            toString: function() { return resHex; }
        };
    },
    SHA256: function(message) {
        var msgHex = typeof message === 'string' ? __crypto_utf8_to_hex(message) : (message.toString ? message.toString() : '');
        var resHex = __crypto_digest_hex_raw('SHA256', msgHex);
        return {
            toString: function() { return resHex; }
        };
    },
    SHA512: function(message) {
        var msgHex = typeof message === 'string' ? __crypto_utf8_to_hex(message) : (message.toString ? message.toString() : '');
        var resHex = __crypto_digest_hex_raw('SHA512', msgHex);
        return {
            toString: function() { return resHex; }
        };
    },
    HmacMD5: function(message, key) {
        var msgHex = typeof message === 'string' ? __crypto_utf8_to_hex(message) : (message.toString ? message.toString() : '');
        var keyHex = typeof key === 'string' ? __crypto_utf8_to_hex(key) : (key.toString ? key.toString() : '');
        var resHex = __crypto_hmac_hex_raw('MD5', keyHex, msgHex);
        return {
            toString: function() { return resHex; }
        };
    },
    HmacSHA1: function(message, key) {
        var msgHex = typeof message === 'string' ? __crypto_utf8_to_hex(message) : (message.toString ? message.toString() : '');
        var keyHex = typeof key === 'string' ? __crypto_utf8_to_hex(key) : (key.toString ? key.toString() : '');
        var resHex = __crypto_hmac_hex_raw('SHA1', keyHex, msgHex);
        return {
            toString: function() { return resHex; }
        };
    },
    HmacSHA256: function(message, key) {
        var msgHex = typeof message === 'string' ? __crypto_utf8_to_hex(message) : (message.toString ? message.toString() : '');
        var keyHex = typeof key === 'string' ? __crypto_utf8_to_hex(key) : (key.toString ? key.toString() : '');
        var resHex = __crypto_hmac_hex_raw('SHA256', keyHex, msgHex);
        return {
            toString: function() { return resHex; }
        };
    },
    HmacSHA512: function(message, key) {
        var msgHex = typeof message === 'string' ? __crypto_utf8_to_hex(message) : (message.toString ? message.toString() : '');
        var keyHex = typeof key === 'string' ? __crypto_utf8_to_hex(key) : (key.toString ? key.toString() : '');
        var resHex = __crypto_hmac_hex_raw('SHA512', keyHex, msgHex);
        return {
            toString: function() { return resHex; }
        };
    },
    AES: {
        encrypt: function(message, key, options) {
            options = options || {};
            var msgHex = typeof message === 'string' ? __crypto_utf8_to_hex(message) : (message.toString ? message.toString() : '');
            var keyHex = typeof key === 'string' ? __crypto_utf8_to_hex(key) : (key.toString ? key.toString() : '');
            var ivHex = options.iv ? (options.iv.toString ? options.iv.toString() : String(options.iv)) : '';
            var mode = options.mode || 'CBC';
            var cipherHex = __crypto_aes_encrypt_hex(mode, keyHex, ivHex, msgHex);
            return {
                ciphertext: { toString: function() { return cipherHex; } },
                toString: function() {
                    return CryptoJS.enc.Base64.stringify({ toString: function() { return cipherHex; } });
                }
            };
        },
        decrypt: function(ciphertext, key, options) {
            options = options || {};
            var cipherHex = '';
            if (typeof ciphertext === 'string') {
                cipherHex = CryptoJS.enc.Base64.parse(ciphertext).toString();
            } else if (ciphertext && ciphertext.ciphertext) {
                cipherHex = ciphertext.ciphertext.toString();
            } else if (ciphertext && ciphertext.toString) {
                cipherHex = ciphertext.toString();
            }
            var keyHex = typeof key === 'string' ? __crypto_utf8_to_hex(key) : (key.toString ? key.toString() : '');
            var ivHex = options.iv ? (options.iv.toString ? options.iv.toString() : String(options.iv)) : '';
            var mode = options.mode || 'CBC';
            var plainHex = __crypto_aes_decrypt_hex(mode, keyHex, ivHex, cipherHex);
            return {
                toString: function(encoder) {
                    if (encoder === CryptoJS.enc.Utf8) return __crypto_hex_to_utf8(plainHex);
                    return plainHex;
                }
            };
        }
    }
};
globalThis.CryptoJS = CryptoJS;

if (typeof globalThis.crypto === 'undefined') {
    globalThis.crypto = {
        getRandomValues: function(arr) {
            if (!arr || !arr.length) return arr;
            var hex = __crypto_get_random_values_hex(arr.length);
            for (var i = 0; i < arr.length; i++) {
                arr[i] = parseInt(hex.substr(i * 2, 2), 16);
            }
            return arr;
        }
    };
}
"#;

const CHEERIO_POLYFILL: &str = r#"
function createCheerioWrapper(docId, selector) {
    var elementIds;
    if (typeof selector === 'string') {
        elementIds = JSON.parse(__cheerio_select(docId, selector));
    } else if (Array.isArray(selector)) {
        elementIds = selector;
    } else {
        elementIds = [];
    }
    return createCheerioSelection(docId, elementIds);
}

function createCheerioSelection(docId, ids) {
    var sel = {
        _docId: docId,
        _ids: ids,
        length: ids.length,
        attr: function(name) {
            if (ids.length === 0) return undefined;
            var val = __cheerio_attr(docId, ids[0], name);
            return val === '__UNDEFINED__' ? undefined : val;
        },
        text: function() {
            if (ids.length === 0) return '';
            return __cheerio_text(docId, ids.join(','));
        },
        html: function() {
            if (ids.length === 0) return '';
            return __cheerio_html(docId, ids[0]);
        },
        find: function(subSelector) {
            var subIds = [];
            for (var i = 0; i < ids.length; i++) {
                var found = JSON.parse(__cheerio_find(docId, ids[i], subSelector));
                subIds = subIds.concat(found);
            }
            return createCheerioSelection(docId, subIds);
        },
        next: function() {
            if (ids.length === 0) return createCheerioSelection(docId, []);
            var nextId = __cheerio_next(docId, ids[0]);
            return createCheerioSelection(docId, nextId === '__NONE__' ? [] : [nextId]);
        },
        prev: function() {
            if (ids.length === 0) return createCheerioSelection(docId, []);
            var prevId = __cheerio_prev(docId, ids[0]);
            return createCheerioSelection(docId, prevId === '__NONE__' ? [] : [prevId]);
        },
        details: function(subSelector) {
            var parentId = ids.length > 0 ? ids[0] : '';
            return JSON.parse(__cheerio_details(docId, parentId, subSelector || ''));
        },
        each: function(callback) {
            for (var i = 0; i < ids.length; i++) {
                var item = createCheerioSelection(docId, [ids[i]]);
                callback.call(item, i, item);
            }
            return sel;
        },
        first: function() {
            return createCheerioSelection(docId, ids.length > 0 ? [ids[0]] : []);
        },
        last: function() {
            return createCheerioSelection(docId, ids.length > 0 ? [ids[ids.length - 1]] : []);
        },
        eq: function(idx) {
            if (idx >= 0 && idx < ids.length) {
                return createCheerioSelection(docId, [ids[idx]]);
            }
            return createCheerioSelection(docId, []);
        }
    };
    return sel;
}

var cheerio = {
    load: function(html) {
        var docId = __cheerio_load(String(html || ''));
        var $ = function(selector) {
            return createCheerioWrapper(docId, selector);
        };
        $.html = function() {
            return __cheerio_html(docId, '');
        };
        $.details = function(selector) {
            return JSON.parse(__cheerio_details(docId, '', selector || ''));
        };
        return $;
    }
};
globalThis.cheerio = cheerio;
"#;

const REQUIRE_POLYFILL: &str = r#"
var require = function(moduleName) {
    if (moduleName === 'cheerio' || moduleName === 'cheerio-without-node-native' || moduleName === 'react-native-cheerio') {
        return cheerio;
    }
    if (moduleName === 'crypto-js') {
        return CryptoJS;
    }
    throw new Error("Module '" + moduleName + "' is not available in sandbox (bundle must be self-contained)");
};
globalThis.require = require;
"#;
