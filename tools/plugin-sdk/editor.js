"use strict";
const groups = {inbounds:"入站", outbounds:"出站", endpoints:"端点", services:"服务"};
const identifier = /^[A-Za-z_][A-Za-z0-9_-]*$/;
const protocolId = /^[A-Za-z0-9_-]{1,255}$/;
// BEGIN generated library names
// Generated from plugins/plugins.toml by scripts/generate-protocol-manifest.py.
const reservedNames = new Set([
    "anytls", "auto-detect-interface", "block", "bridge", "default", "direct", "endpoint", "fallback",
    "finalmask", "fixed-tcp", "fixed-udp", "grpc", "h2mux", "http", "http-connect", "httpupgrade",
    "hysteria2", "inbound", "interface", "libraries", "library", "listener-users", "load-balance", "mark",
    "masque", "masque-client", "masque-server", "memory-watchdog", "mixed", "naive", "netbird",
    "network-strategy", "network-type", "openconnect", "openvpn-client", "openvpn-server", "outbound",
    "plugin", "reality", "redirect", "reference", "reverse-tunnel", "selector", "shadowsocks", "shadowtls",
    "smux", "snell", "sni-demux", "socks5", "ssh", "tailscale", "tproxy", "trojan", "tuic", "tun",
    "url-test", "vless", "websocket", "wireguard", "xhttp"
]);
const reservedPrefixes = ["default-"];
// END generated library names
function validateLibrary(name) {
    check(typeof name === "string" && name.length <= 255 && identifier.test(name), "库名无效");
    check(!reservedNames.has(name) && !reservedPrefixes.some(prefix => name.startsWith(prefix)), "库名与保留名称冲突");
}
function check(ok, message) { if (!ok) throw Error(message); }
function quote(s) {
    check(typeof s === "string" && !/[\u0000-\u001f\u007f-\u009f\u2028\u2029\ud800-\udfff]/u.test(s), "文本含无效字符");
    return JSON.stringify(s);
}
const absolute = /^(\/|[a-z]:[\\/]|\\\\)/i;
const commonFields = new Map([
    ["host-stream", "宿主出站标签"],
    ["host-tls", "宿主 TLS 服务器名称"],
    ["host-password-file", "宿主凭据文件绝对路径"],
    ["detour", "前置出站标签"],
    ["control-http", "控制面路径前缀（多个用空格分隔）"],
]);
function controlPrefixes(raw) {
    const paths = raw.trim().split(/\s+/).map(p => p.replace(/\/$/, ""));
    check(paths.length <= 16, "最多挂载 16 个前缀");
    paths.forEach((p, i) => {
        check(p.startsWith("/") && !/^\/(v1|metrics)(\/|$)/.test(p) &&
            p.slice(1).split("/").every(s => /^[a-zA-Z0-9._~-]+$/.test(s) && s !== "." && s !== ".."),
            "请输入有效的控制面前缀，/v1 和 /metrics 已保留");
        check(!paths.slice(0, i).some(q => (p + "/").startsWith(q + "/") || (q + "/").startsWith(p + "/")),
            "控制面前缀不能重复或相互包含");
    });
    return paths.map(quote).join(" ");
}
function fieldValue(f, raw) {
    check(typeof raw === "string" && raw !== "", "请填写 " + f.name);
    if (f.type === "integer") {
        check(/^-?(0|[1-9]\d*)$/.test(raw) && Number.isSafeInteger(Number(raw)), f.name + " 需要安全整数");
        return raw;
    }
    if (f.type === "boolean") {
        check(raw === "true" || raw === "false", f.name + " 需要布尔值");
        return "#" + raw;
    }
    if (f.type === "enum") check(f.values.includes(raw), f.name + " 选项无效");
    return quote(raw);
}
function initial(f) {
    return Object.hasOwn(f, "default") ? String(f.default) : "";
}
function choices(f) {
    const list = f.type === "enum" ? f.values.map(v => [v, v]) :
        f.type === "boolean" ? [["true","开启"],["false","关闭"]] : null;
    return list && [["","请选择"], ...list];
}
function validate(info) {
    validateLibrary(info.library);
    check(Object.hasOwn(info, "path") !== Object.hasOwn(info, "module"), "需要绝对路径或模块标识");
    if (Object.hasOwn(info, "path")) {
        check(typeof info.path === "string" && absolute.test(info.path), "库路径必须是绝对路径");
        quote(info.path);
    } else {
        check(typeof info.module === "string" && protocolId.test(info.module), "模块标识无效");
    }
    check(Array.isArray(info.protocols) && info.protocols.length, "缺少协议");
    const seen = new Set();
    for (const p of info.protocols) {
        check(typeof p.role === "string" && Object.hasOwn(groups, p.role) && (p.name === undefined ||
            (typeof p.name === "string" && protocolId.test(p.name))), "协议或角色无效");
        const key = p.role + "." + (p.name || "");
        check(!seen.has(key), "重复的协议和角色");
        seen.add(key);
        if (p.common !== undefined) {
            check(Array.isArray(p.common) && p.common.every(k => commonFields.has(k)) &&
                new Set(p.common).size === p.common.length, "公共设置无效或重复");
            check(!p.common.includes("host-tls") || p.common.includes("host-stream"), "宿主 TLS 需要宿主出站");
            check(!p.common.includes("detour") || p.role === "outbounds", "前置出站只适用于出站");
            check(p.role !== "services" || !p.common.includes("host-stream"), "服务不支持宿主出站");
            check(!p.common.includes("control-http") || (p.role === "services" && p.common.length === 1),
                "控制面挂载只适用于服务，不能与出站或凭据设置混用");
        }
        check(p.listenerUsers === undefined || (typeof p.listenerUsers === "boolean" && p.common?.includes("control-http")),
            "用户目录需要控制面服务");
        if (p.fields === undefined || p.fields === "string") continue;
        check(Array.isArray(p.fields) && p.fields.length > 0, "字段列表无效");
        const names = new Set();
        for (const f of p.fields) {
            check(typeof f.name === "string" && identifier.test(f.name) && !names.has(f.name) &&
                ["string","integer","boolean","enum"].includes(f.type), "字段名称或类型无效");
            check(f.label === undefined || typeof f.label === "string", "字段标题无效");
            check(f.optional === undefined || typeof f.optional === "boolean", "可选标记无效");
            check(f.secret === undefined || f.secret === false, "离线编辑器不接收明文凭据，请改用宿主凭据文件或安全客户端");
            if (f.type === "enum") {
                check(Array.isArray(f.values) && f.values.length && new Set(f.values).size === f.values.length &&
                    f.values.every(v => typeof v === "string" && v && quote(v)), "枚举选项无效或重复");
            } else check(f.values === undefined, "只有枚举支持选项");
            if (Object.hasOwn(f, "default")) {
                const type = f.type === "integer" ? "number" : f.type === "enum" ? "string" : f.type;
                check(typeof f.default === type, f.name + " 默认值类型无效");
                fieldValue(f, initial(f));
            }
            names.add(f.name);
        }
    }
    return info;
}
function renderKdl(info, p, input) {
    validateLibrary(info.library);
    const name = info.library + (p.name ? "." + p.name : "");
    const src = info.path ? "path=" + quote(info.path) : "module=" + quote(info.module);
    check(input.tag.trim() && new TextEncoder().encode(input.tag).length <= 255, "请输入有效实例名");
    const lines = ["libraries {", "    - " + quote(info.library) + " " + src, "}", "", p.role + " {"];
    if (p.listenerUsers) {
        check(input.allowUsers === true, "此服务请求管理监听用户和计量，请确认授权");
        lines.push("    listener-users");
    }
    lines.push("    " + name + " " + quote(input.tag) + " {");
    if (p.role === "inbounds" || p.role === "outbounds") {
        check(input.host.trim() && /^\d+$/.test(input.port) && +input.port > 0 && +input.port <= 65535, "请输入地址和 1–65535 的端口");
        lines.push("        " + (p.role === "inbounds" ? "listen" : "server") +
            " host=" + quote(input.host) + " port=" + Number(input.port));
    }
    for (const key of p.common || []) {
        const value = input.common?.[key];
        check(typeof value === "string" && value.trim(), "请填写" + commonFields.get(key));
        if (key === "host-password-file") check(absolute.test(value), "凭据文件需要绝对路径");
        if (key === "control-http") lines.push("        control-http " + controlPrefixes(value) +
            (p.listenerUsers ? " users=#true" : ""));
        else if (key === "host-tls") lines.push("        host-tls { server-name " + quote(value) + "; verify #true; }");
        else lines.push("        " + key + " " + quote(value));
    }
    if (p.fields === "string") lines.push("        options " + quote(input.options));
    else if (p.fields) {
        lines.push("        options {");
        for (const f of p.fields) {
            const raw = Object.hasOwn(input.fields, f.name) ? input.fields[f.name] : initial(f);
            if (raw === "" && f.optional === true) continue;
            lines.push("            " + f.name + " " + fieldValue(f, raw));
        }
        check(lines.at(-1) !== "        options {", "至少填写一个结构化选项");
        lines.push("        }");
    }
    return lines.concat("    }", "}", "").join("\n");
}

function editor() {
    const el = id => document.getElementById(id);
    const form = el("form");
    form.onsubmit = event => event.preventDefault();
    let content = "", generation = 0;
    function show(text, error = "") {
        content = text;
        el("issue").textContent = error;
        el("preview").textContent = text;
        el("status").textContent = "";
        el("save").disabled = el("copy").disabled = !text;
    }
    function field(parent, title, value = "", options = null) {
        const label = document.createElement("label");
        label.textContent = title;
        const control = document.createElement(options ? "select" : "input");
        if (options) for (const [key, text] of options) control.add(new Option(text, key));
        control.value = value;
        label.append(control);
        parent.append(label);
        return control;
    }
    function load(info) {
        el("title").textContent = info.library;
        el("note").textContent = info.path || "模块 · " + info.module;
        const select = field(form, "角色与协议", "0", info.protocols.map((p, i) =>
            [String(i), groups[p.role] + " · " + (p.name || info.library)]));
        const tag = field(form, "实例名", info.library);
        const body = document.createElement("div");
        body.style.display = "contents";
        form.append(body);
        function rebuild() {
            body.replaceChildren();
            const p = info.protocols[select.selectedIndex];
            const fields = new Map();
            let host, port, options;
            if (p.role === "inbounds" || p.role === "outbounds") {
                const listen = p.role === "inbounds";
                host = field(body, listen ? "监听地址" : "服务器", listen ? "127.0.0.1" : "");
                port = field(body, "端口", listen ? "1080" : "443");
                port.inputMode = "numeric";
            }
            const common = new Map();
            for (const key of p.common || []) common.set(key, field(body, commonFields.get(key)));
            const grant = p.listenerUsers && field(body, "监听用户和流量计量", "",
                [["", "未授权"], ["allow", "允许管理用户、修改凭据和清零统计"]]);
            if (p.fields === "string") options = field(body, "选项");
            else if (p.fields) {
                const section = document.createElement("fieldset");
                body.append(section);
                for (const f of p.fields) fields.set(f.name, field(section,
                    (f.label || f.name) + (f.optional === true ? "（可选）" : ""), initial(f), choices(f)));
            }
            form.oninput = () => {
                try {
                    const values = Object.fromEntries(Array.from(fields, ([k, v]) => [k, v.value]));
                    show(renderKdl(info, p, {tag:tag.value, host:host?.value, port:port?.value,
                        common:Object.fromEntries(Array.from(common, ([k,v]) => [k,v.value])),
                        allowUsers:grant?.value === "allow", options:options?.value, fields:values}));
                } catch (e) { show("", e.message); }
            };
            form.oninput();
        }
        select.onchange = rebuild;
        rebuild();
    }
    el("choose").onclick = () => el("file").click();
    el("file").onchange = async event => {
        const file = event.target.files[0];
        if (!file) return;
        const ticket = ++generation;
        event.target.value = "";
        form.replaceChildren();
        form.oninput = null;
        el("title").textContent = file.name;
        el("note").textContent = "";
        show("");
        try {
            check(file.size <= 262144, "文件不能超过 256 KiB");
            const text = await file.text();
            if (ticket === generation) load(validate(JSON.parse(text)));
        } catch (e) { if (ticket === generation) show("", e.message); }
    };
    el("copy").onclick = async () => {
        try { await navigator.clipboard.writeText(content); el("status").textContent = "已复制"; }
        catch { el("status").textContent = "浏览器限制剪贴板，请手动复制"; }
    };
    el("save").onclick = () => {
        const link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([content], {type:"text/plain;charset=utf-8"}));
        link.download = "plugin.kdl";
        link.click();
        URL.revokeObjectURL(link.href);
    };
}
if (typeof document !== "undefined") editor();
else if (typeof module !== "undefined") module.exports = {validate, renderKdl};
