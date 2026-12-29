"use strict";
const groups = {inbounds:"入站", outbounds:"出站", endpoints:"端点", services:"服务"};
const identifier = /^[A-Za-z_][A-Za-z0-9_-]*$/;
function check(ok, message) { if (!ok) throw Error(message); }
function quote(s) {
    check(typeof s === "string" && !/[\u0000-\u001f\u007f-\u009f\u2028\u2029\ud800-\udfff]/u.test(s), "文本含无效字符");
    return JSON.stringify(s);
}
function validate(info) {
    check(typeof info.library === "string" && identifier.test(info.library), "库名无效");
    check((Object.hasOwn(info, "path") !== Object.hasOwn(info, "builtin")) &&
        (info.path ? /^(\/|[a-z]:[\\/]|\\\\)/i.test(info.path) : !!info.builtin), "需要绝对路径或内置标识");
    quote(info.path || info.builtin);
    check(Array.isArray(info.protocols) && info.protocols.length, "缺少协议");
    const seen = new Set();
    for (const p of info.protocols) {
        check(Object.hasOwn(groups, p.role) && (p.name === undefined ||
            (typeof p.name === "string" && p.name.split(".").every(part => identifier.test(part)))), "协议或角色无效");
        const key = p.role + "." + (p.name || "");
        check(!seen.has(key), "重复的协议和角色");
        seen.add(key);
        if (p.fields === undefined || p.fields === "string") continue;
        check(Array.isArray(p.fields) && p.fields.length > 0, "字段列表无效");
        const names = new Set();
        for (const f of p.fields) {
            check(typeof f.name === "string" && identifier.test(f.name) && !names.has(f.name) &&
                ["string","integer","boolean"].includes(f.type), "字段名称或类型无效");
            check(f.label === undefined || typeof f.label === "string", "字段标题无效");
            names.add(f.name);
        }
    }
    return info;
}
function renderKdl(info, p, input) {
    const name = info.library + (p.name ? "." + p.name : "");
    const src = info.path ? "path=" + quote(info.path) : "builtin=" + quote(info.builtin);
    check(input.tag.trim() && new TextEncoder().encode(input.tag).length <= 255, "请输入有效实例名");
    const lines = ["libraries {", "    library " + quote(info.library) + " " + src, "}", "",
        p.role + " {", "    " + name + " " + quote(input.tag) + " {"];
    if (p.role === "inbounds" || p.role === "outbounds") {
        check(input.host.trim() && /^\d+$/.test(input.port) && +input.port > 0 && +input.port <= 65535, "请输入地址和 1–65535 的端口");
        lines.push("        " + (p.role === "inbounds" ? "listen" : "server") +
            " host=" + quote(input.host) + " port=" + Number(input.port));
    }
    if (p.fields === "string") lines.push("        options " + quote(input.options));
    else if (p.fields) {
        lines.push("        options {");
        for (const f of p.fields) {
            const raw = input.fields[f.name];
            if (raw === "" && f.optional === true) continue;
            check(typeof raw === "string" && raw !== "", "请填写 " + f.name);
            let value = quote(raw);
            if (f.type === "integer") {
                check(/^-?(0|[1-9]\d*)$/.test(raw) && Number.isSafeInteger(Number(raw)), f.name + " 需要安全整数");
                value = raw;
            } else if (f.type === "boolean") {
                check(raw === "true" || raw === "false", f.name + " 需要布尔值");
                value = "#" + raw;
            }
            lines.push("            " + f.name + " " + value);
        }
        check(lines.at(-1) !== "        options {", "至少填写一个结构化选项");
        lines.push("        }");
    }
    return lines.concat("    }", "}", "").join("\n");
}

function editor() {
    const el = id => document.getElementById(id);
    const form = el("form");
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
        el("note").textContent = info.path || "内置 · " + info.builtin;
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
            if (p.fields === "string") options = field(body, "选项");
            else if (p.fields) {
                const section = document.createElement("fieldset");
                body.append(section);
                for (const f of p.fields) fields.set(f.name, field(section,
                    (f.label || f.name) + (f.optional === true ? "（可选）" : ""), "",
                    f.type === "boolean" ? [["","请选择"],["true","开启"],["false","关闭"]] : null));
            }
            form.oninput = () => {
                try {
                    const values = Object.fromEntries(Array.from(fields, ([k, v]) => [k, v.value]));
                    show(renderKdl(info, p, {tag:tag.value, host:host?.value, port:port?.value,
                        options:options?.value, fields:values}));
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
