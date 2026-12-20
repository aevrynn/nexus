package org.nexus.android.ui

import androidx.compose.runtime.Composable

@Composable
internal fun formatLiveRuleType(type: String): String = when (type.trim().lowercase()) {
    "domain", "domain-full" -> nxT("域名", "Domain")
    "domain-suffix" -> nxT("域名后缀", "Suffix")
    "domain-keyword" -> nxT("关键词", "Keyword")
    "domain-regex" -> nxT("正则", "Regex")
    "ip", "ip-cidr", "ip_cidr" -> "IP"
    "rule-set", "rule_set", "ruleset" -> nxT("规则集", "Rule set")
    "port" -> nxT("端口", "Port")
    "protocol" -> nxT("协议", "Protocol")
    "network" -> nxT("传输层", "Transport")
    "package", "android-package", "android_packages" -> nxT("应用", "App")
    "default", "final" -> nxT("默认", "Default")
    "" -> nxT("规则", "Rule")
    else -> type
}

@Composable
internal fun formatLiveRuleAction(action: String): String = when (action.trim().lowercase()) {
    "route" -> nxT("分流", "Route")
    "reject", "block" -> nxT("拦截", "Reject")
    "direct" -> nxT("直连", "Direct")
    "hijack-dns" -> nxT("DNS 劫持", "DNS hijack")
    "" -> nxT("分流", "Route")
    else -> action
}
