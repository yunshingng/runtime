#!/usr/bin/env python3
"""Read-only, reproducible source-chain audit for the DuckDuckGo Android bridge issue."""
import argparse
import json
import pathlib
import subprocess
import sys


def read(root: pathlib.Path, relative: str) -> str:
    path = root / relative
    if not path.is_file():
        raise FileNotFoundError(f"Required source file is missing: {path}")
    return path.read_text(encoding="utf-8")


def git_head(root: pathlib.Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--android", required=True, type=pathlib.Path)
    parser.add_argument("--css", required=True, type=pathlib.Path)
    parser.add_argument("--config", required=True, type=pathlib.Path)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()

    android = args.android.resolve()
    css = args.css.resolve()
    config = args.config.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    source = {
        "dispatcher": read(
            android,
            "content-scope-scripts/content-scope-scripts-impl/src/main/java/com/duckduckgo/contentscopescripts/impl/messaging/ContentScopeScriptsJsMessaging.kt",
        ),
        "subscriptions_handler": read(
            android,
            "subscriptions/subscriptions-impl/src/main/java/com/duckduckgo/subscriptions/impl/messaging/SubscriptionsContentScopeJsMessageHandler.kt",
        ),
        "subscriptions_helper": read(
            android,
            "subscriptions/subscriptions-impl/src/main/java/com/duckduckgo/subscriptions/impl/messaging/SubscriptionsJSHelper.kt",
        ),
        "dispatcher_test": read(
            android,
            "content-scope-scripts/content-scope-scripts-impl/src/test/java/com/duckduckgo/contentscopescripts/impl/messaging/ContentScopeScriptsJsMessagingTest.kt",
        ),
        "subscriptions_test": read(
            android,
            "subscriptions/subscriptions-impl/src/test/java/com/duckduckgo/subscriptions/impl/messaging/RealSubscriptionsJSHelperTest.kt",
        ),
        "hostname_matcher": read(css, "injected/src/utils.js"),
        "navigator_interface": read(css, "injected/src/features/navigator-interface.js"),
        "page_bridge": read(
            css, "injected/src/features/message-bridge/create-page-world-bridge.js"
        ),
        "navigator_config": read(config, "features/navigator-interface.jsonc"),
        "message_bridge_android_override": read(
            config, "overrides/android/message-bridge.jsonc"
        ),
        "navigator_interface_android_override": read(
            config, "overrides/android/navigator-interface.jsonc"
        ),
    }

    checks = {
        "native_dispatcher_uses_etld_plus_one": (
            "toTldPlusOne()" in source["dispatcher"]
            and "allowedDomains.contains(eTld)" in source["dispatcher"]
        ),
        "native_dispatcher_checks_full_host_or_etld": (
            "allowedDomains.contains(host)" in source["dispatcher"]
            and "allowedDomains.contains(eTld)" in source["dispatcher"]
        ),
        "subscriptions_handler_allows_application_host": (
            "AppUrl.Url.HOST" in source["subscriptions_handler"]
        ),
        "subscriptions_handler_exposes_get_auth_access_token": (
            '"getAuthAccessToken"' in source["subscriptions_handler"]
        ),
        "helper_reads_access_token_from_manager": (
            "subscriptionsManager.getAccessToken()" in source["subscriptions_helper"]
        ),
        "helper_serializes_token_in_callback": (
            "result.accessToken" in source["subscriptions_helper"]
            and "ACCESS_TOKEN" in source["subscriptions_helper"]
        ),
        "existing_android_test_covers_allowed_subdomain": (
            "when processing message with subdomain of allowed domain then process message"
            in source["dispatcher_test"]
        ),
        "existing_android_test_covers_token_callback": (
            "whenGetAuthAccessTokenRequestWithSuccessfulTokenThenReturnJsCallbackDataWithToken"
            in source["subscriptions_test"]
        ),
        "js_domain_matcher_accepts_subdomains": (
            "hostname.endsWith(`.${exceptionDomain}`)" in source["hostname_matcher"]
        ),
        "navigator_interface_gates_on_privileged_domains": (
            "matchConditionalFeatureSetting('privilegedDomains')"
            in source["navigator_interface"]
        ),
        "navigator_interface_exposes_page_world_bridge": (
            "createPageWorldBridge(featureName" in source["navigator_interface"]
            and "'createMessageBridge'" in source["navigator_interface"]
        ),
        "navigator_config_privileges_duckduckgo_root": (
            '"domain": "duckduckgo.com"' in source["navigator_config"]
        ),
        "android_message_bridge_config_enables_subscriptions_for_duckduckgo": (
            '"duckduckgo.com"' in source["message_bridge_android_override"]
            and '"/subscriptions"' in source["message_bridge_android_override"]
            and '"value": "enabled"' in source["message_bridge_android_override"]
        ),
        "android_navigator_interface_override_enabled": (
            '"state": "enabled"' in source["navigator_interface_android_override"]
        ),
    }

    critical = [
        "native_dispatcher_uses_etld_plus_one",
        "subscriptions_handler_allows_application_host",
        "subscriptions_handler_exposes_get_auth_access_token",
        "helper_reads_access_token_from_manager",
        "helper_serializes_token_in_callback",
        "js_domain_matcher_accepts_subdomains",
        "navigator_interface_gates_on_privileged_domains",
        "navigator_interface_exposes_page_world_bridge",
        "navigator_config_privileges_duckduckgo_root",
        "android_message_bridge_config_enables_subscriptions_for_duckduckgo",
    ]
    report = {
        "classification": (
            "STATIC_CHAIN_SUPPORTED"
            if all(checks[key] for key in critical)
            else "STATIC_CHAIN_INCOMPLETE"
        ),
        "source_revisions": {
            "duckduckgo_android": git_head(android),
            "duckduckgo_content_scope_scripts": git_head(css),
            "duckduckgo_privacy_configuration": git_head(config),
        },
        "checks": checks,
        "critical_checks_passed": sum(bool(checks[key]) for key in critical),
        "critical_checks_total": len(critical),
        "limitations": [
            "This proves the reviewed source/configuration path, not attacker control of a production DuckDuckGo subdomain.",
            "The included Android unit tests use test fixtures and mocks; they are not a live production app/page integration test.",
            "No user access token is requested, printed, saved, or transmitted by this harness.",
            "Remote exploitability and bounty eligibility still require evidence of an attacker-controlled, in-scope origin and confirmation of Android asset scope.",
        ],
    }

    (out / "source-audit.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# DuckDuckGo Android Native Bridge — source audit",
        "",
        f"**Classification:** {report['classification']}",
        f"**Critical checks:** {report['critical_checks_passed']}/{report['critical_checks_total']}",
        "",
        "## Source revisions",
    ]
    lines.extend(
        f"- {name}: `{revision}`"
        for name, revision in report["source_revisions"].items()
    )
    lines += ["", "## Checks"]
    lines.extend(
        f"- {'PASS' if passed else 'FAIL'} — {name}"
        for name, passed in checks.items()
    )
    lines += ["", "## Limitations"]
    lines.extend(f"- {item}" for item in report["limitations"])
    (out / "source-audit.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if report["classification"] == "STATIC_CHAIN_SUPPORTED" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"AUDIT ERROR: {error}", file=sys.stderr)
        raise SystemExit(2)
