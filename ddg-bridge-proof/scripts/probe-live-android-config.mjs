#!/usr/bin/env node
import fs from "node:fs/promises";

const url = "https://staticcdn.duckduckgo.com/trackerblocking/config/v6/android-config.json";
const headers = {
  "accept": "application/json",
  "x-bug-bounty": "HackerOne-vincent0714",
};
const result = {
  endpoint: url,
  fetchedAt: new Date().toISOString(),
  status: null,
  contentType: null,
  etag: null,
  lastModified: null,
  version: null,
  topLevelKeys: [],
  messageBridge: null,
  navigatorInterface: null,
  privacyProFeature: null,
  duckAISubscriptionMessaging: null,
  evaluatedHostPolicy: [],
  error: null,
};

// Mirrors Content Scope Scripts matchHostname semantics:
// exact host or a child separated by a dot.
function matchesHost(host, configuredDomain) {
  return typeof configuredDomain === "string" &&
    (host === configuredDomain || host.endsWith("." + configuredDomain));
}

// Mirrors isUnprotectedDomain: walk from the full host toward its registrable
// parents and check the feature exception list at every level.
function isExcepted(host, exceptions) {
  const parts = host.split(".");
  if (parts.length === 1) {
    return exceptions.some((entry) => entry.domain === host);
  }
  while (parts.length > 1) {
    const candidate = parts.join(".");
    if (exceptions.some((entry) => entry.domain === candidate)) return true;
    parts.shift();
  }
  return false;
}

// Mirrors ConfigFeature domain-rule matching and ordered JSON patch application.
function evaluateSubscriptions(host, feature) {
  const settings = feature?.settings ?? {};
  const rules = Array.isArray(settings.domains) ? settings.domains : [];
  const matched = rules.filter((rule) => {
    const domainValues = Array.isArray(rule.domain) ? rule.domain : [rule.domain];
    return domainValues.some((domain) => matchesHost(host, domain));
  });
  let value = settings.subscriptions ?? null;

  for (const rule of matched) {
    for (const patch of rule.patchSettings ?? []) {
      if (patch.path === "/subscriptions" &&
          (patch.op === "replace" || patch.op === "add")) {
        value = patch.value;
      }
    }
  }

  return {
    defaultValue: settings.subscriptions ?? null,
    matchedRules: matched.map((rule) => rule.domain ?? null),
    finalValue: value,
    enabled: value === "enabled",
  };
}

function evaluateNavigatorInterface(host, feature) {
  const settings = feature?.settings ?? {};
  const domains = Array.isArray(settings.privilegedDomains)
    ? settings.privilegedDomains
    : [];
  const matched = domains
    .filter((entry) => matchesHost(host, entry.domain))
    .map((entry) => entry.domain);
  const excepted = isExcepted(host, feature?.exceptions ?? []);
  const featureEnabled = feature?.state === "enabled" && !excepted;
  return {
    featureState: feature?.state ?? null,
    minSupportedVersion: feature?.minSupportedVersion ?? null,
    excepted,
    matchedPrivilegedDomains: matched,
    privilegedBridgeAvailable: featureEnabled && matched.length > 0,
  };
}

try {
  const response = await fetch(url, { headers, redirect: "follow" });
  result.status = response.status;
  result.contentType = response.headers.get("content-type");
  result.etag = response.headers.get("etag");
  result.lastModified = response.headers.get("last-modified");
  if (!response.ok) throw new Error("HTTP " + response.status);

  const body = await response.json();
  result.version = body.version ?? null;
  result.topLevelKeys = Object.keys(body).sort();

  const features = body.features ?? {};
  const pick = (entry) => {
    if (!entry || typeof entry !== "object") return null;
    const settings = entry.settings ?? {};
    const domains = Array.isArray(settings.domains) ? settings.domains : [];
    return {
      state: entry.state ?? null,
      minSupportedVersion: entry.minSupportedVersion ?? null,
      exceptions: Array.isArray(entry.exceptions) ? entry.exceptions : [],
      settings: {
        subscriptions: settings.subscriptions ?? null,
        privilegedDomains: settings.privilegedDomains ?? null,
        domains: domains.map((rule) => ({
          domain: rule.domain ?? null,
          condition: rule.condition ?? null,
          patchSettings: rule.patchSettings ?? null,
        })),
      },
    };
  };

  const messageBridge = features.messageBridge;
  const navigatorInterface = features.navigatorInterface;
  const privacyPro = features.privacyPro;
  result.messageBridge = pick(messageBridge);
  result.navigatorInterface = pick(navigatorInterface);
  if (privacyPro && typeof privacyPro === "object") {
    const toggle = privacyPro.features?.duckAISubscriptionMessaging ?? null;
    result.privacyProFeature = {
      state: privacyPro.state ?? null,
      minSupportedVersion: privacyPro.minSupportedVersion ?? null,
      maxSupportedVersion: privacyPro.maxSupportedVersion ?? null,
      features: Object.keys(privacyPro.features ?? {}).sort(),
    };
    result.duckAISubscriptionMessaging = toggle ? {
      state: toggle.state ?? null,
      minSupportedVersion: toggle.minSupportedVersion ?? null,
      maxSupportedVersion: toggle.maxSupportedVersion ?? null,
      rollout: toggle.rollout ?? null,
      targets: toggle.targets ?? [],
      exceptions: toggle.exceptions ?? [],
    } : {
      present: false,
      codeDefault: "TRUE (RealSubscriptions.kt)",
    };
  } else {
    result.privacyProFeature = null;
    result.duckAISubscriptionMessaging = {
      present: false,
      codeDefault: "TRUE (RealSubscriptions.kt)",
      note: "No privacyPro feature entry in the public Android config payload",
    };
  }

  const hosts = [
    "duckduckgo.com",
    "sub.duckduckgo.com",
    "start.duckduckgo.com",
    "external-content.duckduckgo.com",
    "internalapps.duckduckgo.com",
    "nested.internalapps.duckduckgo.com",
    "duck.ai",
    "sub.duck.ai",
    "example.com",
  ];

  result.evaluatedHostPolicy = hosts.map((host) => {
    const messageBridgeExcepted = isExcepted(host, messageBridge?.exceptions ?? []);
    const navigator = evaluateNavigatorInterface(host, navigatorInterface);
    const subscriptions = evaluateSubscriptions(host, messageBridge);
    return {
      host,
      messageBridgeEnabled:
        messageBridge?.state === "enabled" && !messageBridgeExcepted,
      messageBridgeExcepted,
      subscriptions,
      navigatorInterface: navigator,
      nativeDispatcherRegistrableDomain:
        host === "duckduckgo.com" || host.endsWith(".duckduckgo.com")
          ? "duckduckgo.com (passes handler eTLD+1 allowlist)"
          : null,
    };
  });
} catch (error) {
  result.error = String(error);
}

await fs.mkdir("evidence", { recursive: true });
await fs.writeFile(
  "evidence/live-android-remote-config.json",
  JSON.stringify(result, null, 2) + "\n",
  "utf8",
);
console.log(JSON.stringify(result, null, 2));
if (result.status !== 200 || result.error) process.exitCode = 1;
