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
  error: null,
};

try {
  const response = await fetch(url, { headers, redirect: "follow" });
  result.status = response.status;
  result.contentType = response.headers.get("content-type");
  result.etag = response.headers.get("etag");
  result.lastModified = response.headers.get("last-modified");
  if (!response.ok) throw new Error(`HTTP ${response.status}`);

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

  result.messageBridge = pick(features.messageBridge);
  result.navigatorInterface = pick(features.navigatorInterface);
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
