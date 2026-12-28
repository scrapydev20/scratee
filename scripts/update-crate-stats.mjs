#!/usr/bin/env node
// Fetches official crates.io download counts and GitHub Release binary downloads
// and writes them to apps/web/data/crate-stats.json so the static website can
// display install counts same-origin without any third-party browser requests.

import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const CRATES = [
  { name: 'scratee', role: 'CLI' },
  { name: 'scratee-core', role: 'Core library' },
  { name: 'scratee-log', role: 'Log adapter' },
  { name: 'scratee-pdf', role: 'PDF adapter' },
  { name: 'scratee-tui', role: 'Terminal TUI' },
  { name: 'scratee-mcp', role: 'MCP server' },
];

const REPO = 'scrapydev20/scratee';
const USER_AGENT = 'scratee-stats-updater (+https://github.com/scrapydev20/scratee)';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchCrate(name) {
  const res = await fetch(`https://crates.io/api/v1/crates/${encodeURIComponent(name)}`, {
    headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
  });
  if (res.status === 404) {
    return { published: false, downloads: 0, recent_downloads: 0, version: null };
  }
  if (!res.ok) {
    throw new Error(`crates.io ${name}: HTTP ${res.status}`);
  }
  const data = await res.json();
  const c = data.crate || {};
  return {
    published: true,
    downloads: Number(c.downloads || 0),
    recent_downloads: Number(c.recent_downloads || 0),
    version: c.max_stable_version || c.newest_version || null,
  };
}

async function fetchReleaseDownloads() {
  const headers = { 'User-Agent': USER_AGENT, Accept: 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await fetch(`https://api.github.com/repos/${REPO}/releases?per_page=100`, { headers });
  if (!res.ok) {
    throw new Error(`GitHub releases: HTTP ${res.status}`);
  }
  const releases = await res.json();
  let total = 0;
  for (const rel of releases) {
    for (const asset of rel.assets || []) {
      if (/\.(tar\.gz|zip)$/i.test(asset.name || '')) {
        total += Number(asset.download_count || 0);
      }
    }
  }
  return total;
}

async function main() {
  const crates = [];
  let totalCrateDownloads = 0;
  let totalRecentDownloads = 0;

  for (let i = 0; i < CRATES.length; i++) {
    const entry = CRATES[i];
    const info = await fetchCrate(entry.name);
    crates.push({
      name: entry.name,
      role: entry.role,
      ...info,
      url: `https://crates.io/crates/${entry.name}`,
    });
    totalCrateDownloads += info.downloads;
    totalRecentDownloads += info.recent_downloads;
    // Respect crates.io crawler guidance: 1 request per second.
    if (i < CRATES.length - 1) await sleep(1100);
  }

  let githubReleaseDownloads = null;
  try {
    githubReleaseDownloads = await fetchReleaseDownloads();
  } catch (err) {
    console.warn(`warning: could not fetch GitHub release downloads: ${err.message}`);
  }

  const out = {
    updated_at: new Date().toISOString().slice(0, 10),
    source: 'crates.io + GitHub Releases',
    total_crate_downloads: totalCrateDownloads,
    total_recent_downloads: totalRecentDownloads,
    github_release_downloads: githubReleaseDownloads,
    crates,
  };

  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const dest = resolve(root, 'apps/web/data/crate-stats.json');
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, `${JSON.stringify(out, null, 2)}\n`, 'utf8');
  console.log(`Wrote ${dest} (total crates.io downloads: ${totalCrateDownloads})`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
