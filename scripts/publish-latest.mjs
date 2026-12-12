// Public release boundary: validate packages in staging, then replace only valid target records.
import { createHash, createPublicKey, verify } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { verifySource } from "./source-proof.mjs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const xml = (text) => text.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]);

// Tauri's .sig is base64-wrapped minisign. Verify both the payload and the trusted
// comment before reading its version. Interoperability fixtures come from tauri signer.
function verifiedVersion(bytes, encoded, publicKey) {
  const key = Buffer.from(publicKey.trim(), "base64").toString("utf8").trim().split(/\r?\n/);
  const lines = Buffer.from(encoded.trim(), "base64").toString("utf8").trim().split(/\r?\n/);
  const pk = Buffer.from(key[1] ?? "", "base64");
  const signature = Buffer.from(lines[1] ?? "", "base64");
  const global = Buffer.from(lines[3] ?? "", "base64");
  if (key.length !== 2 || lines.length !== 4 || pk.length !== 42 || pk.subarray(0, 2).toString() !== "Ed"
    || signature.length !== 74 || signature.subarray(0, 2).toString() !== "ED"
    || !pk.subarray(2, 10).equals(signature.subarray(2, 10)) || global.length !== 64
    || !lines[2].startsWith("trusted comment: ")) throw new Error("Invalid updater signature/key");
  const ed25519 = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), pk.subarray(10)]), format: "der", type: "spki" });
  const trusted = lines[2].slice(17);
  if (!verify(null, createHash("blake2b512").update(bytes).digest(), ed25519, signature.subarray(10))
    || !verify(null, Buffer.concat([signature.subarray(10), Buffer.from(trusted)]), ed25519, global)) throw new Error("Updater signature verification failed");
  const versions = trusted.split("\t").filter((field) => field.startsWith("version:"));
  if (versions.length !== 1) throw new Error("Missing signed updater version");
  return versions[0].slice(8).replace(/^v/, "");
}

export async function publishRelease({ release, assetsDir, siteDir, publicKey, sourcesDir, appIdentifier = "com.getmitori.mitori", site = "https://updates.getmitori.com" }) {
  const result = { published: [], errors: [] };
  const writes = new Map();
  if (release.prerelease || release.draft) return result;
  const version = release.tag_name?.replace(/^v/, "");
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error("Release tag must be vX.Y.Z");
  if (!release.published_at || Number.isNaN(Date.parse(release.published_at))) throw new Error("Release publication date is invalid");
  const asset = (name) => {
    if (typeof name !== "string" || !/^[\w. ()+-]+$/.test(name) || name.includes("..")) throw new Error("Unsafe asset name");
    const matches = release.assets.filter((candidate) => candidate.name === name);
    if (matches.length !== 1) throw new Error(`Expected exactly one asset: ${name}`);
    const url = new URL(matches[0].browser_download_url);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash
      || !url.pathname.endsWith(`/${encodeURIComponent(name)}`)) throw new Error("Release asset requires its matching HTTPS package URL");
    return matches[0];
  };
  const offer = async (target, relative, feed, extras = {}) => {
    const path = join(siteDir, relative);
    const previous = await readFile(path, "utf8").catch((error) => { if (error.code === "ENOENT") return null; throw error; });
    if (previous) {
      const old = JSON.parse(previous);
      if (!/^\d+\.\d+\.\d+$/.test(old.version)) throw new Error("Existing feed version is invalid; refusing replacement");
      const before = old.version.split(".").map(BigInt), after = version.split(".").map(BigInt);
      const difference = after.map((part, i) => part - before[i]).find((part) => part !== 0n) ?? 0n;
      if (difference < 0n) return;
      if (target === "windows-x86_64" && (old.msixUrl || /\.msix$/i.test(old.url ?? "")) && !feed.msixUrl && !/\.msix$/i.test(feed.url)) throw new Error("Missing MSIX would strand installed MSIX clients");
      if (difference === 0n && ((old.sha256 && old.sha256 !== feed.sha256)
        || (old.msixSha256 && old.msixSha256 !== feed.msixSha256)
        || (old.download && old.download.sha256 !== feed.download?.sha256)
        || (old.platforms && JSON.stringify(old.platforms) !== JSON.stringify(feed.platforms)))) throw new Error("Existing version has different package bytes/signature");
    }
    const json = `${JSON.stringify(feed, null, 2)}\n`;
    if (previous === json) return;
    writes.set(path, json);
    for (const [extra, content] of Object.entries(extras)) {
      writes.set(join(siteDir, extra), content);
    }
    result.published.push(target);
  };
  const exe = release.assets.filter((asset) => /-setup\.exe$/i.test(asset.name));
  const msix = release.assets.filter((asset) => /\.msix$/i.test(asset.name));
  if (exe.length || msix.length) {
    try {
      if (exe.length > 1 || msix.length > 1) throw new Error("Ambiguous Windows packages");
      const record = release.assets.find((entry) => entry.name === "mitori-windows-x86_64.json");
      if (record) {
        asset(record.name);
        const metadata = JSON.parse(await readFile(join(assetsDir, record.name), "utf8"));
        if (metadata.schemaVersion !== 1 || metadata.target !== "windows-x86_64" || metadata.version !== version) throw new Error("Invalid Windows target metadata");
        for (const [kind, packages] of [["exe", exe], ["msix", msix]]) {
          if (packages.length) {
            const expected = metadata.packages?.[kind];
            if (!expected || expected.asset !== packages[0].name || expected.sha256 !== digest(await readFile(join(assetsDir, packages[0].name)))) throw new Error("Windows package checksum/metadata differs");
          } else if (metadata.packages?.[kind]) throw new Error("Windows target package is missing");
        }
        if (!exe.length) throw new Error("New Windows releases must keep the legacy EXE package");
      }
      const selected = asset((exe[0] ?? msix[0]).name);
      const url = selected.browser_download_url;
      const sha256 = digest(await readFile(join(assetsDir, selected.name)));
      const feed = { version, notes: release.body ?? "", pubDate: release.published_at, url, sha256 };
      const extras = {};
      let download = url;
      if (msix.length) {
        const signed = asset(msix[0].name);
        const file = join(assetsDir, signed.name);
        const bytes = await readFile(file);
        if (bytes.readUInt32LE(0) !== 0x04034b50) throw new Error("MSIX is not a ZIP package");
        const manifest = process.platform === "win32"
          ? execFileSync(join(process.env.SystemRoot ?? "C:/Windows", "System32/tar.exe"), ["-xOf", file, "AppxManifest.xml"], { encoding: "utf8", maxBuffer: 1024 * 1024 })
          : execFileSync("unzip", ["-p", file, "AppxManifest.xml"], { encoding: "utf8", maxBuffer: 1024 * 1024 });
        const identity = manifest.match(/<Identity\s[^>]*\/?\s*>/)?.[0] ?? "";
        const attr = (name) => (identity.match(new RegExp(`\\s${name}="([^"]*)"`))?.[1] ?? "").replace(/&(amp|quot|apos|lt|gt);/g, (_, entity) => ({ amp: "&", quot: '"', apos: "'", lt: "<", gt: ">" })[entity]);
        if (attr("Name") !== "GetMitori.Mitori" || !attr("Publisher").startsWith("CN=") || attr("Version") !== `${version}.0` || attr("ProcessorArchitecture") !== "x64") throw new Error("MSIX identity/version/architecture differs");
        feed.msixUrl = signed.browser_download_url;
        feed.msixSha256 = digest(bytes);
        download = `${site}/stable/Mitori.appinstaller`;
        extras["stable/Mitori.appinstaller"] = `<?xml version="1.0" encoding="utf-8"?>\n<AppInstaller xmlns="http://schemas.microsoft.com/appx/appinstaller/2017/2" Version="${version}.0" Uri="${xml(download)}">\n  <MainPackage Name="${xml(attr("Name"))}" Publisher="${xml(attr("Publisher"))}" Version="${version}.0" ProcessorArchitecture="x64" Uri="${xml(signed.browser_download_url)}" />\n</AppInstaller>\n`;
      }
      extras["stable/download/index.html"] = `<!doctype html>\n<meta charset="utf-8">\n<title>Download Mitori</title>\n<meta http-equiv="refresh" content="0; url=${xml(download)}">\n<p><a href="${xml(download)}">Download Mitori ${version}</a></p>\n`;
      await offer("windows-x86_64", "stable/latest.json", feed, extras);
    } catch (error) { result.errors.push({ target: "windows-x86_64", message: error.message }); }
  }
  for (const [target, key, kind] of [["macos-aarch64", "darwin-aarch64", "dmg"], ["linux-x86_64", "linux-x86_64", "appimage"]]) {
    const recordAsset = release.assets.find((asset) => asset.name === `mitori-${target}.json`);
    if (!recordAsset) continue;
    try {
      asset(recordAsset.name);
      const metadata = JSON.parse(await readFile(join(assetsDir, recordAsset.name), "utf8"));
      if (metadata.schemaVersion !== 1 || metadata.target !== target || metadata.version !== version
        || metadata.download?.package !== kind || !["preview", "supported"].includes(metadata.status)
        || typeof metadata.minimumSystem !== "string" || !metadata.minimumSystem.trim()) throw new Error("Invalid target package metadata");
      if (!sourcesDir) throw new Error("Corresponding source directory is required");
      await verifySource(join(sourcesDir, metadata.source?.tag ?? ""), metadata.source);
      const updater = asset(metadata.updater.asset);
      const initial = asset(metadata.download.asset);
      if (kind === "appimage" && initial.name !== updater.name) throw new Error("Linux initial download must be the same signed AppImage");
      asset(metadata.updater.signatureAsset);
      if (!(kind === "dmg" ? /\.dmg$/i : /\.AppImage$/).test(initial.name)
        || !(kind === "dmg" ? /\.app\.tar\.gz$/ : /\.AppImage$/).test(updater.name)) throw new Error("Wrong target package kind");
      const bytes = await readFile(join(assetsDir, updater.name));
      const signature = await readFile(join(assetsDir, metadata.updater.signatureAsset), "utf8");
      if (verifiedVersion(bytes, signature, publicKey) !== version) throw new Error("Signed updater version differs from release");
      if (digest(bytes) !== metadata.updater.sha256 || digest(await readFile(join(assetsDir, initial.name))) !== metadata.download.sha256) throw new Error("Package checksum differs");
      if (target === "linux-x86_64" && !(bytes.length >= 64 && bytes.subarray(0, 7).equals(Buffer.from([127, 69, 76, 70, 2, 1, 1]))
        && bytes.subarray(8, 11).equals(Buffer.from([65, 73, 2])) && bytes.readUInt16LE(18) === 62)) throw new Error("Wrong Linux AppImage architecture/format");
      if (target === "macos-aarch64") execFileSync(process.platform === "win32" ? "python" : "python3", [fileURLToPath(new URL("./check-macos.py", import.meta.url)), join(assetsDir, updater.name), appIdentifier, version], { stdio: ["ignore", "pipe", "pipe"] });
      const feed = { version, notes: release.body ?? "", pub_date: release.published_at,
        platforms: { [key]: { url: updater.browser_download_url, signature } },
        download: { url: initial.browser_download_url, package: kind, sha256: metadata.download.sha256, status: metadata.status, minimumSystem: metadata.minimumSystem } };
      await offer(target, `stable/${target}/latest.json`, feed);
    } catch (error) {
      result.errors.push({ target, message: error.message });
    }
  }
  // All candidate validation has finished. I/O failures are global failures,
  // never per-target warnings: the workflow must not commit a partial write.
  for (const [path, content] of writes) {
    await mkdir(join(path, ".."), { recursive: true });
    await writeFile(path, content);
  }
  return result;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({ options: { release: { type: "string" }, assets: { type: "string" }, sources: { type: "string" }, "site-dir": { type: "string" }, "public-key": { type: "string" }, identifier: { type: "string" } } });
  if (!values.release || !values.assets || !values["site-dir"]) throw new Error("--release, --assets and --site-dir are required");
  const result = await publishRelease({ release: JSON.parse(await readFile(values.release, "utf8")), assetsDir: values.assets, sourcesDir: values.sources,
    siteDir: values["site-dir"], publicKey: await readFile(values["public-key"] ?? new URL("./updater-public.key", import.meta.url), "utf8"), appIdentifier: values.identifier });
  console.log(JSON.stringify(result, null, 2));
  for (const error of result.errors) console.error(`${error.target}: ${error.message}`);
  if (result.errors.length && !result.published.length) process.exitCode = 1;
}
