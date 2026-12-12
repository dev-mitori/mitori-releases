import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { execFileSync } from "node:child_process";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const safe = (name) => typeof name === "string" && /^[\w.-]+$/.test(name) && !name.includes("..");

/** Verify the published completion marker AND original archive/recipe bytes. */
export async function verifySource(sourceDir, expected) {
  if (!expected || !safe(expected.tag) || !safe(expected.archive) || !/^[a-f0-9]{64}$/.test(expected.pin ?? "") || !/^[a-f0-9]{64}$/.test(expected.sha256 ?? "")) throw new Error("Missing or invalid corresponding-source proof");
  const marker = JSON.parse(await readFile(join(sourceDir, "source.json"), "utf8").catch(() => { throw new Error("Corresponding source completion marker is unavailable"); }));
  if (marker.schemaVersion !== 1 || ["tag", "pin", "archive", "sha256"].some((key) => marker[key] !== expected[key])) throw new Error("Corresponding source completion marker differs");
  const archive = join(sourceDir, expected.archive);
  if (hash(await readFile(archive)) !== expected.sha256) throw new Error("Corresponding source archive checksum differs");
  // A relative archive name: GNU tar reads "C:\..." as a remote host.
  const member = (name) => execFileSync("tar", ["-xOf", basename(archive), `./${name}`], { cwd: dirname(archive), maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  const manifestText = member("ffmpeg-unix.json"), recipe = member("build-ffmpeg-unix.sh");
  const manifest = JSON.parse(manifestText);
  if (manifest.sourceTag !== expected.tag || `${manifest.name}-source.tar.xz` !== expected.archive || hash(Buffer.concat([manifestText, recipe])) !== expected.pin) throw new Error("Corresponding source recipe/pin differs");
  if (!member("README.txt").length || !Array.isArray(manifest.sources) || !manifest.sources.length) throw new Error("Incomplete corresponding source archive");
  for (const input of manifest.sources) {
    if (!safe(input.file) || hash(member(input.file)) !== input.sha256) throw new Error("Corresponding upstream source checksum differs");
  }
  return marker;
}
