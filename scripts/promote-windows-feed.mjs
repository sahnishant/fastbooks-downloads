import { createHash, createPublicKey, verify } from "node:crypto";

const repo = "sahnishant/fastbooks-downloads";
const api = "https://api.github.com/repos/" + repo;
const channel = "windows-updates";
const feedPath = "windows-x64.json";
// This is the public verification key embedded in customer FastBooks 1.0.5.
const updaterKey = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDU5MDBEMTYwODI4Q0JGMzIKUldReXY0eUNZTkVBV1lWVW9HOThzZXN3MHhzM0pFTUhLalpObkl1TTRQYXo0d2w1NmxESWxCK3UK";

function parseVersion(value) {
    if (typeof value !== "string" || !/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(value)) {
        throw new Error("Expected a numeric Windows release version.");
    }
    return value.split(".").map(part => BigInt(part));
}

export function makeWindowsRelease(tag) {
    if (typeof tag !== "string" || !tag.startsWith("windows-v")) throw new Error("Expected a Windows release tag.");
    const version = tag.slice("windows-v".length);
    parseVersion(version);
    const filename = `FastBooks_${version}_x64-setup.exe`;
    return { version, filename, url: `https://github.com/${repo}/releases/download/${tag}/${filename}` };
}

function channelEntry(feed) {
    const release = makeWindowsRelease("windows-v" + feed?.version);
    const entry = feed.platforms?.["windows-x86_64"];
    if (entry?.url !== release.url || typeof entry.signature !== "string" || !entry.signature) {
        throw new Error("Invalid Windows update channel entry.");
    }
    return entry;
}

export function promotion(current, candidate) {
    const before = channelEntry(current);
    const after = channelEntry(candidate);
    const currentVersion = parseVersion(current.version);
    const nextVersion = parseVersion(candidate.version);
    for (let part = 0; part < currentVersion.length; part++) {
        if (nextVersion[part] > currentVersion[part]) return "advance";
        if (nextVersion[part] < currentVersion[part]) return "older";
    }
    if (before.signature !== after.signature) {
        throw new Error("A published Windows version cannot be replaced with different signed bytes.");
    }
    return "unchanged";
}

function decodePacket(encoded, length) {
    const data = Buffer.from(encoded || "", "base64");
    if (data.length !== length || data.toString("base64") !== encoded) {
        throw new Error("The Windows release has malformed signing data.");
    }
    return data;
}

export function verifyInstallerSignature(signatureText, digest, version, publicKey = updaterKey) {
    const [, keyLine] = Buffer.from(publicKey, "base64").toString("utf8").trimEnd().split(/\r?\n/);
    const [, signatureLine, trusted, globalLine] =
        Buffer.from(signatureText, "base64").toString("utf8").trimEnd().split(/\r?\n/);
    const key = decodePacket(keyLine, 42);
    const packet = decodePacket(signatureLine, 74);
    const global = decodePacket(globalLine, 64);
    const prefix = "trusted comment: ";
    if (packet.subarray(0, 2).toString("ascii") !== "ED" ||
        !packet.subarray(2, 10).equals(key.subarray(2, 10)) ||
        !trusted?.startsWith(prefix)) {
        throw new Error("The Windows installer does not use the trusted update key.");
    }
    const comment = trusted.slice(prefix.length);
    const signature = packet.subarray(10);
    const publicEd25519 = createPublicKey({
        key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), key.subarray(10)]),
        format: "der",
        type: "spki",
    });
    if (comment.split("\t").filter(part => part.startsWith("version:")).join() !== "version:" + version ||
        !verify(null, digest, publicEd25519, signature) ||
        !verify(null, Buffer.concat([signature, Buffer.from(comment)]), publicEd25519, global)) {
        throw new Error("The Windows installer or version does not match its updater signature.");
    }
}

function findAsset(release, filename, url, maxBytes) {
    const assets = release.assets.filter(asset => asset.name === filename);
    if (assets.length !== 1 || assets[0].state !== "uploaded" || assets[0].browser_download_url !== url ||
        !Number.isSafeInteger(assets[0].size) || assets[0].size < 1 || assets[0].size > maxBytes ||
        !/^sha256:[a-f0-9]{64}$/.test(assets[0].digest)) {
        throw new Error("Missing or invalid published asset " + filename + ".");
    }
    return assets[0];
}

async function readAsset(asset, onChunk) {
    const response = await fetch(asset.browser_download_url, { signal: AbortSignal.timeout(120_000) });
    if (!response.ok || !response.body) throw new Error("GitHub could not serve " + asset.name + ".");
    const sha = createHash("sha256");
    let size = 0;
    for await (const chunk of response.body) {
        size += chunk.length;
        if (size > asset.size) throw new Error("The published asset exceeds its recorded size.");
        sha.update(chunk);
        onChunk(chunk);
    }
    if (size !== asset.size || "sha256:" + sha.digest("hex") !== asset.digest) {
        throw new Error("The public bytes differ from the GitHub release asset digest.");
    }
}

async function requestApi(resource, { token, method = "GET", value } = {}) {
    const headers = {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        ...(token ? { Authorization: "Bearer " + token } : {}),
        ...(value ? { "Content-Type": "application/json" } : {}),
    };
    const response = await fetch(api + resource, {
        method, headers, body: JSON.stringify(value), redirect: "error", signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok) throw new Error(`GitHub ${method} ${resource} returned HTTP ${response.status}.`);
    return response.json();
}

async function readPublishedWindowsFeed(tag, token) {
    const { version, filename, url } = makeWindowsRelease(tag);
    const release = await requestApi("/releases/tags/" + tag, { token });
    if (release.draft || release.tag_name !== tag || !release.published_at) {
        throw new Error("Only an already-published Windows release may advance the feed.");
    }
    const executable = findAsset(release, filename, url, 250 * 1024 * 1024);
    const detached = findAsset(release, filename + ".sig", url + ".sig", 4096);
    const signatureParts = [];
    const digest = createHash("blake2b512");
    await Promise.all([
        readAsset(executable, chunk => digest.update(chunk)),
        readAsset(detached, chunk => signatureParts.push(chunk)),
    ]);
    const signature = Buffer.concat(signatureParts).toString("utf8").trim();
    verifyInstallerSignature(signature, digest.digest(), version);
    return { version, platforms: { "windows-x86_64": { url, signature } } };
}

async function main() {
    const [tag, mode] = process.argv.slice(2);
    const checkOnly = mode === "--check";
    const token = checkOnly ? undefined : process.env.GH_TOKEN;
    if (!checkOnly && (!token || process.env.GITHUB_REPOSITORY !== repo)) {
        throw new Error("Feed publication is restricted to the FastBooks downloads repository workflow.");
    }
    const candidate = await readPublishedWindowsFeed(tag, token);
    if (checkOnly) {
        console.log(JSON.stringify(candidate, null, 2));
        return;
    }
    const resource = "/contents/" + feedPath;
    const currentFile = await requestApi(resource + "?ref=" + channel, { token });
    const current = JSON.parse(Buffer.from(currentFile.content, "base64").toString("utf8"));
    const decision = promotion(current, candidate);
    if (decision !== "advance") {
        console.log(`Windows updater feed remains on ${current.version} (${decision}).`);
        return;
    }
    const content = Buffer.from(JSON.stringify(candidate, null, 2) + "\n");
    const published = await requestApi(resource, {
        token,
        method: "PUT",
        value: { branch: channel, message: "Promote Windows update " + candidate.version,
            sha: currentFile.sha, content: content.toString("base64") },
    });
    const blob = createHash("sha1").update("blob " + content.length + "\0").update(content).digest("hex");
    if (published.content?.sha !== blob) throw new Error("GitHub did not confirm the expected update feed bytes.");
    console.log("Promoted Windows update " + candidate.version + ".");
}

if (import.meta.main) await main();
