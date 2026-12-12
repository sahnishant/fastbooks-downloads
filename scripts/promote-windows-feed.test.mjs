import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { makeWindowsRelease, promotion, verifyInstallerSignature } from "./promote-windows-feed.mjs";

function feed(version, signature = "test signature") {
    return { version, platforms: { "windows-x86_64": {
        signature, url: makeWindowsRelease("windows-v" + version).url,
    } } };
}

test("the Windows feed advances only to a newer version and refuses changed bytes at the same version", () => {
    assert.equal(promotion(feed("1.0.9"), feed("1.0.10")), "advance");
    assert.equal(promotion(feed("2.0.0"), feed("1.99.99")), "older");
    assert.equal(promotion(feed("1.0.6"), feed("1.0.6")), "unchanged");
    assert.throws(() => promotion(feed("1.0.6"), feed("1.0.6", "changed signature")), /cannot be replaced/);
    assert.throws(() => makeWindowsRelease("android-v1.0.6"), /Windows release tag/);
    assert.throws(() => makeWindowsRelease("windows-v1.0.6/other-file"), /numeric Windows release version/);
});

test("the published installer and version must both be signed", () => {
    const keyId = Buffer.from("test-key");
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const digest = createHash("blake2b512").update("installer").digest();
    const signature = sign(null, digest, privateKey);
    const packet = Buffer.concat([Buffer.from("ED"), keyId, signature]).toString("base64");
    const comment = "file:FastBooks_1.0.6_x64-setup.exe\tversion:1.0.6";
    const global = sign(null, Buffer.concat([signature, Buffer.from(comment)]), privateKey).toString("base64");
    const signed = Buffer.from(`untrusted comment: fixture\n${packet}\ntrusted comment: ${comment}\n${global}\n`).toString("base64");
    const rawPublicKey = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
    const publicKeyPacket = Buffer.concat([Buffer.from("Ed"), keyId, rawPublicKey]).toString("base64");
    const publicKeyText = Buffer.from("untrusted comment: fixture\n" + publicKeyPacket + "\n").toString("base64");
    assert.doesNotThrow(() => verifyInstallerSignature(signed, digest, "1.0.6", publicKeyText));
    assert.throws(() => verifyInstallerSignature(signed, digest, "1.0.7", publicKeyText), /does not match/);
    const tampered = createHash("blake2b512").update("replaced installer").digest();
    assert.throws(() => verifyInstallerSignature(signed, tampered, "1.0.6", publicKeyText), /does not match/);
});
