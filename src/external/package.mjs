
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile, unlink } from 'node:fs/promises';
import { dirname } from 'node:path';
import { digestBytes, parseUtf8 } from '../evidence/canonical.mjs';
import { EvidenceError, insist } from '../protocol.mjs';
import {
    EXT_MAX_BYTES, SIGNATURE_ALGORITHM, assertCredential,
    signDisclosure, verifyDisclosureSignature,
} from './credential.mjs';
import { assertDisclosureMinimal, discloseBundle, validateDisclosure } from './disclosure.mjs';

export function newExportId() {
    return randomBytes(16).toString('hex');
}

// 生成可单独验收的外发件：白名单投影 + 送检方 Ed25519 签名 + 16 KiB 上限。
export function buildExternalPackage({ bundle, credential, privateKey, exportId = newExportId(), now }) {
    assertCredential(credential);
    insist(typeof privateKey === 'object' && privateKey !== null, 'invalid-credential', '需要已加载的签名私钥。');
    insist(/^[0-9a-f]{32}$/u.test(exportId), 'usage', '外发编号须为 32 位小写十六进制。');
    const issuedAt = new Date(now ?? Date.now()).toISOString();
    const disclosure = discloseBundle(bundle, { exportId, issuedAt, credential });
    assertDisclosureMinimal(disclosure);
    const signatureValue = signDisclosure(disclosure, privateKey);
    const envelope = { ...disclosure, signature: { alg: SIGNATURE_ALGORITHM, value: signatureValue } };
    const text = JSON.stringify(envelope, null, 2) + '\n';
    const bytes = Buffer.byteLength(text, 'utf8');
    insist(bytes <= EXT_MAX_BYTES, 'ext-too-large',
        '外发公开载荷超过 16 KiB 上限。', { bytes, maxBytes: EXT_MAX_BYTES });
    return { envelope, text, bytes, exportId, sha256: digestBytes(text), disclosure };
}

export function parseExternalPackage(text, label = '外发件') {
    const envelope = parseUtf8(Buffer.from(text, 'utf8'), label);
    insist(envelope !== null && typeof envelope === 'object' && !Array.isArray(envelope),
        'invalid-ext', label + '必须是记录对象。');
    const { signature, ...disclosure } = envelope;
    insist(signature !== null && typeof signature === 'object'
        && signature.alg === SIGNATURE_ALGORITHM && typeof signature.value === 'string',
        'invalid-ext', label + '缺少有效的送检方签名。');
    validateDisclosure(disclosure);
    assertDisclosureMinimal(disclosure);
    return { envelope, disclosure, signature };
}

export function verifyExternalEnvelope(envelope, credential) {
    assertCredential(credential);
    insist(envelope !== null && typeof envelope === 'object' && !Array.isArray(envelope),
        'invalid-ext', '外发件必须是记录对象。');
    const { signature, ...disclosure } = envelope;
    validateDisclosure(disclosure);
    assertDisclosureMinimal(disclosure);
    insist(signature && signature.alg === SIGNATURE_ALGORITHM && typeof signature.value === 'string',
        'invalid-ext', '外发件缺少有效的送检方签名。');
    insist(disclosure.sender.credentialId === credential.credentialId, 'ext-authenticity',
        '外发件声明的送检方凭据与对照方登记凭据不是同一份。',
        { packageCredentialId: disclosure.sender.credentialId, registeredCredentialId: credential.credentialId });
    const valid = verifyDisclosureSignature(disclosure, signature.value, credential);
    insist(valid, 'ext-authenticity', '外发件签名未通过事先登记的送检方核验凭据。');
    const registered = credential.components.find((component) =>
        component.sha256 === disclosure.component.sha256);
    insist(registered, 'component-not-registered',
        '外发件实际使用的构件指纹不在事先登记的构件清单内。', { sha256: disclosure.component.sha256 });
    insist(registered.label === disclosure.component.label, 'component-not-registered',
        '外发件构件标签与登记记录不一致。',
        { registeredLabel: registered.label, packageLabel: disclosure.component.label });
    return {
        verified: true,
        disclosure,
        credentialId: credential.credentialId,
        senderId: credential.senderId,
        credentialFingerprint: credential.publicKeyFingerprint,
        componentRegistered: true,
    };
}

export async function readExternalPackageFile(path, credential) {
    const bytes = await readFile(path);
    insist(bytes.length > 0 && bytes.length <= EXT_MAX_BYTES, 'ext-too-large',
        '外发件文件为空或超过 16 KiB 公开载荷上限。', { bytes: bytes.length, maxBytes: EXT_MAX_BYTES });
    const parsed = parseExternalPackage(bytes.toString('utf8'), '外发件文件');
    const verification = verifyExternalEnvelope(parsed.envelope, credential);
    return { ...parsed, ...verification, fileBytes: bytes.length, fileSha256: digestBytes(bytes) };
}

export async function writeExternalPackageFile(path, text) {
    await mkdir(dirname(path), { recursive: true, mode: 0o755 });
    const temporary = dirname(path) + '/.pending-ext-' + randomUUID();
    try {
        await writeFile(temporary, text, { mode: 0o644 });
        await rename(temporary, path);
    } catch (error) {
        await unlink(temporary).catch(() => {});
        throw error;
    }
}
