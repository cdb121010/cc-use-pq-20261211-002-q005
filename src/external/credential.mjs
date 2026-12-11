
import {
    generateKeyPairSync, createPublicKey, createPrivateKey, sign, verify,
    randomBytes, createHash,
} from 'node:crypto';
import { mkdir, writeFile, chmod, readFile, lstat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { canonical } from '../evidence/canonical.mjs';
import { EvidenceError, insist, shape, shaFormat } from '../protocol.mjs';

export const CREDENTIAL_FORMAT = 'specimen-sender-credential/1';
export const EXTERNAL_FORMAT = 'specimen-external-evidence/1';
export const COMPARE_FORMAT = 'specimen-external-compare/1';
export const SIGNATURE_ALGORITHM = 'Ed25519';
export const EXT_MAX_BYTES = 16 * 1024;
const credentialIdPattern = /^cred-[0-9a-f]{24}$/u;
const senderIdPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u;

export function fingerprintOfPublicKey(keyObject) {
    const publicKey = keyObject?.type === 'private' ? createPublicKey(keyObject) : keyObject;
    const jwk = publicKey.export({ format: 'jwk' });
    insist(jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string',
        'invalid-credential', '只接受 Ed25519 核验密钥。');
    return createHash('sha256').update(Buffer.from(jwk.x, 'base64url')).digest('hex');
}

export function assertCredential(value) {
    shape(value, ['format', 'credentialId', 'senderId', 'createdAt', 'algorithm',
        'publicKeyPem', 'publicKeyFingerprint', 'components'], [], '送检方核验凭据', 'invalid-credential');
    insist(value.format === CREDENTIAL_FORMAT, 'invalid-credential', '核验凭据版本无法识别。');
    insist(credentialIdPattern.test(value.credentialId), 'invalid-credential', '凭据编号无效。');
    insist(senderIdPattern.test(value.senderId), 'invalid-credential', '送检方标识无效。');
    insist(typeof value.createdAt === 'string' && !Number.isNaN(Date.parse(value.createdAt)),
        'invalid-credential', '凭据登记时间无效。');
    insist(value.algorithm === SIGNATURE_ALGORITHM, 'invalid-credential', '凭据签名算法不受支持。');
    insist(typeof value.publicKeyPem === 'string' && value.publicKeyPem.includes('BEGIN PUBLIC KEY'),
        'invalid-credential', '凭据缺少公钥 PEM。');
    shaFormat(value.publicKeyFingerprint);
    let key;
    try {
        key = createPublicKey(value.publicKeyPem);
    } catch {
        throw new EvidenceError('invalid-credential', '凭据公钥无法解析。');
    }
    insist(fingerprintOfPublicKey(key) === value.publicKeyFingerprint,
        'invalid-credential', '凭据公钥指纹与公钥不符。');
    insist(Array.isArray(value.components) && value.components.length > 0,
        'invalid-credential', '凭据须登记至少一个送检构件指纹。');
    const seen = new Set();
    for (const component of value.components) {
        shape(component, ['sha256', 'label'], [], '登记构件', 'invalid-credential');
        shaFormat(component.sha256);
        insist(typeof component.label === 'string' && /^[a-z][a-z0-9-]{0,31}$/u.test(component.label),
            'invalid-credential', '登记构件标签无效。');
        insist(!seen.has(component.sha256), 'invalid-credential', '登记构件指纹重复。');
        seen.add(component.sha256);
    }
    return value;
}

export async function readCredential(path) {
    let text;
    try {
        text = await readFile(path, 'utf8');
    } catch (error) {
        throw new EvidenceError('credential-missing', '找不到送检方核验凭据。', { path, reason: error.code });
    }
    let value;
    try {
        value = JSON.parse(text);
    } catch {
        throw new EvidenceError('invalid-credential', '核验凭据不是合法 UTF-8 JSON。', { path });
    }
    return assertCredential(value);
}

export async function readPrivateKey(path) {
    let pem;
    try {
        pem = await readFile(path, 'utf8');
    } catch (error) {
        throw new EvidenceError('key-missing', '找不到送检方签名私钥。', { path, reason: error.code });
    }
    if (!pem.includes('BEGIN PRIVATE KEY')) {
        throw new EvidenceError('invalid-credential', '签名私钥须为 PKCS#8 PEM。', { path });
    }
    try {
        return createPrivateKey(pem);
    } catch {
        throw new EvidenceError('invalid-credential', '签名私钥无法解析。', { path });
    }
}

export function assertKeyMatchesCredential(privateKey, credential) {
    const fingerprint = fingerprintOfPublicKey(privateKey);
    insist(fingerprint === credential.publicKeyFingerprint, 'credential-key-mismatch',
        '签名私钥与事先登记的核验公钥不配对。', { credentialId: credential.credentialId });
}

export async function createSenderCredential({ credentialPath, keyPath, senderId, components, force = false }) {
    insist(typeof credentialPath === 'string' && credentialPath.length > 0, 'usage', '须指定凭据输出路径。');
    insist(typeof keyPath === 'string' && keyPath.length > 0, 'usage', '须指定私钥输出路径。');
    insist(senderIdPattern.test(senderId), 'usage', '送检方标识须为 1–64 位字母数字、点、下划线或连字符。');
    insist(Array.isArray(components) && components.length > 0, 'usage', '须登记至少一个构件。');
    const checked = components.map((component) => {
        insist(component && shaFormat(component.sha256) && typeof component.label === 'string',
            'usage', '登记构件描述无效。');
        return { sha256: component.sha256, label: component.label };
    });
    if (!force) {
        for (const target of [credentialPath, keyPath]) {
            try {
                await lstat(target);
                throw new EvidenceError('credential-exists', '凭据或私钥文件已存在；如需重新签发请显式使用 --force。',
                    { path: target });
            } catch (error) {
                if (error instanceof EvidenceError) throw error;
                if (error.code !== 'ENOENT') throw error;
            }
        }
    }
    const { publicKey, privateKey } = generateKeyPairSync(SIGNATURE_ALGORITHM.toLowerCase());
    const credential = {
        format: CREDENTIAL_FORMAT,
        credentialId: 'cred-' + randomBytes(12).toString('hex'),
        senderId,
        createdAt: new Date().toISOString(),
        algorithm: SIGNATURE_ALGORITHM,
        publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
        publicKeyFingerprint: fingerprintOfPublicKey(publicKey),
        components: checked,
    };
    await mkdir(dirname(resolve(credentialPath)), { recursive: true, mode: 0o700 });
    await mkdir(dirname(resolve(keyPath)), { recursive: true, mode: 0o700 });
    const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    await writeFile(keyPath, keyPem, { mode: 0o600, flag: force ? 'w' : 'wx' });
    await chmod(keyPath, 0o600).catch(() => {});
    await writeFile(credentialPath, JSON.stringify(credential, null, 2) + '\n',
        { mode: 0o644, flag: force ? 'w' : 'wx' });
    await chmod(credentialPath, 0o644).catch(() => {});
    return { credential, credentialPath, keyPath };
}

export function signDisclosure(disclosure, privateKey) {
    return sign(null, Buffer.from(canonical(disclosure), 'utf8'), privateKey).toString('base64');
}

export function verifyDisclosureSignature(disclosure, signatureValue, credential) {
    insist(typeof signatureValue === 'string' && /^[A-Za-z0-9+/]{86}={2}$/u.test(signatureValue),
        'invalid-ext', '外发件签名编码无效。');
    const signature = Buffer.from(signatureValue, 'base64');
    insist(signature.length === 64 && signature.toString('base64') === signatureValue,
        'invalid-ext', '外发件签名不是规范的 Ed25519 签名。');
    try {
        return verify(null, Buffer.from(canonical(disclosure), 'utf8'),
            createPublicKey(credential.publicKeyPem), signature);
    } catch {
        return false;
    }
}
