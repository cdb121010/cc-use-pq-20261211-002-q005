
import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { execute, catalog } from '../src/lab/run.mjs';
import { EvidenceStore } from '../src/archive/store.mjs';
import { ExportLedger } from '../src/archive/export-ledger.mjs';
import {
    createSenderCredential, readCredential, readPrivateKey,
} from '../src/external/credential.mjs';
import {
    buildExternalPackage, verifyExternalEnvelope, parseExternalPackage,
} from '../src/external/package.mjs';
import { compareExternalPackages } from '../src/external/compare.mjs';
import { evaluateFinding, validateDisclosure, RELATION } from '../src/external/disclosure.mjs';
import { cli, temp, standard, bright } from './support.mjs';

const betaCase = {
    schema: 1, name: 'test-beta',
    pixels: [1, 2, 3, 4, 5], limit: 8160, slot: 42,
};

async function setupSender(t, { components } = {}) {
    const dir = await temp(t);
    const all = catalog().map((item) => ({ sha256: item.sha256, label: item.name }));
    const credentialPath = join(dir, 'sender', 'credential.json');
    const keyPath = join(dir, 'sender', 'sender-key.pem');
    const created = await createSenderCredential({
        credentialPath, keyPath, senderId: 'test-lab',
        components: components ?? all,
    });
    const credential = await readCredential(credentialPath);
    const privateKey = await readPrivateKey(keyPath);
    return { dir, credential, privateKey, credentialPath, keyPath, all };
}

function signPackage(bundle, sender, over = {}) {
    return buildExternalPackage({
        bundle,
        credential: sender.credential,
        privateKey: sender.privateKey,
        exportId: '0123456789abcdef0123456789abcdef',
        now: '2026-01-01T00:00:00.000Z',
        ...over,
    });
}

test('two real runs share the full stage coordinates but carry different result bytes', async (t) => {
    const sender = await setupSender(t);
    const alpha = await execute({ artifact: 'reference', scenario: standard });
    const beta = await execute({ artifact: 'reference', scenario: betaCase });
    assert.equal(alpha.report.status, 'published');
    assert.equal(beta.report.status, 'published');
    assert.equal(alpha.origin.sha256, beta.origin.sha256);
    assert.notDeepEqual(alpha.report.afterPublication, beta.report.afterPublication);

    const pa = signPackage(alpha, sender);
    const pb = signPackage(beta, sender);
    assert.ok(pa.bytes <= 16 * 1024 && pb.bytes <= 16 * 1024);

    const va = verifyExternalEnvelope(pa.envelope, sender.credential);
    const vb = verifyExternalEnvelope(pb.envelope, sender.credential);
    assert.equal(va.verified, true);
    assert.equal(va.disclosure.finding.code, RELATION.WRITE_COMPLETED);
    assert.equal(vb.disclosure.finding.code, RELATION.WRITE_COMPLETED);

    // 外发时间线的阶段标记与帧坐标逐序相同。
    assert.deepEqual(
        va.disclosure.timeline.map((e) => [e.mark, e.frames.map((f) => `${f.functionIndex}:${f.offset}`)]),
        vb.disclosure.timeline.map((e) => [e.mark, e.frames.map((f) => `${f.functionIndex}:${f.offset}`)]),
    );

    const comparison = compareExternalPackages(
        { file: 'alpha.ext.json', result: va },
        { file: 'beta.ext.json', result: vb },
    );
    assert.equal(comparison.verdict, 'identical-disclosed-trajectory');
    assert.equal(comparison.timeline.sitesMatch, true);
    assert.equal(comparison.resultValues.disclosed, false);
    assert.equal(comparison.resultValues.canConfirmResultEquality, false);
    assert.equal(comparison.resultValues.equality, null);

    // 外发文本不含结果区原始字节、像素十六进制或任何禁止键。
    for (const [pack, bundle, secretPixel] of [
        [pa, alpha, Buffer.from(alpha.input.pixels).toString('hex')],
        [pb, beta, Buffer.from(beta.input.pixels).toString('hex')],
    ]) {
        assert.ok(!pack.text.includes(bundle.capture.after.published));
        assert.ok(!pack.text.includes(bundle.capture.before.published));
        assert.ok(!pack.text.includes(secretPixel));
        assert.doesNotMatch(pack.text, /"(pixels|slot|limit|input|wasm|fingerprint|bytes)"\s*:/u);
    }
});

test('post-write trap is ordered as write-before-anomaly and the clean trap has no write', async (t) => {
    const sender = await setupSender(t);
    const leaked = await execute({ artifact: 'early', scenario: bright });
    const alone = await execute({ artifact: 'interrupted', scenario: bright });
    const declined = await execute({ artifact: 'reference', scenario: bright });

    const leakedPack = signPackage(leaked, sender);
    const leakedVerified = verifyExternalEnvelope(leakedPack.envelope, sender.credential);
    assert.equal(leakedVerified.disclosure.finding.code, RELATION.WRITE_BEFORE_ANOMALY);
    assert.equal(leakedVerified.disclosure.finding.confirmed, true);
    const trapSite = leakedVerified.disclosure.endpoint.site;
    assert.equal(trapSite.functionIndex, 1);
    assert.equal(trapSite.op, 'unreachable');
    // 陷阱坐标紧邻写出调用（call 3）之后，顺序在坐标上也成立。
    const writeOuter = leakedVerified.disclosure.timeline[2].frames[1];
    assert.equal(writeOuter.op, 'call');
    assert.equal(writeOuter.target, 3);
    assert.ok(trapSite.offset > writeOuter.offset);

    const alonePack = signPackage(alone, sender);
    const aloneVerified = verifyExternalEnvelope(alonePack.envelope, sender.credential);
    assert.equal(aloneVerified.disclosure.finding.code, RELATION.ANOMALY_WITHOUT_WRITE);
    assert.equal(aloneVerified.disclosure.resultRegion.changed, false);
    assert.deepEqual(aloneVerified.disclosure.timeline.map((e) => e.mark), ['entered', 'prepared']);

    const declinedPack = signPackage(declined, sender);
    const declinedVerified = verifyExternalEnvelope(declinedPack.envelope, sender.credential);
    assert.equal(declinedVerified.disclosure.finding.code, RELATION.NO_WRITE_DECLINED);
    assert.equal(declinedVerified.disclosure.endpoint.kind, 'returned');
    // 返回码可能泄露资格判定，外发投影中不得出现 value 字段。
    assert.ok(!('value' in declinedVerified.disclosure.endpoint));

    const contrast = compareExternalPackages(
        { result: leakedVerified }, { result: aloneVerified });
    assert.equal(contrast.component.sameHash, false);
    assert.equal(contrast.ordering.left.writeBeforeAnomaly, true);
    assert.equal(contrast.ordering.right.writeBeforeAnomaly, false);
});

test('missing endpoint only exposes the proven prefix', async (t) => {
    const sender = await setupSender(t);
    const overflow = await execute({ artifact: 'overfull', scenario: standard });
    const pack = signPackage(overflow, sender);
    const verified = verifyExternalEnvelope(pack.envelope, sender.credential);
    assert.equal(verified.disclosure.endpoint.kind, 'interrupted');
    assert.equal(verified.disclosure.endpoint.complete, false);
    assert.equal(verified.disclosure.finding.code, RELATION.PARTIAL_PREFIX);
    assert.equal(verified.disclosure.finding.confirmed, false);
    assert.equal(verified.disclosure.finding.visibleThroughSeq, 16);
    assert.equal(verified.disclosure.timeline.length, 16);

    // 终点陷阱存在但帧不能归因时，即使有写出阶段也只承认到写出为止。
    const synthetic = {
        timeline: [{ seq: 1, mark: 'published', zone: 'published', attributed: true,
            frames: [{ functionIndex: 3, offset: 10, attributed: true, op: 'call', target: 0 }] }],
        endpoint: { kind: 'trap', complete: true, attributed: false, reason: 'unreachable',
            site: null, chain: [] },
    };
    assert.equal(evaluateFinding(synthetic).code, RELATION.WRITE_OBSERVED_ENDPOINT_UNPROVEN);
});

test('signature, credential registry and structural tampering are all rejected', async (t) => {
    const sender = await setupSender(t);
    const other = await setupSender(t);
    const alpha = await execute({ artifact: 'reference', scenario: standard });
    const pack = signPackage(alpha, sender);

    // 异凭据（不同密钥与凭据编号）。
    assert.throws(() => verifyExternalEnvelope(pack.envelope, other.credential),
        { code: 'ext-authenticity' });

    // 篡改签名一个字节。
    const tamperedSig = Buffer.from(pack.envelope.signature.value, 'base64');
    tamperedSig[0] ^= 0x01;
    const tamperedSignature = {
        ...pack.envelope,
        signature: { alg: 'Ed25519', value: tamperedSig.toString('base64') },
    };
    assert.throws(() => verifyExternalEnvelope(tamperedSignature, sender.credential),
        { code: 'ext-authenticity' });

    // 篡改已签名的业务字段而不重签。
    const mutated = structuredClone(pack.envelope);
    mutated.sender.senderId = 'forged-lab';
    assert.throws(() => verifyExternalEnvelope(mutated, sender.credential),
        { code: 'ext-authenticity' });

    // 结论与时间线不一致属于结构错误。
    const badFinding = structuredClone(pack.envelope);
    badFinding.finding.code = RELATION.WRITE_BEFORE_ANOMALY;
    assert.throws(() => verifyExternalEnvelope(badFinding, sender.credential),
        { code: 'invalid-ext' });

    // 构件不在事先登记清单内：凭据只登记 reference，却为 early 构件的执行签发。
    const referenceOnly = await setupSender(t, {
        components: [{ sha256: catalog().find((item) => item.name === 'reference').sha256, label: 'reference' }],
    });
    const leaked = await execute({ artifact: 'early', scenario: bright });
    const gated = signPackage(leaked, referenceOnly);
    assert.throws(() => verifyExternalEnvelope(gated.envelope, referenceOnly.credential),
        { code: 'component-not-registered' });

    // 解析器拒绝坏 JSON 与越界结构。
    assert.throws(() => parseExternalPackage('{not-json'), { code: 'invalid-evidence' });
    const huge = { ...pack.envelope, padding: 'x'.repeat(20 * 1024) };
    assert.throws(() => validateDisclosure(huge), { code: 'invalid-ext' });
});

test('export ledger maps an external id back to the fixed local evidence', async (t) => {
    const dir = await temp(t);
    const store = new EvidenceStore(dir);
    const bundle = await execute({ artifact: 'reference', scenario: standard });
    await store.put(bundle);
    const sender = await setupSender(t);
    const pack = signPackage(bundle, sender);
    const ledger = new ExportLedger(dir);
    const row = {
        format: 'specimen-export-ledger/1',
        exportId: pack.exportId,
        evidenceId: bundle.id,
        credentialId: sender.credential.credentialId,
        packageFile: '/tmp/alpha.ext.json',
        packageSha256: pack.sha256,
        bytes: pack.bytes,
        createdAt: new Date().toISOString(),
    };
    await ledger.record(row);
    const read = await ledger.read(pack.exportId);
    assert.equal(read.evidenceId, bundle.id);
    assert.ok(await stat(ledger.path(pack.exportId)));
    await assert.rejects(ledger.read('nope'), { code: 'invalid-id' });
    await assert.rejects(ledger.read('0'.repeat(32)), { code: 'ledger-missing' });
});

test('CLI external workflow: credential, export, offline verify, pair compare, lookup and replay', async (t) => {
    const dir = await temp(t);
    const alphaCasePath = join(dir, 'alpha.json');
    const betaCasePath = join(dir, 'beta.json');
    await writeFile(alphaCasePath, JSON.stringify({
        schema: 1, name: 'cli-alpha', pixels: standard.pixels, limit: 8160, slot: 11,
    }));
    await writeFile(betaCasePath, JSON.stringify(betaCase));

    const init = cli('credential-init', '--credential', join(dir, 'cred.json'),
        '--key', join(dir, 'key.pem'), '--sender-id', 'cli-lab');
    assert.equal(init.status, 0, JSON.stringify(init.error));
    assert.equal(init.data.registeredComponents, 8);

    const alphaRun = cli('run', '--store', dir, '--artifact', 'reference', '--case', alphaCasePath);
    const betaRun = cli('run', '--store', dir, '--artifact', 'reference', '--case', betaCasePath);
    const trapRun = cli('run', '--store', dir, '--artifact', 'early',
        '--case', 'fixtures/bright.json');
    assert.equal(alphaRun.status, 0);
    assert.equal(betaRun.status, 0);
    assert.equal(trapRun.data.status, 'unsafe-publication');

    const pkgDir = join(dir, 'packages');
    const alphaPkg = join(pkgDir, 'alpha.ext.json');
    const betaPkg = join(pkgDir, 'beta.ext.json');
    const trapPkg = join(pkgDir, 'trap.ext.json');
    for (const [id, out] of [
        [alphaRun.data.id, alphaPkg], [betaRun.data.id, betaPkg], [trapRun.data.id, trapPkg],
    ]) {
        const exported = cli('export', '--store', dir, id, '--out', out,
            '--key', join(dir, 'key.pem'), '--credential', join(dir, 'cred.json'));
        assert.equal(exported.status, 0, JSON.stringify(exported.error));
        assert.ok(exported.data.bytes <= 16 * 1024);
        assert.equal((await stat(out)).size, exported.data.bytes);
    }

    // 对照方视角：ext-verify 不需要 --store，仅凭凭据。
    const verified = cli('ext-verify', '--credential', join(dir, 'cred.json'), alphaPkg);
    assert.equal(verified.status, 0, JSON.stringify(verified.error));
    assert.equal(verified.data.verified, true);
    assert.equal(verified.data.package.finding.code, RELATION.WRITE_COMPLETED);

    const pair = cli('ext-compare', '--credential', join(dir, 'cred.json'), alphaPkg, betaPkg);
    assert.equal(pair.status, 0, JSON.stringify(pair.error));
    assert.equal(pair.data.verdict, 'identical-disclosed-trajectory');
    assert.equal(pair.data.timeline.sitesMatch, true);
    assert.equal(pair.data.resultValues.canConfirmResultEquality, false);

    const orderPair = cli('ext-compare', '--credential', join(dir, 'cred.json'), alphaPkg, trapPkg);
    assert.equal(orderPair.status, 0);
    assert.equal(orderPair.data.ordering.right.writeBeforeAnomaly, true);

    // 坏包被拒。
    const bad = cli('ext-verify', '--credential', join(dir, 'cred.json'),
        join(dir, 'cred.json')); // 凭据 JSON 不是外发件
    assert.equal(bad.status, 1);
    assert.equal(bad.error.error, 'invalid-ext');

    // 回库查找：外发件 -> 固定本地证物，并附带验签。
    const lookup = cli('ext-lookup', '--store', dir, alphaPkg,
        '--credential', join(dir, 'cred.json'));
    assert.equal(lookup.status, 0, JSON.stringify(lookup.error));
    assert.equal(lookup.data.ledgerRow.evidenceId, alphaRun.data.id);
    assert.equal(lookup.data.packageHashMatches, true);
    assert.equal(lookup.data.signature.valid, true);
    assert.equal(lookup.data.evidence.status, 'published');

    // 内部重放陷阱仍然 exact。
    const replay = cli('replay', '--store', dir, trapRun.data.id);
    assert.equal(replay.status, 0, JSON.stringify(replay.error));
    assert.equal(replay.data.exact, true);
    assert.equal(replay.data.rerun.status, 'unsafe-publication');
});
