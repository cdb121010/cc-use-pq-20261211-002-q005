
// 外发证物端到端演示（真实命令行）：
//   两组实际执行 -> 相同阶段轨迹、不同结果字节（数值只留本地）
//   一次写出后的陷阱（early + bright）-> write-before-anomaly，并本地重放
//   一次缺少终点的采集中断（overfull）-> 只可见证实前缀
//   对照方仅凭事先登记的凭据在无存档目录验签、对照两份外发件
//   回到原实验室用 ext-lookup 找回固定本地证物
// 所有产物写在 build/external-demo（.gitignore 已忽略 /build/）。
import assert from 'node:assert/strict';
import { rm, mkdir, writeFile, copyFile, readFile, stat, access } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const cli = join(root, 'src', 'cli.mjs');
const demo = join(root, 'build', 'external-demo');
const paths = {
    sender: join(demo, 'sender'),
    store: join(demo, 'witnesses'),
    cases: join(demo, 'cases'),
    packages: join(demo, 'packages'),
    collab: join(demo, 'collab'),
    inbox: join(demo, 'collab', 'inbox'),
    reports: join(demo, 'reports'),
};

function runCli(args, { cwd = root, label } = {}) {
    const command = spawnSync(process.execPath, [cli, ...args], {
        encoding: 'utf8', cwd, timeout: 20_000,
    });
    if (command.error) throw command.error;
    let data = null;
    let error = null;
    if (command.stdout?.trim()) {
        try { data = JSON.parse(command.stdout); } catch { /* 非 JSON 时保留原文 */ }
    }
    if (command.stderr?.trim()) {
        try { error = JSON.parse(command.stderr); } catch { error = { raw: command.stderr }; }
    }
    return { status: command.status, data, error, stdout: command.stdout, stderr: command.stderr, label };
}

function must(args, options) {
    const result = runCli(args, options);
    assert.equal(result.status, 0, `命令失败: ${args.join(' ')}\n${result.stderr ?? result.stdout}`);
    assert.ok(result.data, `命令未返回 JSON: ${args.join(' ')}`);
    return result.data;
}

function mustFail(args, expectedCode, options) {
    const result = runCli(args, options);
    assert.notEqual(result.status, 0, `应当失败但成功: ${args.join(' ')}`);
    assert.equal(result.error?.error, expectedCode,
        `期望错误 ${expectedCode}，实际 ${JSON.stringify(result.error)}`);
    return result.error;
}

async function writeJson(path, value) {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(value, null, 2) + '\n', 'utf8');
}

async function exists(path) {
    return access(path).then(() => true).catch(() => false);
}

const narrative = [];
function say(line) {
    narrative.push(line);
    console.log(line);
}

async function main() {
    await rm(demo, { recursive: true, force: true });
    for (const directory of Object.values(paths)) await mkdir(directory, { recursive: true });

    // ---- 1. 送检方生成事先登记的核验凭据（公钥凭据可分发，私钥留本地）----
    const credential = must(['credential-init',
        '--credential', join(paths.sender, 'credential.json'),
        '--key', join(paths.sender, 'sender-key.pem'),
        '--sender-id', 'imaging-lab-a']);
    await copyFile(join(paths.sender, 'credential.json'), join(paths.collab, 'credential.json'));
    say(`[登记] 送检方 ${credential.senderId} 的核验凭据 ${credential.credentialId}，`
        + `登记构件 ${credential.registeredComponents} 个；对照方持有 collab/credential.json。`);

    // ---- 2. 两组实际执行：同构件、同阶段路径，不同结果字节（输入仅写本地）----
    const alphaCase = {
        schema: 1, name: 'alpha-tile',
        pixels: [7, 11, 5, 9, 10, 22, 6, 3], limit: 8160, slot: 11,
    };
    const betaCase = {
        schema: 1, name: 'beta-tile',
        pixels: [1, 2, 3, 4, 5], limit: 8160, slot: 42,
    };
    const alphaCasePath = join(paths.cases, 'alpha.json');
    const betaCasePath = join(paths.cases, 'beta.json');
    await writeFile(alphaCasePath, JSON.stringify(alphaCase, null, 2) + '\n');
    await writeFile(betaCasePath, JSON.stringify(betaCase, null, 2) + '\n');

    const alpha = must(['run', '--store', paths.store, '--artifact', 'reference',
        '--case', alphaCasePath, '--metrics']);
    const beta = must(['run', '--store', paths.store, '--artifact', 'reference',
        '--case', betaCasePath, '--metrics']);
    // ---- 3. 写出后陷阱复演工况：early 构件在超阈分支先提交结果区再 unreachable ----
    const gamma = must(['run', '--store', paths.store, '--artifact', 'early',
        '--case', join(root, 'fixtures', 'bright.json'), '--metrics']);
    // ---- 4. 缺少终点：overfull 触发采集预算中断，只留下前缀 ----
    const delta = must(['run', '--store', paths.store, '--artifact', 'overfull',
        '--case', join(root, 'fixtures', 'normal.json'), '--metrics']);

    assert.equal(alpha.status, 'published');
    assert.equal(beta.status, 'published');
    assert.deepEqual(alpha.order, ['entered', 'prepared', 'published']);
    assert.deepEqual(beta.order, alpha.order);
    assert.equal(alpha.sha256, beta.sha256, '两组必须使用同一构件');
    assert.notDeepEqual(alpha.afterPublication, beta.afterPublication, '两组结果数值必须不同');
    assert.equal(gamma.status, 'unsafe-publication');
    assert.deepEqual(gamma.order, ['entered', 'prepared', 'published']);
    assert.equal(gamma.terminal.kind, 'trap');
    assert.equal(gamma.terminal.reason, 'unreachable');
    assert.equal(delta.status, 'incomplete');
    assert.equal(delta.terminal.kind, 'interrupted');
    assert.equal(delta.terminal.reason, 'trace-budget');
    assert.equal(delta.order.length, 16);

    const alphaRegion = must(['inspect', '--store', paths.store, alpha.id, '--region', 'published']);
    const betaRegion = must(['inspect', '--store', paths.store, beta.id, '--region', 'published']);
    const gammaRegion = must(['inspect', '--store', paths.store, gamma.id, '--region', 'published']);
    const secretHex = {
        alphaResult: alphaRegion.after,
        betaResult: betaRegion.after,
        gammaResult: gammaRegion.after,
        alphaPixels: Buffer.from(alphaCase.pixels).toString('hex'),
        betaPixels: Buffer.from(betaCase.pixels).toString('hex'),
    };
    assert.notEqual(secretHex.alphaResult, secretHex.betaResult);
    say(`[执行] A=${alpha.id.slice(0, 12)}… 阶段 ${alpha.order.join('→')}，本地结果字 ${JSON.stringify(alpha.afterPublication)}`);
    say(`[执行] B=${beta.id.slice(0, 12)}… 阶段 ${beta.order.join('→')}，本地结果字 ${JSON.stringify(beta.afterPublication)}`);
    say(`[执行] C=${gamma.id.slice(0, 12)}… ${gamma.status}：写出后 ${gamma.terminal.reason}`);
    say(`[执行] D=${delta.id.slice(0, 12)}… ${delta.status}（${delta.terminal.reason}，${delta.order.length} 个前缀阶段）`);

    // ---- 5. 生成四份外发件 ----
    const exports_ = {};
    const packageSpecs = [
        ['alpha', alpha.id, 'alpha.ext.json', 'write-completed'],
        ['beta', beta.id, 'beta.ext.json', 'write-completed'],
        ['gamma', gamma.id, 'gamma-trap.ext.json', 'write-before-anomaly'],
        ['delta', delta.id, 'delta-partial.ext.json', 'partial-prefix'],
    ];
    for (const [key, evidenceId, fileName, expectedRelation] of packageSpecs) {
        const out = join(paths.packages, fileName);
        const exported = must(['export', '--store', paths.store, evidenceId,
            '--out', out,
            '--key', join(paths.sender, 'sender-key.pem'),
            '--credential', join(paths.sender, 'credential.json')]);
        assert.equal(exported.relation, expectedRelation, `${key} 结论不符`);
        const fileStat = await stat(out);
        assert.ok(fileStat.size <= 16 * 1024, `${fileName} 超过 16 KiB`);
        assert.equal(exported.bytes, fileStat.size);
        exports_[key] = { ...exported, file: out, size: fileStat.size };
        await copyFile(out, join(paths.inbox, fileName));
        say(`[外发] ${fileName} ${fileStat.size} B（上限 16384）exportId=${exported.exportId.slice(0, 12)}… 结论=${exported.relation}`);
    }

    // ---- 6. 隐私审计：外发文件不得含禁止键名或任何已知秘密字节串 ----
    const forbiddenKeys = new Set(['input', 'pixels', 'limit', 'slot', 'wasm', 'binary', 'module',
        'bytes', 'hex', 'before', 'after', 'capture', 'fingerprint', 'runtime', 'report',
        'draft', 'seal', 'sum', 'count']);
    function walkKeys(value, found = []) {
        if (Array.isArray(value)) { value.forEach((item) => walkKeys(item, found)); return found; }
        if (value && typeof value === 'object') {
            for (const [key, item] of Object.entries(value)) {
                if (forbiddenKeys.has(key)) found.push(key);
                walkKeys(item, found);
            }
        }
        return found;
    }
    const privacyAudit = {};
    for (const [key, , fileName] of packageSpecs) {
        const text = await readFile(exports_[key].file, 'utf8');
        const parsed = JSON.parse(text);
        const leakedKeys = walkKeys(parsed.disclosure ?? parsed);
        const forbiddenSubstrings = [
            secretHex.alphaResult, secretHex.betaResult, secretHex.gammaResult,
            secretHex.alphaPixels, secretHex.betaPixels,
        ].filter((secret) => secret && text.includes(secret));
        assert.deepEqual(leakedKeys, [], `${fileName} 出现禁止字段 ${leakedKeys}`);
        assert.deepEqual(forbiddenSubstrings, [], `${fileName} 含可直接读取的秘密字节`);
        privacyAudit[key] = { bytes: exports_[key].size, forbiddenKeys: leakedKeys, secretSubstrings: forbiddenSubstrings };
    }
    say('[隐私] 四份外发件均无输入/槽位/结果字段与秘密字节串，且均 ≤ 16 KiB。');

    // ---- 7. 对照方机器：只有凭据和 inbox 外发件，没有本地存档 ----
    const verifyResults = {};
    for (const [key, , fileName, expectedRelation] of packageSpecs) {
        const verified = must(['ext-verify', '--credential', 'credential.json',
            'inbox/' + fileName], { cwd: paths.collab });
        assert.equal(verified.verified, true);
        assert.equal(verified.credentialId, credential.credentialId);
        assert.equal(verified.componentRegistered, true);
        assert.equal(verified.package.finding.code, expectedRelation);
        verifyResults[key] = verified;
        await writeJson(join(paths.reports, `verify-${key}.json`), verified);
    }
    say('[对照] 对照方用登记凭据离线验签四份外发件全部通过，构件指纹均在登记清单内。');

    // 负面对照 1：用另一份未登记私钥对应的凭据验签 -> 拒绝
    must(['credential-init', '--credential', join(paths.sender, 'other-credential.json'),
        '--key', join(paths.sender, 'other-key.pem'), '--sender-id', 'other-lab']);
    mustFail(['ext-verify', '--credential', join(paths.sender, 'other-credential.json'),
        join(paths.packages, 'alpha.ext.json')], 'ext-authenticity');
    // 负面对照 2：篡改签名一个字节（保持规范 Base64 形状）-> 验签失败
    const tamperedPath = join(paths.inbox, 'tampered.ext.json');
    const tampered = JSON.parse(await readFile(join(paths.inbox, 'alpha.ext.json'), 'utf8'));
    const tamperedSig = Buffer.from(tampered.signature.value, 'base64');
    tamperedSig[0] ^= 0x01;
    tampered.signature.value = tamperedSig.toString('base64');
    await writeFile(tamperedPath, JSON.stringify(tampered));
    mustFail(['ext-verify', '--credential', 'credential.json', 'inbox/tampered.ext.json'],
        'ext-authenticity', { cwd: paths.collab });
    say('[对照] 异凭据与篡改签名均被 ext-verify 拒绝（ext-authenticity）。');

    // ---- 8. 两份外发件对照：A vs B（同阶段不同结果字节的核心情形）----
    const compareAB = must(['ext-compare', '--credential', 'credential.json',
        'inbox/alpha.ext.json', 'inbox/beta.ext.json'], { cwd: paths.collab });
    await writeJson(join(paths.reports, 'compare-alpha-beta.json'), compareAB);
    assert.equal(compareAB.authenticity.bothVerified, true);
    assert.equal(compareAB.authenticity.sameCredential, true);
    assert.equal(compareAB.authenticity.senderMatch, true);
    assert.equal(compareAB.component.sameHash, true);
    assert.equal(compareAB.timeline.sequenceMatch, true);
    assert.equal(compareAB.timeline.sitesMatch, true);
    assert.ok(compareAB.timeline.perSeq.every((item) => item.markMatch && item.siteMatch));
    assert.equal(compareAB.ordering.relationMatch, true);
    assert.equal(compareAB.resultValues.disclosed, false);
    assert.equal(compareAB.resultValues.canConfirmResultEquality, false);
    assert.equal(compareAB.resultValues.equality, null);
    assert.equal(compareAB.verdict, 'identical-disclosed-trajectory');
    const compareABText = JSON.stringify(compareAB);
    for (const secret of [secretHex.alphaResult, secretHex.betaResult, secretHex.alphaPixels, secretHex.betaPixels]) {
        assert.ok(!compareABText.includes(secret), '对照输出泄露结果字节');
    }
    say(`[对照 A↔B] ${compareAB.verdict}：同送检方、同构件 ${compareAB.component.leftSha256.slice(0, 12)}…、`
        + '三阶段标记与帧坐标完全一致；结果数值未公开，不能宣称结果一致。');

    // ---- 9. 对照 A vs C：写出完成 vs 写出后陷阱，构件与顺序都可区分 ----
    const compareAG = must(['ext-compare', '--credential', 'credential.json',
        'inbox/alpha.ext.json', 'inbox/gamma-trap.ext.json'], { cwd: paths.collab });
    await writeJson(join(paths.reports, 'compare-alpha-gamma.json'), compareAG);
    assert.equal(compareAG.component.sameHash, false);
    assert.equal(compareAG.timeline.sequenceMatch, true, '两者阶段名称序列相同');
    assert.equal(compareAG.timeline.sitesMatch, false, '但写出阶段的调用坐标不同');
    assert.equal(compareAG.ordering.left.writeBeforeAnomaly, false);
    assert.equal(compareAG.ordering.right.writeBeforeAnomaly, true);
    assert.equal(compareAG.verdict, 'different-component');
    say(`[对照 A↔C] 阶段名称序列相同但构件不同（reference vs early），第 3 阶段坐标分歧；`
        + `A=${compareAG.ordering.left.relation}，C=${compareAG.ordering.right.relation}。`);

    // ---- 10. 回到原实验室：外发件 -> 本地固定证物 ----
    const lookupA = must(['ext-lookup', '--store', paths.store,
        join(paths.packages, 'alpha.ext.json'),
        '--credential', join(paths.sender, 'credential.json')]);
    assert.equal(lookupA.exportId, exports_.alpha.exportId);
    assert.equal(lookupA.ledgerRow.evidenceId, alpha.id);
    assert.equal(lookupA.packageHashMatches, true);
    assert.equal(lookupA.signature.valid, true);
    assert.equal(lookupA.evidence.id, alpha.id);
    assert.ok(await exists(lookupA.evidencePath), '本地证物文件应存在');
    const lookupG = must(['ext-lookup', '--store', paths.store,
        join(paths.packages, 'gamma-trap.ext.json')]);
    assert.equal(lookupG.ledgerRow.evidenceId, gamma.id);
    assert.equal(lookupG.packageHashMatches, true);
    say(`[回库] alpha.ext → 固定本地证物 ${lookupA.evidencePath.replace(root + '/', '')}`);
    say(`[回库] gamma-trap.ext → ${lookupG.evidence.id.slice(0, 12)}…（登记哈希匹配=${lookupG.packageHashMatches}）。`);

    // ---- 11. 内部验证、重放与正常对照继续可用 ----
    for (const id of [alpha.id, beta.id, gamma.id, delta.id]) {
        const verified = must(['verify', '--store', paths.store, id]);
        assert.equal(verified.verified, true);
    }
    const replayGamma = must(['replay', '--store', paths.store, gamma.id]);
    assert.equal(replayGamma.exact, true, '写出后陷阱复演必须得到同一证物编号');
    assert.equal(replayGamma.rerun.status, 'unsafe-publication');
    const replayAlpha = must(['replay', '--store', paths.store, alpha.id]);
    assert.equal(replayAlpha.exact, true);
    const selfCompare = must(['compare', '--store', paths.store, alpha.id, alpha.id]);
    assert.equal(selfCompare.result.status, 'equivalent-observations');
    const crossCases = must(['compare', '--store', paths.store, alpha.id, beta.id]);
    assert.equal(crossCases.comparable, false);
    assert.deepEqual(crossCases.reasons, ['different-input']);
    say('[内部] 四份证物 verify 全部通过；C 陷阱复演 exact=true；A 正常重放 exact=true；'
        + '同证物 compare=equivalent-observations；跨工况 A/B 被本地对照判为 different-input。');

    // ---- 12. 汇总报告（本地报告含数值，只留在 build/ 本地目录）----
    const localReport = {
        generatedAt: new Date().toISOString(),
        classification: 'local-only',
        cases: { alpha: alphaCase, beta: betaCase },
        runs: {
            alpha: { id: alpha.id, artifact: alpha.artifact, sha256: alpha.sha256, status: alpha.status,
                order: alpha.order, afterPublication: alpha.afterPublication, publishedHex: secretHex.alphaResult,
                metrics: alpha.metrics },
            beta: { id: beta.id, artifact: beta.artifact, sha256: beta.sha256, status: beta.status,
                order: beta.order, afterPublication: beta.afterPublication, publishedHex: secretHex.betaResult,
                metrics: beta.metrics },
            gamma: { id: gamma.id, artifact: gamma.artifact, sha256: gamma.sha256, status: gamma.status,
                order: gamma.order, terminal: gamma.terminal, afterPublication: gamma.afterPublication,
                publishedHex: secretHex.gammaResult },
            delta: { id: delta.id, artifact: delta.artifact, sha256: delta.sha256, status: delta.status,
                order: delta.order, terminal: delta.terminal },
        },
        replay: { gammaExact: replayGamma.exact, alphaExact: replayAlpha.exact },
    };
    await writeJson(join(paths.reports, 'local-evidence.json'), localReport);

    const master = {
        generatedAt: new Date().toISOString(),
        demoRoot: demo,
        credential: { path: join(paths.sender, 'credential.json'), comparatorCopy: join(paths.collab, 'credential.json'),
            credentialId: credential.credentialId, senderId: credential.senderId,
            fingerprint: credential.publicKeyFingerprint, registeredComponents: credential.registeredComponents },
        packages: Object.fromEntries(Object.entries(exports_).map(([key, value]) => [key, {
            file: value.file, exportId: value.exportId, evidenceId: value.evidenceId,
            bytes: value.size, sha256: value.packageSha256, relation: value.relation,
        }])),
        comparator: {
            inbox: paths.inbox,
            verify: Object.fromEntries(Object.entries(verifyResults).map(([key, value]) =>
                [key, { verified: value.verified, relation: value.package.finding.code }])),
            compareAlphaBeta: compareAB.verdict,
            compareAlphaGamma: { verdict: compareAG.verdict,
                alphaRelation: compareAG.ordering.left.relation, gammaRelation: compareAG.ordering.right.relation },
        },
        lookup: { alphaEvidence: lookupA.evidence.id, gammaEvidence: lookupG.ledgerRow.evidenceId,
            hashMatches: { alpha: lookupA.packageHashMatches, gamma: lookupG.packageHashMatches } },
        internal: { gammaReplayExact: replayGamma.exact, alphaReplayExact: replayAlpha.exact,
            selfCompare: selfCompare.result.status, crossCaseReasons: crossCases.reasons },
        privacyAudit,
        narrative,
    };
    await writeJson(join(demo, 'report.json'), master);
    const reportText = [
        '外发证物演示报告',
        '================',
        '',
        ...narrative.map((line, index) => `${index + 1}. ${line}`),
        '',
        '产物位置：' + demo,
        '  外发件（可交给对照实验室）：' + paths.packages + '/*.ext.json（每份 ≤ 16 KiB，Ed25519 签名）',
        '  对照方登记凭据副本：' + join(paths.collab, 'credential.json'),
        '  对照方收件箱（无本地存档）：' + paths.inbox,
        '  本地固定证物存档：' + paths.store + '/evidence-v1/',
        '  外发->本地映射登记：' + paths.store + '/exports/ledger/',
        '  含数值的本地报告（勿外发）：' + join(paths.reports, 'local-evidence.json'),
        '',
        '结论：A/B 两组实际执行阶段轨迹与构件完全相同而结果字节不同；外发对照只确认相同过程事实，',
        '不公开也不推断结果数值。C 组复演确认“写出后异常”；D 组在终点缺失时只显示已证实前缀。',
    ].join('\n');
    await writeFile(join(demo, 'DEMO-REPORT.txt'), reportText + '\n');
    console.log('\n' + reportText);
}

main().catch((error) => {
    console.error('\n[demo] 演示失败：', error?.stack ?? error);
    process.exitCode = 1;
});
