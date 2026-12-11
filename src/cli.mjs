
import { parseArgs } from 'node:util';
import { performance } from 'node:perf_hooks';
import { readFile } from 'node:fs/promises';
import { EvidenceStore } from './archive/store.mjs';
import { ExportLedger } from './archive/export-ledger.mjs';
import { actualOptions, selectors } from './evidence/query.mjs';
import { loadCase } from './lab/case.mjs';
import { execute, catalog } from './lab/run.mjs';
import { sweep } from './lab/sweep.mjs';
import { summarize } from './evidence/bundle.mjs';
import { compareBundles } from './evidence/compare.mjs';
import { replayBundle } from './evidence/replay.mjs';
import { digestBytes } from './evidence/canonical.mjs';
import { EvidenceError, insist } from './protocol.mjs';
import {
    createSenderCredential, readCredential, readPrivateKey, assertKeyMatchesCredential,
} from './external/credential.mjs';
import {
    buildExternalPackage, readExternalPackageFile, writeExternalPackageFile,
    verifyExternalEnvelope, parseExternalPackage,
} from './external/package.mjs';
import { compareExternalPackages } from './external/compare.mjs';
import { findingStatement } from './external/disclosure.mjs';

const usage = `标本成像台架物证
  node src/cli.mjs catalog
  node src/cli.mjs run --store DIR --artifact NAME --case FILE [--timeout-ms N] [--metrics]
  node src/cli.mjs sweep --store DIR --artifact NAME --case FILE --radius N [--timeout-ms N]
  node src/cli.mjs verify --store DIR ID
  node src/cli.mjs inspect --store DIR ID [--stage N | --function N | --region ZONE]
  node src/cli.mjs compare --store DIR LEFT RIGHT
  node src/cli.mjs replay --store DIR ID [--timeout-ms N]
  node src/cli.mjs list --store DIR [--after ID] [--limit N]
  node src/cli.mjs credential-init --credential FILE --key FILE [--sender-id ID] [--components a,b] [--force]
  node src/cli.mjs export --store DIR ID --out FILE --key KEY.pem --credential CRED.json [--export-id HEX]
  node src/cli.mjs ext-verify --credential CRED.json FILE
  node src/cli.mjs ext-compare --credential CRED.json LEFT RIGHT
  node src/cli.mjs ext-lookup --store DIR FILE [--credential CRED.json]`;

const booleanOptions = new Set(['metrics', 'force']);

const commands = Object.freeze({
    catalog: { args: 0, options: [] },
    run: { args: 0, options: ['store', 'artifact', 'case', 'timeout-ms', 'metrics'], required: ['store', 'artifact', 'case'] },
    sweep: {
        args: 0,
        options: ['store', 'artifact', 'case', 'radius', 'timeout-ms'],
        required: ['store', 'artifact', 'case', 'radius'],
    },
    verify: { args: 1, options: ['store'], required: ['store'] },
    inspect: { args: 1, options: ['store', 'stage', 'function', 'region'], required: ['store'] },
    compare: { args: 2, options: ['store'], required: ['store'] },
    replay: { args: 1, options: ['store', 'timeout-ms'], required: ['store'] },
    list: { args: 0, options: ['store', 'after', 'limit'], required: ['store'] },
    'credential-init': {
        args: 0,
        options: ['credential', 'key', 'sender-id', 'components', 'force'],
        required: ['credential', 'key'],
    },
    export: {
        args: 1,
        options: ['store', 'out', 'key', 'credential', 'export-id'],
        required: ['store', 'out', 'key', 'credential'],
    },
    'ext-verify': { args: 1, options: ['credential'], required: ['credential'] },
    'ext-compare': { args: 2, options: ['credential'], required: ['credential'] },
    'ext-lookup': { args: 1, options: ['store', 'credential'], required: ['store'] },
});

function optionsFor(verb, rest) {
    insist(Object.hasOwn(commands, verb), 'usage', '未知命令。', { verb });
    const command = commands[verb];
    const options = Object.fromEntries(command.options.map((key) =>
        [key, { type: booleanOptions.has(key) ? 'boolean' : 'string' }]));
    let parsed;
    try {
        parsed = parseArgs({ args: rest, options, allowPositionals: true, strict: true, tokens: true });
    } catch (error) {
        throw new EvidenceError('usage', error.message);
    }
    insist(parsed.positionals.length === command.args, 'usage', '指令所需的证物编号数量不符。');
    const seen = new Set();
    for (const token of parsed.tokens) {
        if (token.kind === 'option') {
            insist(!seen.has(token.name), 'usage', '参数不能重复。', { name: token.name });
            seen.add(token.name);
        }
    }
    for (const key of command.required ?? []) {
        insist(typeof parsed.values[key] === 'string' && parsed.values[key].length > 0,
            'usage', '指令需要 --' + key + '。');
    }
    return parsed;
}

async function credentialInitCommand(values) {
    const registered = catalog();
    let components = registered.map((item) => ({ sha256: item.sha256, label: item.name }));
    if (values.components !== undefined) {
        const wanted = values.components.split(',').map((name) => name.trim()).filter(Boolean);
        insist(wanted.length > 0, 'usage', '--components 至少给出一个构件标签。');
        components = wanted.map((name) => {
            const match = registered.find((item) => item.name === name);
            insist(match, 'usage', '登记的构件不在台架八种本地构件内。', { name,
                available: registered.map((item) => item.name) });
            return { sha256: match.sha256, label: match.name };
        });
    }
    const senderId = values['sender-id'] ?? 'specimen-sender';
    const result = await createSenderCredential({
        credentialPath: values.credential,
        keyPath: values.key,
        senderId,
        components,
        force: values.force === true,
    });
    return {
        credentialCreated: true,
        credential: result.credentialPath,
        signingKey: result.keyPath,
        credentialId: result.credential.credentialId,
        senderId: result.credential.senderId,
        publicKeyFingerprint: result.credential.publicKeyFingerprint,
        registeredComponents: result.credential.components.length,
        note: '凭据公钥文件可事先分发给对照实验室；签名私钥只留在送检方。',
    };
}

async function exportCommand(store, values, evidenceId) {
    const source = await store.read(evidenceId);
    const credential = await readCredential(values.credential);
    const privateKey = await readPrivateKey(values.key);
    assertKeyMatchesCredential(privateKey, credential);
    const built = buildExternalPackage({
        bundle: source.bundle,
        credential,
        privateKey,
        ...(values['export-id'] !== undefined ? { exportId: values['export-id'] } : {}),
    });
    await writeExternalPackageFile(values.out, built.text);
    const ledger = new ExportLedger(store.root);
    const row = {
        format: 'specimen-export-ledger/1',
        exportId: built.exportId,
        evidenceId: source.bundle.id,
        credentialId: credential.credentialId,
        packageFile: values.out,
        packageSha256: built.sha256,
        bytes: built.bytes,
        createdAt: new Date().toISOString(),
    };
    await ledger.record(row);
    return {
        exported: true,
        exportId: built.exportId,
        evidenceId: source.bundle.id,
        out: values.out,
        bytes: built.bytes,
        maxBytes: 16 * 1024,
        packageSha256: built.sha256,
        credentialId: credential.credentialId,
        component: built.disclosure.component,
        relation: built.disclosure.finding.code,
        statement: findingStatement(built.disclosure.finding),
        ledger: joinLedgerPath(store.root, built.exportId),
    };
}

function joinLedgerPath(root, exportId) {
    return `${root}/exports/ledger/${exportId}.json`;
}

async function extVerifyCommand(values, file) {
    const credential = await readCredential(values.credential);
    const verified = await readExternalPackageFile(file, credential);
    return {
        verified: true,
        file,
        bytes: verified.fileBytes,
        packageSha256: verified.fileSha256,
        credentialId: verified.credentialId,
        senderId: verified.senderId,
        credentialFingerprint: verified.credentialFingerprint,
        componentRegistered: verified.componentRegistered,
        package: verified.disclosure,
        statement: findingStatement(verified.disclosure.finding),
    };
}

async function extCompareCommand(values, files) {
    const credential = await readCredential(values.credential);
    const left = await readExternalPackageFile(files[0], credential);
    const right = await readExternalPackageFile(files[1], credential);
    return compareExternalPackages(
        { file: files[0], result: left },
        { file: files[1], result: right },
    );
}

async function extLookupCommand(store, values, file) {
    const bytes = await readFile(file);
    const parsed = parseExternalPackage(bytes.toString('utf8'), '外发件文件');
    const ledger = new ExportLedger(store.root);
    const row = await ledger.read(parsed.disclosure.exportId);
    const packageHashMatches = digestBytes(bytes) === row.packageSha256;
    const source = await store.read(row.evidenceId);
    let signature = null;
    if (values.credential !== undefined) {
        const credential = await readCredential(values.credential);
        const checked = verifyExternalEnvelope(parsed.envelope, credential);
        signature = { valid: true, credentialId: checked.credentialId };
    }
    return {
        lookup: true,
        exportId: row.exportId,
        ledgerRow: row,
        packageHashMatches,
        signature,
        evidencePath: store.path(row.evidenceId),
        evidence: summarize(source.bundle),
    };
}

async function handle(verb, values, args) {
    if (verb === 'catalog') return catalog();
    if (verb === 'credential-init') return credentialInitCommand(values);
    if (verb === 'ext-verify') return extVerifyCommand(values, args[0]);
    if (verb === 'ext-compare') return extCompareCommand(values, args);
    const store = new EvidenceStore(values.store);
    if (verb === 'export') return exportCommand(store, values, args[0]);
    if (verb === 'ext-lookup') return extLookupCommand(store, values, args[0]);
    if (verb === 'sweep') {
        const scenario = await loadCase(values.case);
        return sweep({ artifact: values.artifact, scenario, store, ...actualOptions(values) });
    }
    if (verb === 'run') {
        const scenario = await loadCase(values.case);
        const input = { artifact: values.artifact, scenario, ...actualOptions(values) };
        const start = performance.now();
        const bundle = await execute(input);
        const receipt = await store.put(bundle);
        const output = { reused: receipt.reused, ...summarize(bundle) };
        if (values.metrics) {
            output.metrics = {
                elapsedMs: Math.ceil(performance.now() - start),
                processPeakKiB: process.resourceUsage().maxRSS,
                observationCount: bundle.capture.events.length,
                persistedBytes: Buffer.byteLength(JSON.stringify(receipt.bundle)),
            };
        }
        return output;
    }
    if (verb === 'list') return store.inventory(actualOptions(values));
    const source = await store.read(args[0]);
    if (verb === 'verify') {
        return { verified: true, ...summarize(source.bundle) };
    }
    if (verb === 'inspect') return selectors(source, values);
    if (verb === 'compare') {
        const other = await store.read(args[1]);
        return compareBundles(source.bundle, other.bundle);
    }
    return replayBundle(source.bundle, actualOptions(values));
}

async function main(argv) {
    const [verb, ...rest] = argv;
    if (verb === '--help' || verb === '-h' || verb === undefined) {
        process.stdout.write(usage + '\n');
        return;
    }
    const { values, positionals } = optionsFor(verb, rest);
    const result = await handle(verb, values, positionals);
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
}

try {
    await main(process.argv.slice(2));
} catch (error) {
    const result = {
        error: error instanceof EvidenceError ? error.code : 'io-error',
        message: error.message,
        ...(error.details !== undefined ? { details: error.details } : {}),
    };
    process.stderr.write(JSON.stringify(result) + '\n');
    process.exitCode = error.code === 'usage' || error.code === 'invalid-input' ? 2 : 1;
}
