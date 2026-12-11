
import { EvidenceError, insist, integer, shape, shaFormat } from '../protocol.mjs';
import { same } from '../evidence/canonical.mjs';
import { EXTERNAL_FORMAT } from './credential.mjs';

// 外发件只承载过程事实：构件指纹、阶段坐标与先后、终点类型、写出区间是否变化。
// 图块像素、上限、槽位、结果字、区域字节、输入指纹、构件字节与返回码一律不投影。

export const RELATION = Object.freeze({
    WRITE_BEFORE_ANOMALY: 'write-before-anomaly',
    WRITE_COMPLETED: 'write-completed',
    ANOMALY_WITHOUT_WRITE: 'anomaly-without-write',
    NO_WRITE_DECLINED: 'no-write-declined',
    NO_WRITE_OTHER: 'no-write-other',
    WRITE_OBSERVED_ENDPOINT_UNPROVEN: 'write-observed-endpoint-unproven',
    PARTIAL_PREFIX: 'partial-prefix',
});

const marks = new Set(['entered', 'prepared', 'published', 'declined']);
const zones = new Set(['input', 'draft', 'published']);
const trapReasons = new Set([
    'unreachable', 'memory-out-of-bounds', 'integer-divide-by-zero',
    'integer-overflow', 'stack-exhausted', 'other-wasm-trap',
]);
const interruptionReasons = new Set(['trace-budget', 'observer-contract']);

export function projectFrame(frame) {
    if (frame === null || typeof frame !== 'object') return null;
    const instruction = frame.instruction ?? null;
    const projected = {
        functionIndex: frame.functionIndex,
        offset: frame.offset,
        attributed: frame.verified === true,
        op: typeof instruction?.name === 'string' ? instruction.name : null,
    };
    // 只有调用帧的被调函数编号属于阶段坐标；绝不投影 i32.const 等操作数。
    if (instruction?.name === 'call' && Number.isInteger(instruction.argument)) {
        projected.target = instruction.argument;
    }
    return projected;
}

function projectChain(frames) {
    insist(Array.isArray(frames), 'invalid-evidence', '阶段帧链必须是数组。');
    return frames.map(projectFrame);
}

function projectEndpoint(terminal) {
    if (terminal.kind === 'returned') {
        // 返回码可能等价于资格判定（总量是否超限），按隐私边界不外发。
        return { kind: 'returned', complete: true, attributed: true };
    }
    if (terminal.kind === 'trap') {
        const endpoint = {
            kind: 'trap',
            complete: true,
            attributed: terminal.attributionIssue === null,
            reason: terminal.reason,
            site: terminal.frames?.[0] ? projectFrame(terminal.frames[0]) : null,
            chain: projectChain(terminal.frames ?? []),
        };
        insist(trapReasons.has(endpoint.reason), 'invalid-evidence', '未知陷阱原因。');
        return endpoint;
    }
    if (terminal.kind === 'interrupted') {
        const endpoint = {
            kind: 'interrupted',
            complete: false,
            attributed: terminal.attributionIssue === null,
            reason: terminal.reason,
        };
        insist(interruptionReasons.has(endpoint.reason), 'invalid-evidence', '未知采集中断原因。');
        return endpoint;
    }
    throw new EvidenceError('invalid-evidence', '未知终止类型。');
}

function projectRegionChanged(ranges) {
    // 只外发“结果区是否发生过字节变化”这一布尔事实；区间偏移与前后字节留在本地证物。
    return { changed: Array.isArray(ranges) && ranges.length > 0 };
}

export function evaluateFinding(disclosure) {
    const timeline = disclosure.timeline;
    const endpoint = disclosure.endpoint;
    const writeEvents = timeline.filter((event) => event.mark === 'published');
    const writeSeqs = writeEvents.map((event) => event.seq);
    const writePresent = writeEvents.length > 0;
    const writeAttributed = writePresent
        && writeEvents.every((event) => event.attributed
            && event.frames.length > 0 && event.frames.every((frame) => frame.attributed));
    const resultWrite = { present: writePresent, seqs: writeSeqs, attributed: writeAttributed };
    const anomaly = endpoint.kind === 'trap'
        ? { present: true, kind: 'trap', reason: endpoint.reason, attributed: endpoint.attributed }
        : endpoint.kind === 'interrupted'
            ? { present: true, kind: 'interrupted', reason: endpoint.reason, attributed: endpoint.attributed }
            : null;
    const visibleThroughSeq = timeline.length > 0 ? timeline.at(-1).seq : null;

    // 终点缺失或终点帧不能归因：只能陈述已经证实的前缀，不断言写出与异常的顺序。
    if (endpoint.kind === 'interrupted' || (endpoint.kind === 'trap' && !endpoint.attributed)) {
        if (writePresent && writeAttributed) {
            return { code: RELATION.WRITE_OBSERVED_ENDPOINT_UNPROVEN, confirmed: false,
                resultWrite, anomaly, endpointComplete: false, visibleThroughSeq };
        }
        return { code: RELATION.PARTIAL_PREFIX, confirmed: false,
            resultWrite, anomaly, endpointComplete: false, visibleThroughSeq };
    }

    if (endpoint.kind === 'trap' && endpoint.attributed) {
        if (writePresent && writeAttributed) {
            return { code: RELATION.WRITE_BEFORE_ANOMALY, confirmed: true,
                resultWrite, anomaly, endpointComplete: true, visibleThroughSeq };
        }
        return { code: RELATION.ANOMALY_WITHOUT_WRITE, confirmed: true,
            resultWrite, anomaly, endpointComplete: true, visibleThroughSeq };
    }

    // 正常返回：没有组件异常。是否发布只取决于是否出现已归因的结果区阶段。
    if (writePresent && writeAttributed) {
        return { code: RELATION.WRITE_COMPLETED, confirmed: true,
            resultWrite, anomaly: null, endpointComplete: true, visibleThroughSeq };
    }
    if (timeline.some((event) => event.mark === 'declined' && event.attributed)) {
        return { code: RELATION.NO_WRITE_DECLINED, confirmed: true,
            resultWrite, anomaly: null, endpointComplete: true, visibleThroughSeq };
    }
    return {
        code: RELATION.NO_WRITE_OTHER,
        confirmed: timeline.length > 0 && timeline.every((event) => event.attributed),
        resultWrite, anomaly: null, endpointComplete: true, visibleThroughSeq,
    };
}

export function discloseBundle(bundle, { exportId, issuedAt, credential }) {
    insist(bundle?.report && bundle.origin, 'invalid-evidence', '外发投影需要已校验的封存证物。');
    insist(/^[0-9a-f]{32}$/u.test(exportId), 'usage', '外发编号须为 32 位小写十六进制。');
    const timeline = bundle.report.observations.map((event) => ({
        seq: integer(event.ordinal, 1, 16, '阶段序号', 'invalid-evidence'),
        mark: event.mark,
        zone: event.region,
        attributed: event.locationVerified === true,
        frames: projectChain(event.frames),
    }));
    for (const event of timeline) {
        insist(marks.has(event.mark) && zones.has(event.zone), 'invalid-evidence', '阶段名称或区域越界。');
    }
    const disclosure = {
        format: EXTERNAL_FORMAT,
        exportId,
        issuedAt,
        sender: { credentialId: credential.credentialId, senderId: credential.senderId },
        component: { sha256: bundle.origin.sha256, label: bundle.origin.artifact },
        timeline,
        endpoint: projectEndpoint(bundle.report.terminal),
        resultRegion: projectRegionChanged(bundle.report.changes.published),
    };
    disclosure.finding = evaluateFinding(disclosure);
    return disclosure;
}

function validateFrame(frame, label) {
    shape(frame, ['functionIndex', 'offset', 'attributed', 'op'], ['target'], label, 'invalid-ext');
    integer(frame.functionIndex, 0, 100_000, '函数编号', 'invalid-ext');
    integer(frame.offset, 0, 2 ** 32 - 1, '文件偏移', 'invalid-ext');
    insist(typeof frame.attributed === 'boolean', 'invalid-ext', '帧归因标记无效。');
    insist(frame.op === null || typeof frame.op === 'string', 'invalid-ext', '指令助记符无效。');
    if (Object.hasOwn(frame, 'target')) {
        integer(frame.target, 0, 100_000, '调用目标', 'invalid-ext');
    }
}

function validateFinding(finding, disclosure) {
    shape(finding, ['code', 'confirmed', 'resultWrite', 'anomaly', 'endpointComplete', 'visibleThroughSeq'],
        [], '外发结论', 'invalid-ext');
    insist(Object.values(RELATION).includes(finding.code), 'invalid-ext', '外发结论代码未知。');
    insist(typeof finding.confirmed === 'boolean' && typeof finding.endpointComplete === 'boolean',
        'invalid-ext', '外发结论标记无效。');
    const write = finding.resultWrite;
    shape(write, ['present', 'seqs', 'attributed'], [], '写出事实', 'invalid-ext');
    insist(typeof write.present === 'boolean' && typeof write.attributed === 'boolean',
        'invalid-ext', '写出事实标记无效。');
    insist(Array.isArray(write.seqs) && write.seqs.every((seq) => Number.isInteger(seq) && seq >= 1 && seq <= 16),
        'invalid-ext', '写出阶段序号无效。');
    if (finding.anomaly !== null) {
        shape(finding.anomaly, ['present', 'kind', 'reason', 'attributed'], [], '异常事实', 'invalid-ext');
        insist(finding.anomaly.present === true && ['trap', 'interrupted'].includes(finding.anomaly.kind),
            'invalid-ext', '异常事实类型无效。');
    } else {
        insist(finding.anomaly === null, 'invalid-ext', '异常事实字段无效。');
    }
    if (finding.visibleThroughSeq !== null) {
        integer(finding.visibleThroughSeq, 1, 16, '可见末阶段', 'invalid-ext');
    }
    insist(same(finding, evaluateFinding(disclosure)),
        'invalid-ext', '外发结论与时间线推导不一致。');
}

// 对照方离线验收时使用：严格校验外发载荷的结构与内部一致性（签名由调用方另行验证）。
export function validateDisclosure(value) {
    shape(value, ['format', 'exportId', 'issuedAt', 'sender', 'component', 'timeline',
        'endpoint', 'resultRegion', 'finding'], [], '外发证物', 'invalid-ext');
    insist(value.format === EXTERNAL_FORMAT, 'invalid-ext', '外发证物格式版本无法识别。');
    insist(/^[0-9a-f]{32}$/u.test(value.exportId), 'invalid-ext', '外发编号无效。');
    insist(typeof value.issuedAt === 'string' && !Number.isNaN(Date.parse(value.issuedAt)),
        'invalid-ext', '外发时间无效。');
    shape(value.sender, ['credentialId', 'senderId'], [], '外发送检方', 'invalid-ext');
    insist(/^cred-[0-9a-f]{24}$/u.test(value.sender.credentialId), 'invalid-ext', '凭据编号无效。');
    insist(typeof value.sender.senderId === 'string' && value.sender.senderId.length > 0,
        'invalid-ext', '送检方标识无效。');
    shape(value.component, ['sha256', 'label'], [], '外发构件', 'invalid-ext');
    insist(shaFormat(value.component.sha256), 'invalid-ext', '构件指纹无效。');
    insist(/^[a-z][a-z0-9-]{0,31}$/u.test(value.component.label), 'invalid-ext', '构件标签无效。');
    insist(Array.isArray(value.timeline) && value.timeline.length >= 1 && value.timeline.length <= 16,
        'invalid-ext', '阶段时间线为空或超出预算。');
    value.timeline.forEach((event, index) => {
        shape(event, ['seq', 'mark', 'zone', 'attributed', 'frames'], [], '外发阶段', 'invalid-ext');
        insist(event.seq === index + 1, 'invalid-ext', '外发阶段序号不连续。');
        insist(marks.has(event.mark) && zones.has(event.zone), 'invalid-ext', '外发阶段名称越界。');
        insist(typeof event.attributed === 'boolean' && Array.isArray(event.frames) && event.frames.length >= 1,
            'invalid-ext', '外发阶段帧链无效。');
        for (const frame of event.frames) validateFrame(frame, '外发帧');
    });
    const endpoint = value.endpoint;
    insist(endpoint && typeof endpoint === 'object', 'invalid-ext', '终点记录无效。');
    if (endpoint.kind === 'returned') {
        shape(endpoint, ['kind', 'complete', 'attributed'], [], '正常终点', 'invalid-ext');
        insist(endpoint.complete === true && endpoint.attributed === true, 'invalid-ext', '正常终点标记无效。');
    } else if (endpoint.kind === 'trap') {
        shape(endpoint, ['kind', 'complete', 'attributed', 'reason', 'site', 'chain'], [], '陷阱终点', 'invalid-ext');
        insist(endpoint.complete === true && trapReasons.has(endpoint.reason), 'invalid-ext', '陷阱终点无效。');
        insist(typeof endpoint.attributed === 'boolean' && Array.isArray(endpoint.chain),
            'invalid-ext', '陷阱帧链无效。');
        if (endpoint.site !== null) validateFrame(endpoint.site, '陷阱帧');
        for (const frame of endpoint.chain) validateFrame(frame, '陷阱帧');
    } else if (endpoint.kind === 'interrupted') {
        shape(endpoint, ['kind', 'complete', 'attributed', 'reason'], [], '中断终点', 'invalid-ext');
        insist(endpoint.complete === false && interruptionReasons.has(endpoint.reason),
            'invalid-ext', '中断终点无效。');
    } else {
        throw new EvidenceError('invalid-ext', '终点类型未知。');
    }
    shape(value.resultRegion, ['changed'], [], '结果区变化', 'invalid-ext');
    insist(typeof value.resultRegion.changed === 'boolean', 'invalid-ext', '结果区变化记录无效。');
    validateFinding(value.finding, value);
    return value;
}

const FORBIDDEN_DISCLOSURE_KEYS = new Set([
    'input', 'pixels', 'limit', 'slot', 'wasm', 'binary', 'module',
    'bytes', 'hex', 'before', 'after', 'capture', 'fingerprint', 'inputFingerprint',
    'runtime', 'report', 'draft', 'seal', 'sum', 'count', 'pixelsHex',
]);

// 结构上的白名单投影已经排除秘密；再递归检查一遍键名，供工具与验收脚本审计。
export function assertDisclosureMinimal(value, path = '$') {
    if (Array.isArray(value)) {
        value.forEach((item, index) => assertDisclosureMinimal(item, path + '[' + index + ']'));
        return;
    }
    if (value !== null && typeof value === 'object') {
        for (const [key, item] of Object.entries(value)) {
            insist(!FORBIDDEN_DISCLOSURE_KEYS.has(key), 'privacy-leak',
                '外发载荷出现禁止字段。', { path: path + '.' + key });
            assertDisclosureMinimal(item, path + '.' + key);
        }
    }
}

const statements = Object.freeze({
    [RELATION.WRITE_BEFORE_ANOMALY]: '已归因的结果区写出阶段先于已归因的组件陷阱：确认“写出后异常”。',
    [RELATION.WRITE_COMPLETED]: '已归因的结果区写出阶段出现，运行正常返回且无组件异常：确认写出完成且无写出后异常。',
    [RELATION.ANOMALY_WITHOUT_WRITE]: '已归因的组件陷阱出现，但时间线中没有结果区写出阶段：异常发生在结果写出之前（或写出未发生）。',
    [RELATION.NO_WRITE_DECLINED]: '时间线以已归因的拒绝阶段结束，没有结果区写出。',
    [RELATION.NO_WRITE_OTHER]: '时间线中没有结果区写出阶段；按可见阶段陈述。',
    [RELATION.WRITE_OBSERVED_ENDPOINT_UNPROVEN]: '可见已归因的结果区写出，但终点缺失或终点帧无法归因：只能确认到写出为止的部分，不能确认其后顺序。',
    [RELATION.PARTIAL_PREFIX]: '终点缺失或无法归因：只能看到经证实的前缀阶段，不能推断写出与异常的顺序。',
});

export function findingStatement(finding) {
    return statements[finding.code] ?? finding.code;
}
