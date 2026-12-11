
import { COMPARE_FORMAT } from './credential.mjs';
import { RELATION, findingStatement } from './disclosure.mjs';
import { insist } from '../protocol.mjs';

function frameKey(frame) {
    return [frame.functionIndex, frame.offset, frame.op ?? '', frame.target ?? ''].join(':');
}

function chainKey(frames) {
    return frames.map(frameKey).join('>');
}

function stageView(disclosure) {
    return disclosure.timeline.map((event) => ({
        seq: event.seq,
        mark: event.mark,
        zone: event.zone,
        attributed: event.attributed,
        chain: chainKey(event.frames),
    }));
}

function firstMarkDifference(left, right) {
    for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
        const a = left[index];
        const b = right[index];
        if (!a || !b || a.mark !== b.mark) {
            return { seq: index + 1, left: a?.mark ?? null, right: b?.mark ?? null };
        }
    }
    return null;
}

function firstSiteDifference(left, right) {
    for (let index = 0; index < Math.min(left.length, right.length); index += 1) {
        if (left[index].chain !== right[index].chain) {
            return {
                seq: index + 1, mark: left[index].mark,
                left: left[index].chain, right: right[index].chain,
            };
        }
    }
    if (left.length !== right.length) {
        return { seq: Math.min(left.length, right.length) + 1, mark: null,
            left: left[Math.min(left.length, right.length)]?.chain ?? null,
            right: right[Math.min(left.length, right.length)]?.chain ?? null };
    }
    return null;
}

function packageHead(verified, file) {
    const d = verified.disclosure;
    return {
        file: file ?? null,
        exportId: d.exportId,
        issuedAt: d.issuedAt,
        sender: { credentialId: d.sender.credentialId, senderId: d.sender.senderId },
        component: { sha256: d.component.sha256, label: d.component.label },
        relation: d.finding.code,
        statement: findingStatement(d.finding),
    };
}

// 入参为两份已经用同一登记凭据验签通过的外发件验证结果。
export function compareExternalPackages(leftInput, rightInput) {
    const left = leftInput.result ?? leftInput;
    const right = rightInput.result ?? rightInput;
    insist(left.verified === true && right.verified === true, 'ext-authenticity',
        '对照前两份外发件都必须通过登记凭据验签。');
    const ld = left.disclosure;
    const rd = right.disclosure;

    const sameCredential = left.credentialId === right.credentialId
        && left.credentialFingerprint === right.credentialFingerprint;
    const senderMatch = sameCredential && ld.sender.senderId === rd.sender.senderId;
    const componentSameHash = ld.component.sha256 === rd.component.sha256;
    const componentSameLabel = ld.component.label === rd.component.label;

    const leftStages = stageView(ld);
    const rightStages = stageView(rd);
    const markDifference = firstMarkDifference(leftStages, rightStages);
    const siteDifference = firstSiteDifference(leftStages, rightStages);
    const perSeq = leftStages.map((stage, index) => {
        const other = rightStages[index];
        return {
            seq: stage.seq,
            mark: stage.mark,
            markMatch: other?.mark === stage.mark,
            siteMatch: other?.chain === stage.chain,
            leftSite: stage.chain,
            rightSite: other?.chain ?? null,
        };
    });
    const sequenceMatch = markDifference === null;
    const sitesMatch = siteDifference === null;
    const relationMatch = ld.finding.code === rd.finding.code;
    const orderContrast = {
        left: {
            relation: ld.finding.code,
            writeBeforeAnomaly: ld.finding.code === RELATION.WRITE_BEFORE_ANOMALY,
            endpointKind: ld.endpoint.kind,
            endpointAttributed: ld.endpoint.attributed,
        },
        right: {
            relation: rd.finding.code,
            writeBeforeAnomaly: rd.finding.code === RELATION.WRITE_BEFORE_ANOMALY,
            endpointKind: rd.endpoint.kind,
            endpointAttributed: rd.endpoint.attributed,
        },
        relationMatch,
    };

    let verdict;
    if (!senderMatch) verdict = 'different-registered-sender';
    else if (!componentSameHash) verdict = 'different-component';
    else if (!sequenceMatch) verdict = 'stage-sequence-diverged';
    else if (!sitesMatch) verdict = 'same-stages-different-sites';
    else if (!relationMatch) verdict = 'same-trajectory-different-ordering';
    else verdict = 'identical-disclosed-trajectory';

    return {
        format: COMPARE_FORMAT,
        left: packageHead(left, leftInput.file ?? null),
        right: packageHead(right, rightInput.file ?? null),
        authenticity: {
            bothVerified: true,
            registeredCredentialId: left.credentialId,
            credentialFingerprint: left.credentialFingerprint,
            sameCredential,
            senderMatch,
            componentRegistered: { left: left.componentRegistered, right: right.componentRegistered },
        },
        component: {
            sameHash: componentSameHash,
            sameLabel: componentSameLabel,
            leftSha256: ld.component.sha256,
            rightSha256: rd.component.sha256,
        },
        timeline: {
            leftMarks: leftStages.map((stage) => stage.mark),
            rightMarks: rightStages.map((stage) => stage.mark),
            sequenceMatch,
            firstMarkDifference: markDifference,
            sitesMatch,
            firstSiteDifference: siteDifference,
            perSeq,
        },
        ordering: orderContrast,
        resultValues: {
            disclosed: false,
            equality: null,
            canConfirmResultEquality: false,
            withheld: ['tile-pixels', 'case-limit', 'station-slot', 'result-words',
                'region-bytes', 'input-fingerprint', 'module-bytes', 'return-code'],
            statement: '外发件只公开构件身份、阶段坐标与先后、写出与异常的顺序；'
                + '不含输入值、工位号和结果数值，阶段轨迹相同不能据此宣称两份结果一致。',
        },
        verdict,
    };
}
