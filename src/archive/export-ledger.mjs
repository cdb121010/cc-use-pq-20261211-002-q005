
import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, link, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { parseUtf8, same } from '../evidence/canonical.mjs';
import { EvidenceError, insist, shape, shaFormat, integer } from '../protocol.mjs';
import { EXT_MAX_BYTES } from '../external/credential.mjs';

const LEDGER_FORMAT = 'specimen-export-ledger/1';
const safeRead = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
const maxRowBytes = 8 * 1024;
const exportIdPattern = /^[0-9a-f]{32}$/u;

async function saveTemporary(path, payload) {
    const handle = await open(path, 'wx', 0o600);
    try {
        await handle.writeFile(payload, 'utf8');
        await handle.sync();
    } finally {
        await handle.close();
    }
}

// 每条外发件对应一条不可变本地登记：外发编号 -> 封存证物编号。
// 登记只存在送检方存档目录内，外发件本身不携带本地证物编号。
export class ExportLedger {
    constructor(storeRoot) {
        insist(typeof storeRoot === 'string' && storeRoot.length > 0, 'archive-path',
            '须指定本地存档根目录。');
        this.root = resolve(storeRoot);
        this.directory = join(this.root, 'exports', 'ledger');
    }

    path(exportId) {
        insist(exportIdPattern.test(exportId), 'invalid-id', '外发编号需要 32 位小写十六进制。');
        return join(this.directory, exportId + '.json');
    }

    validateRow(row) {
        shape(row, ['format', 'exportId', 'evidenceId', 'credentialId', 'packageFile',
            'packageSha256', 'bytes', 'createdAt'], [], '外发登记', 'invalid-ledger');
        insist(row.format === LEDGER_FORMAT, 'invalid-ledger', '外发登记版本无法识别。');
        insist(exportIdPattern.test(row.exportId), 'invalid-ledger', '外发编号无效。');
        shaFormat(row.evidenceId);
        insist(/^cred-[0-9a-f]{24}$/u.test(row.credentialId), 'invalid-ledger', '凭据编号无效。');
        insist(typeof row.packageFile === 'string' && row.packageFile.length > 0
            && !row.packageFile.includes('\u0000'), 'invalid-ledger', '外发件路径无效。');
        shaFormat(row.packageSha256);
        integer(row.bytes, 1, EXT_MAX_BYTES, '外发件字节数', 'invalid-ledger');
        insist(typeof row.createdAt === 'string' && !Number.isNaN(Date.parse(row.createdAt)),
            'invalid-ledger', '登记时间无效。');
        return row;
    }

    async record(row) {
        this.validateRow(row);
        await mkdir(this.directory, { recursive: true, mode: 0o700 });
        const target = this.path(row.exportId);
        const temporary = join(this.directory, '.pending-' + randomUUID());
        try {
            await saveTemporary(temporary, JSON.stringify(row, null, 2) + '\n');
            try {
                await link(temporary, target);
            } catch (error) {
                if (error.code !== 'EEXIST') throw error;
                const old = await this.read(row.exportId);
                insist(same(old, row), 'ledger-conflict',
                    '同一外发编号已登记不同的本地证物映射。');
            }
        } finally {
            await unlink(temporary).catch((error) => {
                if (error.code !== 'ENOENT') throw error;
            });
        }
        return row;
    }

    async read(exportId) {
        const path = this.path(exportId);
        let info;
        try {
            info = await lstat(path);
        } catch (error) {
            if (error.code === 'ENOENT') {
                throw new EvidenceError('ledger-missing', '找不到该外发件对应的本地登记。', { exportId });
            }
            throw error;
        }
        insist(info.isFile() && !info.isSymbolicLink(), 'ledger-object', '外发登记路径必须是普通文件。');
        insist(info.size > 0 && info.size <= maxRowBytes + 1, 'ledger-object', '外发登记大小异常。');
        const handle = await open(path, safeRead);
        try {
            const bytes = Buffer.alloc(info.size + 1);
            let offset = 0;
            while (offset < bytes.length) {
                const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
                if (!bytesRead) break;
                offset += bytesRead;
            }
            insist(offset === info.size, 'ledger-object', '读取外发登记时文件大小发生变化。');
            const row = parseUtf8(bytes.subarray(0, offset), '外发登记');
            return this.validateRow(row);
        } finally {
            await handle.close();
        }
    }
}

export { LEDGER_FORMAT };
