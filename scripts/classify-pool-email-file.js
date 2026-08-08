#!/usr/bin/env node

const fsSync = require('fs');
const fs = require('fs/promises');
const path = require('path');

const repoRoot = path.resolve(__dirname, '..');

function loadEnvFile(filePath) {
    if (!fsSync.existsSync(filePath)) {
        return;
    }
    const text = fsSync.readFileSync(filePath, 'utf8');
    for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#') || !line.includes('=')) {
            continue;
        }
        const key = line.slice(0, line.indexOf('=')).trim();
        let value = line.slice(line.indexOf('=') + 1).trim();
        if (!key || process.env[key] != null) {
            continue;
        }
        if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
            value = value.slice(1, -1);
        }
        process.env[key] = value;
    }
}

loadEnvFile(path.join(repoRoot, '.env'));
loadEnvFile(path.join(repoRoot, '.env.docker'));
if (!process.env.DB_HOST) {
    process.env.DB_HOST = '127.0.0.1';
}
if (!process.env.DB_PORT) {
    process.env.DB_PORT = process.env.MYSQL_PORT || '3307';
}

const store = require('../mysql-store');

function usage() {
    console.log([
        '用法:',
        '  node scripts/classify-pool-email-file.js <邮箱文件> [--out <输出目录>]',
        '',
        '输出:',
        '  registered.txt  注册成功',
        '  failed.txt      注册失败',
        '  suspected.txt   疑似成功/疑似已注册',
        '  unknown.txt     未命中或暂无分类信号',
        '  summary.json    统计摘要'
    ].join('\n'));
}

function parseArgs(argv) {
    const args = Array.isArray(argv) ? argv.slice() : [];
    let inputFile = '';
    let outDir = '';
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === '-h' || arg === '--help') {
            return { help: true };
        }
        if (arg === '--out' || arg === '--out-dir' || arg === '-o') {
            outDir = args[i + 1] || '';
            i += 1;
            continue;
        }
        if (!inputFile) {
            inputFile = arg;
        }
    }
    return { inputFile, outDir };
}

function safeBaseName(filePath) {
    const base = path.basename(String(filePath || 'emails'), path.extname(String(filePath || '')));
    return (base || 'emails').replace(/[^\w\u4e00-\u9fa5.-]+/g, '_').slice(0, 80) || 'emails';
}

function timestamp() {
    return new Date().toISOString().replace(/[-:]/g, '').replace(/\..+$/, '').replace('T', '_');
}

async function writeEmailList(filePath, emails = []) {
    const text = emails.length ? `${emails.join('\n')}\n` : '';
    await fs.writeFile(filePath, text, 'utf8');
}

async function main() {
    const parsedArgs = parseArgs(process.argv.slice(2));
    if (parsedArgs.help || !parsedArgs.inputFile) {
        usage();
        process.exit(parsedArgs.help ? 0 : 1);
    }

    const inputFile = path.resolve(parsedArgs.inputFile);
    const text = await fs.readFile(inputFile, 'utf8');

    await store.ensureReady();
    const result = await store.classifyPoolEmailText(text);
    const groups = {
        registered: [],
        failed: [],
        suspected: [],
        unknown: []
    };
    for (const item of result.items || []) {
        if (groups[item.category]) {
            groups[item.category].push(item.email);
        } else {
            groups.unknown.push(item.email);
        }
    }

    const outDir = parsedArgs.outDir
        ? path.resolve(parsedArgs.outDir)
        : path.join(repoRoot, 'exports', `pool_email_classify_${safeBaseName(inputFile)}_${timestamp()}`);
    await fs.mkdir(outDir, { recursive: true });

    await writeEmailList(path.join(outDir, 'registered.txt'), groups.registered);
    await writeEmailList(path.join(outDir, 'failed.txt'), groups.failed);
    await writeEmailList(path.join(outDir, 'suspected.txt'), groups.suspected);
    await writeEmailList(path.join(outDir, 'unknown.txt'), groups.unknown);

    const sourceCounts = {};
    for (const item of result.items || []) {
        const key = item.sourceTable || 'not_found';
        sourceCounts[key] = Number(sourceCounts[key] || 0) + 1;
    }
    const summary = {
        inputFile,
        outDir,
        generatedAt: new Date().toISOString(),
        parsed: Number(result.parsed || 0),
        unique: Number(result.unique || 0),
        skipped: Number(result.skipped || 0),
        counts: result.counts || {
            registered: groups.registered.length,
            failed: groups.failed.length,
            suspected: groups.suspected.length,
            unknown: groups.unknown.length
        },
        sourceCounts
    };
    await fs.writeFile(path.join(outDir, 'summary.json'), `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

    console.log(`分类完成：${outDir}`);
    console.log(`注册成功 ${groups.registered.length}，失败 ${groups.failed.length}，疑似成功 ${groups.suspected.length}，未知 ${groups.unknown.length}；解析 ${summary.parsed} 行，去重 ${summary.unique} 个，跳过 ${summary.skipped} 行。`);
}

main()
    .then(() => process.exit(0))
    .catch((error) => {
        console.error(error && error.stack ? error.stack : String(error));
        process.exit(1);
    });
