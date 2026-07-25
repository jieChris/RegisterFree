'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { EventEmitter } = require('events');

const ROOT = __dirname;
const serverSrc = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8');
const indexSrc = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
const productSrc = fs.readFileSync(path.join(ROOT, 'product_activator.js'), 'utf8');
const mysqlSrc = fs.readFileSync(path.join(ROOT, 'mysql-store.js'), 'utf8');
const mysqlSchemaSrc = fs.readFileSync(path.join(ROOT, 'mysql-schema.sql'), 'utf8');
const bridgeSrc = fs.readFileSync(path.join(ROOT, 'register_http_openai.js'), 'utf8');
const adminHtml = fs.readFileSync(path.join(ROOT, 'public', 'admin.html'), 'utf8');
const readmeSrc = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
const quickDeploySrc = fs.readFileSync(path.join(ROOT, 'QUICK_DEPLOY.md'), 'utf8');
const dockerReadmeSrc = fs.readFileSync(path.join(ROOT, 'docker', 'README.md'), 'utf8');
const dockerUsageZhSrc = fs.readFileSync(path.join(ROOT, 'docker', 'DOCKER_USAGE_zh.md'), 'utf8');
const dockerComposeSrc = fs.readFileSync(path.join(ROOT, 'docker-compose.yml'), 'utf8');
const dockerDeploySrc = fs.readFileSync(path.join(ROOT, 'docker-compose.deploy.yml'), 'utf8');
const envExampleSrc = fs.readFileSync(path.join(ROOT, '.env.example'), 'utf8');
const envDockerExampleSrc = fs.readFileSync(path.join(ROOT, '.env.docker.example'), 'utf8');
const packageJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const productQueue = require('./product_generation_queue');
const activationErrors = require('./activation-error-codes');
const {
    MailRouter,
    extractEmailApiCodeItems
} = require('./mail-router');

function findFunctionSource(src, name) {
    const start = src.indexOf(`function ${name}(`);
    if (start < 0) {
        throw new Error(`function not found: ${name}`);
    }
    let parenDepth = 0;
    let signatureEnd = -1;
    for (let i = src.indexOf('(', start); i < src.length; i += 1) {
        if (src[i] === '(') parenDepth += 1;
        if (src[i] === ')') {
            parenDepth -= 1;
            if (parenDepth === 0) {
                signatureEnd = i;
                break;
            }
        }
    }
    let depth = 0;
    const bodyStart = src.indexOf('{', signatureEnd);
    for (let i = bodyStart; i < src.length; i += 1) {
        if (src[i] === '{') depth += 1;
        if (src[i] === '}') {
            depth -= 1;
            if (depth === 0) {
                return src.slice(start, i + 1);
            }
        }
    }
    throw new Error(`unterminated function: ${name}`);
}

function findConstIife(src, name) {
    const start = src.indexOf(`const ${name} = (() =>`);
    if (start < 0) {
        throw new Error(`const not found: ${name}`);
    }
    let depth = 0;
    const bodyStart = src.indexOf('{', start);
    for (let i = bodyStart; i < src.length; i += 1) {
        if (src[i] === '{') depth += 1;
        if (src[i] === '}') {
            depth -= 1;
            if (depth === 0) {
                return src.slice(start, src.indexOf(';', i) + 1);
            }
        }
    }
    throw new Error(`unterminated const: ${name}`);
}

function isZeroAmountText(text) {
    const normalized = String(text || '').replace(/\s+/g, '').replace(/,/g, '').toUpperCase();
    return ['$0.00', 'US$0.00', 'USD0.00', '0.00', '$0', 'US$0', 'USD0', '0'].includes(normalized);
}

function isCheckoutZeroAmountState(state = {}) {
    if (!state) return false;
    if (state.totalDueTodayText) return isZeroAmountText(state.totalDueTodayText);
    if (!state.hasFreeTrial) return false;
    return isZeroAmountText(state.primaryAmountText || (Array.isArray(state.amountTexts) ? state.amountTexts[0] : ''));
}

function simulateAmountLoop(states, options = {}) {
    const tickMs = options.tickMs ?? 500;
    const amountWaitTimeoutMs = options.amountWaitTimeoutMs ?? 90000;
    const reloadAfterMs = options.reloadAfterMs ?? 1500;
    const maxReloads = options.maxReloads ?? 1;
    const giveUpAfterReloadsMs = options.giveUpAfterReloadsMs ?? reloadAfterMs;
    const failFastMs = options.failFastMs ?? 6000;
    const failFastHits = options.failFastHits ?? 3;
    let now = 0;
    let nextReloadAt = reloadAfterMs;
    let reloadCount = 0;
    let reloadsExhaustedAt = 0;
    let firstNonZeroAt = 0;
    let nonZeroHits = 0;
    let lastNonZeroText = '';
    let latest = null;

    for (let i = 0; now < amountWaitTimeoutMs && i < states.length; i += 1, now += tickMs) {
        latest = states[i];
        if (latest.totalDueTodayText || isCheckoutZeroAmountState(latest)) {
            if (isCheckoutZeroAmountState(latest)) {
                return { kind: 'zero', now, reloadCount, latest };
            }
            if (latest.totalDueTodayText) {
                if (lastNonZeroText !== latest.totalDueTodayText) {
                    firstNonZeroAt = now;
                    nonZeroHits = 0;
                    lastNonZeroText = latest.totalDueTodayText;
                } else if (!firstNonZeroAt) {
                    firstNonZeroAt = now;
                }
                nonZeroHits += 1;
                if (nonZeroHits >= failFastHits && now - firstNonZeroAt >= failFastMs) {
                    return { kind: 'fail-fast', now, nonZeroHits, lastNonZeroText, latest };
                }
            }
            nextReloadAt = now + reloadAfterMs;
        } else if (!latest.amountTexts?.length && now >= nextReloadAt && reloadCount < maxReloads) {
            firstNonZeroAt = 0;
            nonZeroHits = 0;
            lastNonZeroText = '';
            reloadCount += 1;
            nextReloadAt = now + reloadAfterMs;
            if (reloadCount >= maxReloads) {
                reloadsExhaustedAt = now;
            }
        } else if (
            reloadCount >= maxReloads
            && reloadsExhaustedAt
            && !latest.amountTexts?.length
            && now - reloadsExhaustedAt >= giveUpAfterReloadsMs
        ) {
            return { kind: 'load-timeout', now, reloadCount, latest };
        }
    }
    return { kind: 'timeout', now, reloadCount, latest };
}

function runProductAnalysis(message) {
    const ctx = {
        getPayPalRecoveryDiagnostics: () => ({}),
        withPayPalRecoveryDetails: (analysis) => analysis,
        shouldRebuildCheckoutSession: () => false,
        RECOVERY_ACTIONS: { REBUILD_CHECKOUT_SESSION: 'rebuild_checkout_session' },
        PAYPAL_ACCOUNT_BLOCKED_MARKER: 'PAYPAL_ACCOUNT_BLOCKED',
        ERROR_CODES: activationErrors.ERROR_CODES,
        getPrimaryActivationErrorEvent: activationErrors.getPrimaryActivationErrorEvent,
        isPaymentEnvironmentErrorCode: activationErrors.isPaymentEnvironmentErrorCode
    };
    return vm.runInNewContext(`${findFunctionSource(productSrc, 'analyzeProcessOutput')}; analyzeProcessOutput(globalThis.__message, false);`, {
        ...ctx,
        __message: message
    });
}

function runMysqlPoolCase(env) {
    let captured = null;
    const ctx = {
        process: { env },
        console: { log: () => {}, warn: () => {}, error: () => {} },
        mysql: { createPool: (options) => { captured = options; return { ok: true }; } },
        DB_HOST: 'localhost',
        DB_PORT: 3306,
        DB_USER: 'u',
        DB_PASSWORD: 'p',
        DB_NAME: 'd',
        pool: null
    };
    vm.runInNewContext(`${findFunctionSource(mysqlSrc, 'getPool')}; getPool();`, ctx);
    return captured;
}

function runAdminSecretCase(env) {
    const ctx = {
        process: { env },
        crypto,
        console: { warn: () => {}, log: () => {}, error: () => {} }
    };
    try {
        vm.runInNewContext(`${findConstIife(serverSrc, 'ADMIN_TOKEN_SECRET')}; globalThis.__secret = ADMIN_TOKEN_SECRET;`, ctx);
        return { ok: true, secret: ctx.__secret };
    } catch (error) {
        return { ok: false, error };
    }
}

function makeFakeChild() {
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.stdout.destroy = () => { child.stdout.destroyedForTest = true; };
    child.stderr.destroy = () => { child.stderr.destroyedForTest = true; };
    child.killSignals = [];
    child.kill = (signal) => {
        child.killSignals.push(signal);
        return true;
    };
    return child;
}

async function runPythonBridgeSuccessCase() {
    let child = null;
    const ctx = {
        process: { env: { PYTHON: 'python' } },
        console: { log: () => {}, warn: () => {}, error: () => {} },
        setTimeout,
        clearTimeout,
        __dirname: ROOT,
        spawn: () => {
            child = makeFakeChild();
            return child;
        }
    };
    vm.runInNewContext(`${findFunctionSource(bridgeSrc, 'runPythonBridge')}; globalThis.__fn = runPythonBridge;`, ctx);
    const promise = ctx.__fn([], { PPLUS_HTTP_REGISTER_TIMEOUT_SECONDS: '1' });
    await new Promise((resolve) => setImmediate(resolve));
    child.stdout.emit('data', `__HTTP_REGISTER_RESULT__${JSON.stringify({ success: true, ok: 1 })}\n`);
    child.emit('close', 0, null);
    const result = await promise;
    assert.strictEqual(result.success, true);
    assert.strictEqual(child.killSignals.length, 0);
    assert.strictEqual(child.stdout.destroyedForTest, true);
    assert.strictEqual(child.stderr.destroyedForTest, true);
}

async function runPythonBridgeTimeoutCase() {
    let child = null;
    const realSetTimeout = setTimeout;
    const fakeSetTimeout = (callback, ms) => realSetTimeout(callback, ms > 1500 ? 20 : ms);
    const ctx = {
        process: { env: { PYTHON: 'python' } },
        console: { log: () => {}, warn: () => {}, error: () => {} },
        setTimeout: fakeSetTimeout,
        clearTimeout,
        __dirname: ROOT,
        spawn: () => {
            child = makeFakeChild();
            return child;
        }
    };
    vm.runInNewContext(`${findFunctionSource(bridgeSrc, 'runPythonBridge')}; globalThis.__fn = runPythonBridge;`, ctx);
    const promise = ctx.__fn([], { PPLUS_HTTP_REGISTER_TIMEOUT_SECONDS: '0.001' });
    await new Promise((resolve) => setTimeout(resolve, 1120));
    child.emit('close', 137, 'SIGKILL');
    await assert.rejects(promise);
    assert.deepStrictEqual(child.killSignals, ['SIGTERM', 'SIGKILL']);
}

function runScreenshotPruneCase() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pplus-screenshot-test-'));
    const ctx = {
        fs,
        path,
        process: { env: { SCREENSHOT_TTL_DAYS: '3', SCREENSHOT_MAX_BYTES: '500' } },
        DEBUG_SCREENSHOT_DIR: root
    };
    const code = [
        findFunctionSource(serverSrc, 'getDebugScreenshotRoot'),
        findFunctionSource(serverSrc, 'listDebugScreenshotFiles'),
        findFunctionSource(serverSrc, 'pruneEmptyScreenshotDirs'),
        findFunctionSource(serverSrc, 'pruneDebugScreenshots'),
        'globalThis.__prune = pruneDebugScreenshots;'
    ].join('\n');
    vm.runInNewContext(code, ctx);
    const oldPng = path.join(root, 'flow', 'old.png');
    const newPng = path.join(root, 'flow', 'new.png');
    const textFile = path.join(root, 'flow', 'note.txt');
    fs.mkdirSync(path.dirname(oldPng), { recursive: true });
    fs.writeFileSync(oldPng, Buffer.alloc(600));
    fs.writeFileSync(newPng, Buffer.alloc(100));
    fs.writeFileSync(textFile, 'keep');
    const oldTime = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000);
    fs.utimesSync(oldPng, oldTime, oldTime);
    const result = ctx.__prune();
    assert.strictEqual(result.byTtl, 1);
    assert.strictEqual(result.byQuota, 0);
    assert.strictEqual(fs.existsSync(oldPng), false);
    assert.strictEqual(fs.existsSync(newPng), true);
    assert.strictEqual(fs.existsSync(textFile), true);
}

async function runCpaFallbackCase() {
    let capturedFiles = [];
    const ctx = {
        Boolean,
        Buffer,
        Date,
        path,
        fs: { existsSync: () => false, readFileSync: () => Buffer.from('file'), statSync: () => ({ mtime: new Date() }) },
        resolveProductCpaPath: () => '',
        buildSupplementCpaCredential: (product) => ({ email: product.email, access_token: 'at', account_id: 'acc' }),
        makeZipEntryName: (name) => name,
        buildZipBuffer: (files) => {
            capturedFiles = files;
            return Buffer.from('zip');
        }
    };
    vm.runInNewContext(`${findFunctionSource(serverSrc, 'buildProductCpaExportFile')}; globalThis.__fn = buildProductCpaExportFile;`, ctx);
    const result = await ctx.__fn([{ id: 7, email: 'rebuilt@example.com' }], {});
    assert.strictEqual(result.exportedCount, 1);
    assert.strictEqual(result.contentType, 'application/zip');
    assert.strictEqual(capturedFiles.length, 1);
    assert.match(capturedFiles[0].buffer.toString('utf8'), /rebuilt@example\.com/);

    ctx.buildSupplementCpaCredential = () => { throw new Error('missing access token'); };
    let rebuildError = null;
    try {
        await ctx.__fn([{ id: 8, email: 'broken@example.com' }], {});
    } catch (error) {
        rebuildError = error;
    }
    assert.match(String(rebuildError?.message || ''), /缺少 CPA 文件且无法从数据库重建/);
}

function testRuntimeLogSampling() {
    process.env.PPLUS_LOG_SAMPLE_WINDOW_MS = '60000';
    process.env.PPLUS_LOG_SAMPLE_THRESHOLD = '2';
    process.env.PPLUS_LOG_SAMPLE_EMIT_EVERY = '3';
    delete require.cache[require.resolve('./runtime-log')];
    const runtimeLog = require('./runtime-log');
    runtimeLog._resetForTest();
    for (let i = 0; i < 5; i += 1) {
        runtimeLog.push({ jobKey: 'job', source: 'poll', level: 'log', text: `tick ${i}` });
    }
    const sampled = runtimeLog.tail(10);
    assert.strictEqual(sampled.length, 3);
    assert.match(sampled[2].text, /suppressed/);
    runtimeLog._resetForTest();
    for (let i = 0; i < 20; i += 1) {
        runtimeLog.push({ jobKey: 'job', source: 'poll', level: 'stderr', text: `boom ${i}` });
    }
    assert.strictEqual(runtimeLog.tail(30).length, 20);
}

function testAmountLoop() {
    const nonZero = { totalDueTodayText: '$20.00', hasFreeTrial: false, primaryAmountText: '$20.00', amountTexts: ['$20.00'] };
    const zero = { totalDueTodayText: '$0.00', hasFreeTrial: true, primaryAmountText: '$0.00', amountTexts: ['$0.00'] };
    assert.strictEqual(simulateAmountLoop(Array(20).fill(nonZero)).kind, 'fail-fast');
    assert.strictEqual(simulateAmountLoop([nonZero, nonZero, zero]).kind, 'zero');
    assert.strictEqual(
        simulateAmountLoop(Array(20).fill({ totalDueTodayText: '', hasFreeTrial: false, primaryAmountText: '', amountTexts: [] })).kind,
        'load-timeout'
    );
}

function testProductActivatorAmountClassification() {
    const amount = runProductAnalysis('金额校验失败，未确认 Stripe 0 元订单: Total due today=$20.00');
    assert.strictEqual(amount.status, 'retry');
    assert.strictEqual(amount.shouldRetry, true);
    assert.strictEqual(amount.amountValidationFailure, true);
    assert.strictEqual(amount.code, 'AMOUNT_VALIDATION_FAILED');
    const renderTimeout = runProductAnalysis('金额元素加载超时，Stripe 页面金额未渲染完成');
    assert.strictEqual(renderTimeout.proxySessionFailure, true);
    assert.strictEqual(renderTimeout.fastRetry, true);
    assert.strictEqual(Boolean(renderTimeout.amountValidationFailure), false);
    const paypalCardTimeout = runProductAnalysis('PAYPAL_CARD_FORM_TIMEOUT: PayPal 支付表单 45s 未渲染 #cardNumber');
    assert.strictEqual(paypalCardTimeout.proxySessionFailure, true);
    assert.strictEqual(paypalCardTimeout.paypalFormRenderFailure, true);
    assert.strictEqual(paypalCardTimeout.fastRetry, true);
    const passiveTimeout = runProductAnalysis('PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT: PayPal hCaptcha invisible/passive 25s 未放行');
    assert.strictEqual(passiveTimeout.proxySessionFailure, true);
    assert.strictEqual(passiveTimeout.paypalFormRenderFailure, true);
    const precheckPassed = runProductAnalysis('STRIPE_AMOUNT_PRECHECK_PASSED');
    assert.strictEqual(precheckPassed.status, 'success');
    assert.strictEqual(precheckPassed.message, 'Stripe 0 元预筛通过');

    const terminalPending = runProductAnalysis('CHECKOUT_TERMINAL_PLUS_PENDING: Stripe checkout 已完成或超时但 Plus 未激活');
    assert.strictEqual(terminalPending.status, 'retry');
    assert.strictEqual(terminalPending.code, activationErrors.ERROR_CODES.CHECKOUT_TERMINAL_PLUS_PENDING);
    assert.strictEqual(terminalPending.rebuildCheckoutSession, true);
    assert.strictEqual(Boolean(terminalPending.amountValidationFailure), false);
}

function testActivationErrorCodeClassification() {
    assert.notStrictEqual(
        activationErrors.detectActivationErrorCode('🧾 [步骤] Stripe 可见支付方式: methods=PayPal|Card|Link; paypal=yes; selected=no'),
        activationErrors.ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE
    );
    assert.strictEqual(
        activationErrors.detectActivationErrorCode('Stripe payment method state after zero amount checkout: methods=Card; paypal=no; selected=no'),
        activationErrors.ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE
    );
    assert.strictEqual(
        activationErrors.detectActivationErrorCode('PAYPAL_SMS_PROVIDER_FATAL: 短信取码服务返回致命错误：查询码错误'),
        activationErrors.ERROR_CODES.PAYPAL_SMS_PROVIDER_FATAL
    );
    assert.strictEqual(
        activationErrors.detectActivationErrorCode('PAYPAL_SMS_CODE_REJECTED: incorrect verification code'),
        activationErrors.ERROR_CODES.PAYPAL_SMS_CODE_REJECTED
    );
    assert.strictEqual(
        activationErrors.detectActivationErrorCode('Sorry, something went wrong. Get a new code.'),
        activationErrors.ERROR_CODES.PAYPAL_SMS_RESEND_REQUIRED
    );
    assert.strictEqual(
        activationErrors.detectActivationErrorCode('PAYPAL_SMS_MODAL_STUCK: SMS modal still on screen'),
        activationErrors.ERROR_CODES.PAYPAL_SMS_MODAL_STUCK
    );

    const methodUnavailable = runProductAnalysis(
        activationErrors.serializeActivationErrorEvent({
            code: activationErrors.ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE,
            stage: 'stripe_paypal_trigger',
            message: 'methods=Card; paypal=no'
        })
    );
    assert.strictEqual(methodUnavailable.status, 'retry');
    assert.strictEqual(methodUnavailable.code, activationErrors.ERROR_CODES.STRIPE_PAYPAL_METHOD_UNAVAILABLE);
    assert.strictEqual(methodUnavailable.proxySessionFailure, true);
    assert.strictEqual(methodUnavailable.paymentEnvironmentFailure, true);

    const legacyMissingPayPal = runProductAnalysis('无法获取 PayPal 审批链接');
    assert.strictEqual(legacyMissingPayPal.status, 'retry');
    assert.strictEqual(legacyMissingPayPal.code, activationErrors.ERROR_CODES.STRIPE_PAYPAL_TRIGGER_TIMEOUT);
    assert.doesNotMatch(legacyMissingPayPal.message, /无激活权限/);

    const noOrganization = runProductAnalysis(
        'CHECKOUT_NO_ORGANIZATION: You must be a member of an organization to use the API'
    );
    assert.strictEqual(noOrganization.status, 'failed');
    assert.strictEqual(noOrganization.code, activationErrors.ERROR_CODES.CHECKOUT_NO_ORGANIZATION);
    assert.strictEqual(noOrganization.skipPoolEmailForBatch, true);

    const dataDome = runProductAnalysis('geo.ddc.paypal.com/captcha PAYPAL_DATADOME_CHALLENGE');
    assert.strictEqual(dataDome.status, 'retry');
    assert.strictEqual(dataDome.paypalFormRenderFailure, true);
    assert.strictEqual(dataDome.fastRetry, true);

    const smsFatal = runProductAnalysis('PAYPAL_SMS_PROVIDER_FATAL: 短信取码服务返回致命错误：查询码错误');
    assert.strictEqual(smsFatal.status, 'retry');
    assert.strictEqual(smsFatal.skipPhoneForAccount, true);
    assert.strictEqual(smsFatal.phoneSmsProviderFatalFailure, true);

    const smsStuck = runProductAnalysis('PAYPAL_SMS_MODAL_STUCK: 短信验证码已输入但未进入下一步');
    assert.strictEqual(smsStuck.status, 'retry');
    assert.strictEqual(smsStuck.skipPhoneForAccount, true);
    assert.strictEqual(smsStuck.phoneSmsModalStuckFailure, true);

    const smsResend = runProductAnalysis('PAYPAL_SMS_RESEND_REQUIRED: Sorry, something went wrong. Get a new code.');
    assert.strictEqual(smsResend.status, 'retry');
    assert.strictEqual(smsResend.skipPhoneForAccount, true);
    assert.strictEqual(smsResend.phoneSmsResendRequired, true);
}

function testBackoffAndServerAmountClassifier() {
    const backoffCtx = {
        CONFIG: { RETRY_DELAY_MS: 5000, RETRY_BACKOFF_CAP_MS: 30000, RETRY_BACKOFF_JITTER: 0 },
        Math
    };
    vm.runInNewContext(`${findFunctionSource(productSrc, 'computeBackoffMs')}; globalThis.__fn = computeBackoffMs;`, backoffCtx);
    assert.strictEqual(backoffCtx.__fn(1), 5000);
    assert.strictEqual(backoffCtx.__fn(3), 20000);
    assert.strictEqual(backoffCtx.__fn(10), 30000);

    const classifierCtx = {};
    vm.runInNewContext(`${findFunctionSource(serverSrc, 'isAmountValidationFailureError')}; globalThis.__fn = isAmountValidationFailureError;`, classifierCtx);
    assert.strictEqual(classifierCtx.__fn(new Error('Stripe 金额校验连续 2 次失败')), true);
    assert.strictEqual(classifierCtx.__fn({ code: 'AMOUNT_VALIDATION_FAILED', message: 'x' }), true);
    assert.strictEqual(classifierCtx.__fn(new Error('PayPal 验证失败')), false);
}

function testMysqlPoolOptions() {
    const defaults = runMysqlPoolCase({});
    assert.strictEqual(defaults.connectionLimit, 60);
    assert.strictEqual(defaults.queueLimit, 300);
    assert.strictEqual(defaults.connectTimeout, 10000);
    assert.strictEqual(defaults.idleTimeout, 300000);
    assert.strictEqual(defaults.maxIdle, 30);
    assert.strictEqual(defaults.enableKeepAlive, true);
    assert.strictEqual(defaults.multipleStatements, true);
    const custom = runMysqlPoolCase({ DB_POOL_LIMIT: '5', DB_POOL_QUEUE_LIMIT: '0', DB_POOL_MAX_IDLE: '99', DB_CONNECT_TIMEOUT_MS: '100' });
    assert.strictEqual(custom.connectionLimit, 5);
    assert.strictEqual(custom.queueLimit, 0);
    assert.strictEqual(custom.maxIdle, 5);
    assert.strictEqual(custom.connectTimeout, 1000);
}

function testAdminTokenPolicy() {
    assert.strictEqual(runAdminSecretCase({ PPLUS_ENV: 'prod' }).ok, false);
    assert.match(runAdminSecretCase({ PPLUS_ENV: 'prod' }).error.message, /生产环境必须显式配置/);
    assert.strictEqual(runAdminSecretCase({ NODE_ENV: 'production', ADMIN_TOKEN_SECRET: 'short' }).ok, false);
    assert.strictEqual(runAdminSecretCase({ PPLUS_ENV: 'production', ADMIN_TOKEN_SECRET: 'a'.repeat(32) }).secret, 'a'.repeat(32));
    assert.strictEqual(runAdminSecretCase({ PPLUS_ENV: 'dev' }).secret.length, 96);
}

function testPoolEmailBadgesAndSchema() {
    assert.match(adminHtml, /row\.has_plus/);
    assert.match(adminHtml, /row\.no_promo/);
    assert.match(adminHtml, /已开通Plus/);
    assert.match(adminHtml, /无优惠/);
    assert.match(adminHtml, /pool_emails:\s*\{\s*page:\s*1,\s*pageSize:\s*12\s*\}/);
    assert.match(adminHtml, /id="pool_emails_pagination"/);
    assert.match(adminHtml, /renderPagination\('pool_emails_pagination', 'pool_emails', pageData\.total\)/);
    assert.match(adminHtml, /if \(stateKey === 'pool_emails'\) renderPoolEmailsTable\(\)/);
    assert.match(adminHtml, /const pageData = getPageItems\(poolEmailsList, 'pool_emails'\)/);
    assert.match(quickDeploySrc, /Admin email management uses the same table pagination controls/);
    assert.match(dockerReadmeSrc, /Admin email management uses the same table pagination controls/);
    assert.match(readmeSrc, /邮箱管理已支持分页/);
    assert.match(dockerUsageZhSrc, /邮箱管理列表已支持分页/);
    assert.match(mysqlSrc, /COALESCE\(pe\.no_promo, 0\) = 0/);
    assert.match(mysqlSrc, /async function markPoolEmailNoPromo/);
}

function testPerformanceOptimizationBoundaries() {
    assert.match(productSrc, /async function runPaymentActivationRunner/);
    assert.match(productSrc, /activationResult = await runPaymentActivationRunner/);
    assert.match(productSrc, /async function recordActivationResourceOutcomes/);
    assert.match(serverSrc, /async function enqueueAdminProductGenerationTask/);
    assert.match(serverSrc, /async function startAdminProductGenerationQueueWorkerIfEnabled/);
    assert.match(mysqlSchemaSrc, /CREATE TABLE IF NOT EXISTS runtime_resource_scores/);
    assert.match(mysqlSrc, /async function recordRuntimeResourceOutcome/);
    assert.match(mysqlSrc, /recordRuntimeResourceOutcome,/);

    const ctx = {};
    vm.runInNewContext(
        `${findFunctionSource(mysqlSrc, 'normalizeRuntimeResourceScoreInput')}; globalThis.__fn = normalizeRuntimeResourceScoreInput;`,
        ctx
    );
    const normalized = ctx.__fn({
        resourceType: 'Payment Proxy',
        resourceKey: 'proxy:abc',
        resourceLabel: 'proxy#abc',
        outcome: 'success',
        scoreDelta: 0
    });
    assert.strictEqual(normalized.resourceType, 'payment_proxy');
    assert.strictEqual(normalized.resourceKey, 'proxy:abc');
    assert.strictEqual(normalized.outcome, 'success');
    assert.strictEqual(normalized.scoreDelta, 0);
    assert.strictEqual(ctx.__fn({ resourceType: '', resourceKey: 'x' }), null);
}

function testPayPalPassiveChallengeLogOnlyHandling() {
    const ctx = {};
    vm.runInNewContext(
        `${findFunctionSource(indexSrc, 'createLogOnlyRuntimeError')}; globalThis.__fn = createLogOnlyRuntimeError;`,
        ctx
    );
    const error = ctx.__fn('PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT: passive challenge blocked', {
        code: 'PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT'
    });
    assert.strictEqual(error.screenshotCaptured, true);
    assert.strictEqual(error.code, 'PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT');
    assert.doesNotMatch(indexSrc, /已提交邮箱，进入支付信息填写页/);
    assert.match(indexSrc, /已点击 PayPal 邮箱继续按钮/);
    assert.match(indexSrc, /PayPal 邮箱提交后仍停留创建账号页/);
    assert.match(indexSrc, /createLogOnlyRuntimeError\(message, \{ code: 'PAYPAL_HCAPTCHA_PASSIVE_TIMEOUT' \}\)/);
    assert.match(indexSrc, /按可重试失败退出，仅记录日志不截图/);
}

function testPayPalEmailSubmissionLoadingState() {
    const ctx = {
        Error,
        String,
        Boolean,
        Array,
        RegExp
    };
    vm.runInNewContext(
        [
            findFunctionSource(indexSrc, 'normalizeVisibleText'),
            findFunctionSource(indexSrc, 'isPayPalEmailSubmissionPendingText'),
            findFunctionSource(indexSrc, 'isPayPalEmailSubmissionPendingSnapshot'),
            findFunctionSource(indexSrc, 'createScreenshotHandledRuntimeError'),
            'globalThis.__pending = isPayPalEmailSubmissionPendingSnapshot;',
            'globalThis.__handled = createScreenshotHandledRuntimeError;'
        ].join('\n'),
        ctx
    );

    assert.strictEqual(
        ctx.__pending({ buttons: [{ text: 'creating account...', visible: true, disabled: false }] }),
        true,
        'PayPal creating-account button must be treated as in-progress submission'
    );
    assert.strictEqual(
        ctx.__pending({ buttons: [{ text: 'Continue', visible: true, disabled: false }] }),
        false,
        'normal Continue button must stay actionable, not pending'
    );
    assert.strictEqual(
        ctx.__pending({
            buttons: [{
                text: 'Continue to Payment',
                visible: true,
                disabled: false,
                className: 'relative transition-colors progress-ring',
                html: '<span class="loading-spinner" aria-hidden="true"></span>Continue to Payment'
            }]
        }),
        false,
        'hidden loading/spinner markup on an actionable Continue button must not be treated as submission pending'
    );
    const handledError = ctx.__handled('specific screenshot already saved', { screenshotPath: '/tmp/a.png' });
    assert.strictEqual(handledError.screenshotCaptured, true);
    assert.strictEqual(handledError.screenshotPath, '/tmp/a.png');

    assert.match(indexSrc, /PAYPAL_EMAIL_SUBMISSION_STUCK/);
    assert.match(indexSrc, /PayPal 邮箱提交仍在处理中，继续等待支付表单渲染/);
    assert.match(indexSrc, /createScreenshotHandledRuntimeError\(/);
    assert.doesNotMatch(indexSrc, /PayPal 邮箱填写后未找到可点击继续按钮[\s\S]{0,300}throw new Error/);

    const emailStuck = runProductAnalysis('PAYPAL_EMAIL_SUBMISSION_STUCK: PayPal email signup submission stayed in loading state');
    assert.strictEqual(emailStuck.status, 'retry');
    assert.strictEqual(emailStuck.code, activationErrors.ERROR_CODES.PAYPAL_EMAIL_SUBMISSION_STUCK);
    assert.strictEqual(emailStuck.paymentEnvironmentFailure, true);
    assert.strictEqual(emailStuck.rebuildCheckoutSession, true);
    assert.strictEqual(emailStuck.paypalFormRenderFailure, true);
}

function testRuntimeAssetFairRotation() {
    assert.match(mysqlSchemaSrc, /last_reserved_at TIMESTAMP NULL DEFAULT NULL/);
    assert.match(mysqlSchemaSrc, /paypal_rejected_count INT NOT NULL DEFAULT 0/);
    assert.match(mysqlSchemaSrc, /idx_phone_assets_pick \(is_active, in_use, locked_at, usage_count, paypal_rejected_count, last_reserved_at\)/);
    assert.match(mysqlSchemaSrc, /idx_card_assets_pick \(is_active, in_use, locked_at, usage_count, last_reserved_at\)/);
    assert.match(mysqlSrc, /async function ensureIndex/);
    assert.match(mysqlSrc, /ensureColumn\('card_assets', 'last_reserved_at', 'TIMESTAMP NULL DEFAULT NULL'\)/);
    assert.match(mysqlSrc, /ensureColumn\('phone_assets', 'last_reserved_at', 'TIMESTAMP NULL DEFAULT NULL'\)/);
    assert.match(mysqlSrc, /ensureColumn\('phone_assets', 'paypal_rejected_count', 'INT NOT NULL DEFAULT 0'\)/);
    assert.match(mysqlSrc, /ensureIndex\('phone_assets', 'idx_phone_assets_pick', \['is_active', 'in_use', 'locked_at', 'usage_count', 'paypal_rejected_count', 'last_reserved_at'\]\)/);
    assert.match(mysqlSrc, /ensureIndex\('card_assets', 'idx_card_assets_pick', \['is_active', 'in_use', 'locked_at', 'usage_count', 'last_reserved_at'\]\)/);
    assert.match(mysqlSrc, /usage_count ASC, paypal_rejected_count ASC, COALESCE\(last_reserved_at, '1970-01-01'\) ASC, sort_order ASC, id ASC/);
    assert.match(mysqlSrc, /ORDER BY usage_count ASC, COALESCE\(last_reserved_at, '1970-01-01'\) ASC, sort_order ASC, id ASC/);
    assert.match(mysqlSrc, /last_reserved_at = CURRENT_TIMESTAMP,\s+usage_count = usage_count \+ 1/);
    assert.match(adminHtml, /使用\/成功/);
    assert.match(adminHtml, /失败计数/);
    assert.match(adminHtml, /function renderAssetUsageCell/);
    assert.match(adminHtml, /function renderPhoneFailureCell/);
    assert.match(adminHtml, /paypal_rejected_count/);
}

function testRuntimeResourceCooldownSelection() {
    assert.match(mysqlSrc, /runtime_resource_scores rrs/);
    assert.match(mysqlSrc, /resourceKeyPrefix: 'phone_asset:'/);
    assert.match(mysqlSrc, /resourceKeyPrefix: 'card_asset:'/);
    assert.match(mysqlSrc, /async function pickAvailableRuntimeProxy/);
    assert.match(mysqlSrc, /resource_type = 'payment_proxy'/);
    assert.match(mysqlSrc, /proxyResourceKey/);
    assert.match(productSrc, /runtimeAssets\.proxyResourceKey/);
    assert.match(productSrc, /function describeDirectPaymentEnvironmentResource/);
    assert.match(productSrc, /direct:payment_browser/);
    assert.match(productSrc, /analysis\?\.proxySessionFailure \|\| analysis\?\.paymentEnvironmentFailure/);
}

function testPaymentEnvironmentFastFailPath() {
    assert.match(indexSrc, /function createLogOnlyActivationError/);
    assert.match(indexSrc, /collectStripePaymentMethodState/);
    assert.match(indexSrc, /STRIPE_PAYPAL_METHOD_UNAVAILABLE/);
    assert.match(indexSrc, /STRIPE_PAYPAL_TRIGGER_TIMEOUT/);
    assert.match(indexSrc, /PAYPAL_DATADOME_CHALLENGE/);
    assert.match(indexSrc, /PAYPAL_APPROVE_STUCK/);
    assert.match(indexSrc, /serializeActivationErrorEvent/);
    assert.doesNotMatch(productSrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT:\s*'1'/);
    assert.doesNotMatch(serverSrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT:\s*'1'/);
    assert.match(productSrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT:\s*String\(Math\.max\(1, Number\(process\.env\.PAYPAL_INLINE_PHONE_SWITCH_LIMIT \|\| 20\)/);
    assert.match(productSrc, /PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD:\s*String\(Math\.max\(1, Number\(process\.env\.PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD \|\| 10\)/);
    assert.match(serverSrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT:\s*String\(Math\.max\(1, Number\(process\.env\.PAYPAL_INLINE_PHONE_SWITCH_LIMIT \|\| 20\)/);
    assert.match(serverSrc, /PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD:\s*String\(Math\.max\(1, Number\(process\.env\.PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD \|\| 10\)/);
    assert.doesNotMatch(indexSrc, /stripe_no_redirect/);
    assert.match(productSrc, /function isTransientCandidateActivationError/);
    assert.match(productSrc, /failureCode: transientCandidateFailure \? 'payment-transient' : ''/);
}

function testStockControllerConfigSaveBeforeStart() {
    const startFn = findFunctionSource(adminHtml, 'startProductStockController');
    assert.ok(
        startFn.indexOf('saveProductStockControllerConfig') < startFn.indexOf('getProductStockControllerConfigPayload'),
        'stock controller must save current inputs before reading the start payload'
    );
}

function testBatchCircuitBreakerAndQueueResilience() {
    assert.match(serverSrc, /ADMIN_PRODUCT_PAYMENT_ENV_FAILURES_BEFORE_COOLDOWN/);
    assert.match(serverSrc, /ADMIN_PRODUCT_PAYMENT_ENV_DEGRADED_CONCURRENCY/);
    assert.match(serverSrc, /paymentEnvironmentFailureStreak/);
    assert.match(serverSrc, /paymentEnvironmentCooldownCount/);
    assert.match(serverSrc, /paymentEnvironmentConcurrencyReduced/);
    assert.match(serverSrc, /adaptiveWorkerLimit/);
    assert.match(serverSrc, /本批次不再自动扩容/);
    assert.match(serverSrc, /因支付环境降级退出/);
    assert.match(serverSrc, /Math\.min\(\s*adaptiveWorkerLimit,/);
    assert.match(serverSrc, /isPaymentEnvironmentGenerationError/);
    assert.match(productQueue.startProductGenerationQueueWorker.toString(), /throttledLog/);
    assert.match(productQueue.getProductGenerationQueueConfig.toString(), /retryLimit/);
    assert.match(productQueue.getProductGenerationQueueCounts.toString(), /getJobCounts/);
    assert.match(serverSrc, /waiting=\$\{queueCounts\.waiting\}/);
    assert.match(fs.readFileSync(path.join(ROOT, 'product_generation_queue.js'), 'utf8'), /isBlockingRole\)\s*\{\s*return Math\.min\(500/);
}

function testUnitQueueProductionArchitecture() {
    const enqueueUnitFn = findFunctionSource(fs.readFileSync(path.join(ROOT, 'product_generation_queue.js'), 'utf8'), 'enqueueProductGenerationUnitJob');
    const cancelTaskFn = findFunctionSource(fs.readFileSync(path.join(ROOT, 'product_generation_queue.js'), 'utf8'), 'cancelProductGenerationJobsForTask');
    const queueWorkerFn = productQueue.startProductGenerationQueueWorker.toString();
    const startTaskFn = findFunctionSource(serverSrc, 'startAdminProductGenerationTask');
    const enqueueTaskFn = findFunctionSource(serverSrc, 'enqueueAdminProductGenerationUnitTask');
    const normalizeStateFn = findFunctionSource(serverSrc, 'normalizeAdminProductGenerationState');
    const completeUnitFn = findFunctionSource(serverSrc, 'completeAdminProductGenerationUnitAttempt');
    const processUnitFn = findFunctionSource(serverSrc, 'processAdminProductGenerationUnitJob');
    const stopWatcherFn = findFunctionSource(serverSrc, 'startAdminProductGenerationUnitStopWatcher');
    const stockControllerFn = findFunctionSource(serverSrc, 'startProductStockControllerTask');
    const mutateTaskFn = findFunctionSource(mysqlSrc, 'mutateTaskLogRawOutput');

    assert.match(productQueue.ADMIN_PRODUCT_GENERATION_UNIT_JOB_NAME, /^[a-z0-9-]+$/);
    assert.strictEqual(productQueue.getProductGenerationQueueConfig({ PRODUCT_GENERATION_QUEUE_ENABLED: '1' }).granularity, 'unit');
    assert.strictEqual(productQueue.getProductGenerationQueueConfig({ PRODUCT_GENERATION_QUEUE_GRANULARITY: 'batch' }).granularity, 'batch');
    assert.match(enqueueUnitFn, /ADMIN_PRODUCT_GENERATION_UNIT_JOB_NAME/);
    assert.match(enqueueUnitFn, /jobId: buildProductGenerationUnitJobId/);
    assert.match(enqueueUnitFn, /delay: Math\.max/);
    assert.match(cancelTaskFn, /getJobs\(\['waiting', 'delayed', 'paused', 'active'\]/);
    assert.match(cancelTaskFn, /worker\.cancelJob/);
    assert.match(queueWorkerFn, /ADMIN_PRODUCT_GENERATION_UNIT_JOB_NAME/);
    assert.match(queueWorkerFn, /processor\(job\.data \|\| \{\}, job, signal\)/);
    assert.match(startTaskFn, /queueConfig\.granularity === 'unit'/);
    assert.match(enqueueTaskFn, /activeUnitCount: initialAttemptCount/);
    assert.match(enqueueTaskFn, /requestedWorkerCount/);
    assert.match(enqueueTaskFn, /queueWorkerConcurrency/);
    assert.match(enqueueTaskFn, /effectiveWorkerCount/);
    assert.match(normalizeStateFn, /requestedWorkerCount/);
    assert.match(normalizeStateFn, /queueWorkerConcurrency/);
    assert.match(serverSrc, /recordAdminProductGenerationPaymentEnvironmentFailure/);
    assert.match(enqueueTaskFn, /cancelProductGenerationJobsForTask/);
    assert.match(processUnitFn, /processAdminProductGenerationUnitJob/);
    assert.match(processUnitFn, /waitForAvailableActivationSlot\(activeBackgroundJobs, state\.workerCount/);
    assert.match(stopWatcherFn, /payload\?\.aborted/);
    assert.match(stopWatcherFn, /stopProductCreation\(taskJobKey\)/);
    assert.match(serverSrc, /async function waitForTaskLogTerminalStatus/);
    assert.match(stockControllerFn, /startAdminProductGenerationTask\(count,/);
    assert.doesNotMatch(stockControllerFn, /startAdminProductGenerationTaskLocal\(count/);
    assert.match(completeUnitFn, /reserveAdminProductGenerationFollowupAttempts/);
    assert.match(completeUnitFn, /paymentEnvironmentConcurrencyReduced/);
    assert.match(completeUnitFn, /ADMIN_PRODUCT_PAYMENT_ENV_COOLDOWN_MS/);
    assert.match(completeUnitFn, /skippedWithoutFailure/);
    assert.doesNotMatch(completeUnitFn, /singleItemStop/);
    assert.doesNotMatch(serverSrc, /已按单号任务停止/);
    assert.match(mutateTaskFn, /FOR UPDATE/);
    assert.match(mutateTaskFn, /raw_output = \?/);
    for (const src of [dockerComposeSrc, dockerDeploySrc, envExampleSrc, envDockerExampleSrc]) {
        assert.match(src, /PRODUCT_GENERATION_QUEUE_GRANULARITY/);
    }
    for (const docSrc of [fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8'), quickDeploySrc, dockerReadmeSrc, dockerUsageZhSrc]) {
        assert.match(docSrc, /PRODUCT_GENERATION_QUEUE_GRANULARITY=unit/);
        assert.match(docSrc, /unit/);
    }
    assert.match(dockerUsageZhSrc, /单次生产.*补库存到目标.*持续运行/);
    assert.match(dockerReadmeSrc, /单次生产.*补库存到目标.*持续运行/);
    assert.match(quickDeploySrc, /单次生产.*补库存到目标.*持续运行/);
}

function testPoolEmailReservationParentGuard() {
    const diagnosticsFn = findFunctionSource(mysqlSrc, 'getPoolEmailReservationDiagnostics');
    const reserveCandidateFn = findFunctionSource(mysqlSrc, 'reserveProductAccountCandidate');
    const reservePoolEmailFn = findFunctionSource(mysqlSrc, 'reservePoolEmail');
    const startProductCreationFn = findFunctionSource(productSrc, 'startProductCreation');
    const registrationFn = findFunctionSource(productSrc, 'runRegistrationProcess');
    assert.match(mysqlSrc, /function normalizePoolEmailExcludedIds/);
    assert.match(reserveCandidateFn, /excludedCandidateIds/);
    assert.match(startProductCreationFn, /transientCandidateExcludedIds/);
    assert.match(startProductCreationFn, /currentAccountFromCandidate \? 0 : Number\(regResult\.poolEmailId/);
    assert.match(startProductCreationFn, /currentAccountFromCandidate \|\| !regResult\.poolEmailId/);
    assert.match(diagnosticsFn, /eligible_api_url/);
    assert.match(diagnosticsFn, /candidate_blocked/);
    assert.match(diagnosticsFn, /product_asset_blocked/);
    assert.match(diagnosticsFn, /NOT EXISTS \(\s*SELECT 1\s*FROM product_account_candidates pac/);
    assert.doesNotMatch(reservePoolEmailFn, /pac\.expires_at IS NULL OR pac\.expires_at > CURRENT_TIMESTAMP/);
    assert.match(productSrc, /function formatPoolEmailReservationDiagnostics/);
    assert.match(productSrc, /getPoolEmailReservationDiagnosticText/);
    assert.match(registrationFn, /poolReservationError/);
    assert.match(registrationFn, /poolSlotRejectedReason/);
    assert.match(registrationFn, /emailSource === 'pool' && \(!childEnv\.POOL_EMAIL_ID \|\| !childEnv\.POOL_EMAIL\)/);
    assert.match(registrationFn, /邮箱池没有可预留邮箱（按生产过滤条件）/);
    assert.match(registrationFn, /HTTP 注册邮箱池需要邮箱 API URL，或开启主邮箱 IMAP \+ mail-router/);
    assert.ok(
        registrationFn.indexOf("emailSource === 'pool' && (!childEnv.POOL_EMAIL_ID || !childEnv.POOL_EMAIL)")
            < registrationFn.indexOf('const registerScript = registrationMode'),
        'pool mode must validate reserved email before choosing/forking registration script'
    );
    assert.doesNotMatch(registrationFn, /邮箱池预留失败，回退随机邮箱/);
}

function testStructuredEventsAndHealthStats() {
    assert.match(register_http_openai_src(), /serializeActivationErrorEvent/);
    assert.match(mysqlSrc, /activationErrorCounts/);
    assert.match(adminHtml, /renderActivationErrorCodeSummary/);
    assert.match(serverSrc, /resumeContinuousProductStockControllerIfConfigured/);
    assert.match(mysqlSrc, /payment_transient/);
    assert.match(mysqlSrc, /no_promo/);
    assert.match(adminHtml, /product_candidate_payment_transient/);
}

function register_http_openai_src() {
    return fs.readFileSync(path.join(ROOT, 'register_http_openai.js'), 'utf8');
}

function testBullMqProductQueueConfig() {
    assert.strictEqual(productQueue.isProductGenerationQueueEnabled({}), false);
    assert.strictEqual(productQueue.isProductGenerationQueueEnabled({ PRODUCT_GENERATION_QUEUE_MODE: 'bullmq' }), true);
    assert.strictEqual(productQueue.isProductGenerationQueueRequired({ PRODUCT_GENERATION_QUEUE_REQUIRED: '1' }), true);
    const config = productQueue.getProductGenerationQueueConfig({
        PRODUCT_GENERATION_QUEUE_ENABLED: '1',
        PRODUCT_GENERATION_REDIS_URL: 'redis://localhost:6380/2',
        PRODUCT_GENERATION_QUEUE_NAME: 'custom-products',
        PRODUCT_GENERATION_QUEUE_WORKER_ENABLED: '0',
        PRODUCT_GENERATION_QUEUE_WORKER_CONCURRENCY: '4'
    });
    assert.strictEqual(config.enabled, true);
    assert.strictEqual(config.redisUrl, 'redis://localhost:6380/2');
    assert.strictEqual(config.queueName, 'custom-products');
    assert.strictEqual(config.workerEnabled, false);
    assert.strictEqual(config.workerConcurrency, 4);
    assert.strictEqual(productQueue.getProductGenerationQueueConfig({}).queueName.includes(':'), false);
    assert.match(productQueue.ADMIN_PRODUCT_GENERATION_JOB_NAME, /^[a-z0-9-]+$/);
    assert.strictEqual(packageJson.dependencies.bullmq.startsWith('^5.'), true);
    assert.strictEqual(packageJson.dependencies.ioredis.startsWith('^5.'), true);
    assert.deepStrictEqual(
        productQueue.normalizeQueueJobOptions({ resumeFrom: { jobKey: 'job-a', remainingCount: 3 } }).resumeFrom,
        {
            jobKey: 'job-a',
            targetCount: 0,
            completedCount: 0,
            remainingCount: 3,
            successCount: 0,
            failedCount: 0,
            workerCount: 0,
            lastError: ''
        }
    );
}

function testProductCandidatePreparationProductionPath() {
    assert.match(indexSrc, /STRIPE_AMOUNT_PRECHECK_ONLY/);
    assert.match(indexSrc, /STRIPE_AMOUNT_PRECHECK_PASSED/);
    assert.match(productSrc, /async function prepareProductAccountCandidate/);
    assert.match(productSrc, /runCandidateAmountPrecheck/);
    assert.match(productSrc, /prepareProductAccountCandidate,/);
    assert.match(productSrc, /STRIPE_AMOUNT_PRECHECK_ONLY:\s*'1'/);
    assert.match(serverSrc, /async function startProductCandidatePreparationTask/);
    assert.match(serverSrc, /app\.post\('\/api\/admin\/products\/candidates\/prepare'/);
    assert.ok(
        serverSrc.indexOf("app.use('/api/admin', authenticateAdmin)") < serverSrc.indexOf("app.post('/api/admin/products/candidates/prepare'"),
        'candidate preparation API must stay behind the admin middleware'
    );
    assert.match(serverSrc, /PRODUCT_CANDIDATE_PREP:\$\{targetCount\}/);
    assert.match(serverSrc, /product_candidate_preparation/);
    assert.match(serverSrc, /payload\?\.preparedCount/);
    assert.match(mysqlSchemaSrc, /password VARCHAR\(255\) NOT NULL DEFAULT ''/);
    assert.match(mysqlSchemaSrc, /session_artifact_path VARCHAR\(512\) NOT NULL DEFAULT ''/);
    assert.match(mysqlSrc, /async function getProductAccountCandidateStats/);
    assert.match(mysqlSrc, /LEFT JOIN product_account_candidates pac/);
    assert.match(mysqlSrc, /AND pac\.id IS NULL/);
    assert.match(mysqlSrc, /COALESCE\(access_token, ''\) <> ''/);
    assert.match(mysqlSrc, /COALESCE\(prebuilt_paypal_url, ''\) <> ''/);
    assert.match(mysqlSrc, /function parseProductCandidatePreparationTask/);
    assert.match(adminHtml, /function startProductCandidatePreparation/);
    assert.match(adminHtml, /\/api\/admin\/products\/candidates\/prepare/);
    assert.match(adminHtml, /PRODUCT_CANDIDATE_PREP/);
    assert.match(adminHtml, /product_candidate_preparation/);
    for (const src of [dockerComposeSrc, dockerDeploySrc, envExampleSrc, envDockerExampleSrc]) {
        assert.match(src, /PRODUCT_CANDIDATE_POOL_ENABLED/);
        assert.match(src, /PRODUCT_CANDIDATE_AMOUNT_PRECHECK_ENABLED/);
    }
}

function testOtpReliabilityFixes() {
    assert.match(productSrc, /requirePrebuiltPayPalUrl:\s*true/);
    assert.match(productSrc, /REQUIRE_PRECREATE_PAYPAL_URL:\s*requirePrebuiltPayPalUrl \? '1' : '0'/);
    assert.match(productSrc, /PRECREATE_PAYPAL_URL:\s*prebuildCheckoutLinkInRegister \? '1' : '0'/);
    assert.match(productSrc, /runRegistrationProcess\(onProgress, runtimeJobKey, excludedPoolEmailIds, poolRetryAttempt \+ 1, options\)/);

    const terminalCtx = {
        Buffer,
        console: { log: () => {}, warn: () => {}, error: () => {} }
    };
    vm.runInNewContext(
        `${findFunctionSource(indexSrc, 'normalizeVisibleText')}\n`
        + `${findFunctionSource(indexSrc, 'normalizeCheckoutTerminalText')}\n`
        + `${findFunctionSource(indexSrc, 'isCheckoutTerminalText')}\n`
        + `globalThis.__isTerminal = isCheckoutTerminalText;`,
        terminalCtx
    );
    assert.strictEqual(
        terminalCtx.__isTerminal("You’re all done here\nYou've either completed your payment or this checkout session has timed out."),
        true
    );
    assert.match(indexSrc, /CHECKOUT_TERMINAL_PLUS_PENDING/);
    assert.match(indexSrc, /createLogOnlyActivationError\(\s*ERROR_CODES\.CHECKOUT_TERMINAL_PLUS_PENDING/);

    const router = new MailRouter({ store: {}, log: () => { } });
    const email = 'otp-test@example.com';
    const floor = Date.now() - 1000;
    router.rememberCode(email, '111222', {
        source: 'api',
        ts: floor - 5000,
        subject: 'email-api'
    });
    assert.strictEqual(router.findCode(email, new Set(), floor), '', 'old API cache must not satisfy a newer OTP request');
    router.rememberCode(email, '333444', {
        source: 'api',
        ts: Date.now(),
        acceptedUntimed: true,
        subject: 'email-api'
    });
    assert.strictEqual(
        router.findCode(email, new Set(), floor, {
            knownUntimedCodes: new Set(['333444']),
            currentUntimedAcceptedCodes: new Set()
        }),
        '',
        'accepted untimed API codes from an older request must not satisfy a newer OTP request'
    );
    assert.strictEqual(
        router.findCode(email, new Set(), floor, {
            knownUntimedCodes: new Set(['333444']),
            currentUntimedAcceptedCodes: new Set(['333444'])
        }),
        '333444',
        'accepted untimed API codes from the current request may be returned'
    );
    const apiItems = extractEmailApiCodeItems({
        data: {
            code: '555666',
            receivedAt: '2026-05-24T04:00:00Z'
        }
    });
    assert.strictEqual(apiItems[0].code, '555666');
    assert.ok(apiItems[0].receivedAtMs > 0);

    const smsCtx = { Buffer };
    vm.runInNewContext(
        `${findFunctionSource(indexSrc, 'normalizeVisibleText')}\n`
        + `${findFunctionSource(indexSrc, 'stringifySmsApiResponseBody')}\n`
        + `${findFunctionSource(indexSrc, 'parseSmsApiTimestampMs')}\n`
        + `${findFunctionSource(indexSrc, 'collectSmsApiMessageCandidates')}\n`
        + `${findFunctionSource(indexSrc, 'extractSmsApiCodeItems')}\n`
        + `${findFunctionSource(indexSrc, 'selectFreshSmsApiCode')}\n`
        + `${findFunctionSource(indexSrc, 'classifySmsApiResponseText')}\n`
        + `globalThis.__selectSms = selectFreshSmsApiCode; globalThis.__classifySms = classifySmsApiResponseText;`,
        smsCtx
    );
    const smsFloor = new Date('2026-05-24T05:00:00Z').getTime();
    assert.strictEqual(
        smsCtx.__selectSms({ data: { code: '777888', receivedAt: '2026-05-24T04:59:59Z' } }, { notBeforeMs: smsFloor }).code,
        '',
        'SMS codes older than the send action must be ignored'
    );
    assert.strictEqual(
        smsCtx.__selectSms({ data: { code: '777888' } }, { notBeforeMs: smsFloor, knownCodes: new Set(['777888']) }).code,
        '',
        'untimed SMS API codes already known before resend must be ignored'
    );
    assert.strictEqual(
        smsCtx.__selectSms({ data: { code: '777888' } }, { notBeforeMs: smsFloor, knownCodes: new Set(['777888']) }).knownCode,
        '777888',
        'known SMS code must remain available for bounded resend-reuse fallback'
    );
    assert.strictEqual(
        smsCtx.__selectSms({ data: { code: '999000' } }, { notBeforeMs: smsFloor, knownCodes: new Set(['777888']) }).code,
        '999000',
        'a new untimed SMS API code may be accepted after old codes are excluded'
    );
    assert.strictEqual(
        smsCtx.__classifySms('查询码错误').kind,
        'fatal',
        'SMS provider fatal text must not wait for the full no-code timeout'
    );
    assert.strictEqual(
        smsCtx.__classifySms('查询码已到期,到期时间:2026-05-23 14:44:31').kind,
        'fatal',
        'expired SMS query codes must switch phone immediately instead of waiting for timeout'
    );

    assert.match(indexSrc, /const getSMSCode = async \(options = \{\}\)/);
    assert.match(indexSrc, /PAYPAL_SMS_CODE_TIMEOUT_MS/);
    assert.doesNotMatch(indexSrc, /consecutiveNoCode\s*>=\s*12/);
    assert.match(indexSrc, /clickPayPalSmsSendCodeIfPresent/);
    assert.match(indexSrc, /primeSmsKnownCodes/);
    assert.match(indexSrc, /selectFreshSmsApiCode/);
    assert.match(indexSrc, /PAYPAL_SMS_KNOWN_CODE_REUSE_GRACE_MS/);
    assert.match(indexSrc, /按 PayPal 复用验证码处理/);
    assert.match(indexSrc, /inspectPayPalSmsSubmissionState/);
    assert.match(indexSrc, /PAYPAL_SMS_PROVIDER_FATAL/);
    assert.match(indexSrc, /PAYPAL_SMS_CODE_REJECTED/);
    assert.match(indexSrc, /PAYPAL_SMS_RESEND_REQUIRED/);
    assert.match(indexSrc, /PAYPAL_SMS_MODAL_STUCK/);
    assert.match(indexSrc, /DEFAULT_PAYPAL_SMS_RESEND_LIMIT = 2/);
    assert.match(indexSrc, /PAYPAL_SMS_RESEND_LIMIT/);
    assert.match(indexSrc, /Get a new code/);
    assert.match(indexSrc, /getPayPalSmsResendRequiredSnippet/);
    assert.match(indexSrc, /status: 'resend_required'/);
    assert.match(indexSrc, /requestNewPayPalSmsCode/);
    assert.match(indexSrc, /PayPal 要求重新获取短信验证码/);
    assert.match(indexSrc, /未找到可点击的 Get a new code \/ Resend 入口/);
    assert.match(productSrc, /PAYPAL_SMS_RESEND_REQUIRED/);
    assert.match(serverSrc, /PAYPAL_SMS_RESEND_REQUIRED/);
    assert.match(indexSrc, /PHONE_ASSET_SWITCHED phone=.*reason=/);
    assert.match(indexSrc, /phone_rejected_after_send/);
    assert.match(indexSrc, /DEFAULT_PAYPAL_INLINE_PHONE_SWITCH_LIMIT = 20/);
    assert.match(indexSrc, /DEFAULT_PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD = 10/);
    assert.match(indexSrc, /PAYPAL_SMS_VERBOSE_LOG/);
    assert.match(envExampleSrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT=20/);
    assert.match(envExampleSrc, /PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD=10/);
    assert.match(envExampleSrc, /PAYPAL_SMS_RESEND_LIMIT=2/);
    assert.match(envExampleSrc, /PAYPAL_SMS_VERBOSE_LOG=0/);
    assert.match(envDockerExampleSrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT=20/);
    assert.match(envDockerExampleSrc, /PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD=10/);
    assert.match(envDockerExampleSrc, /PAYPAL_SMS_RESEND_LIMIT=2/);
    assert.match(envDockerExampleSrc, /PAYPAL_SMS_VERBOSE_LOG=0/);
    assert.match(indexSrc, /function smsDebugLog/);
    assert.match(indexSrc, /function smsDebugWarn/);
    assert.match(indexSrc, /短信验证通过，PayPal 已进入后续确认/);
    assert.match(indexSrc, /已请求 PayPal 短信验证码/);
    assert.match(indexSrc, /新验证码已收到 waited=/);
    assert.match(quickDeploySrc, /PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD/);
    assert.match(dockerReadmeSrc, /PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD/);
    assert.match(quickDeploySrc, /PAYPAL_SMS_VERBOSE_LOG=1/);
    assert.match(dockerReadmeSrc, /PAYPAL_SMS_VERBOSE_LOG=1/);
    assert.match(quickDeploySrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT=20/);
    assert.match(quickDeploySrc, /PAYPAL_SMS_RESEND_LIMIT=2/);
    assert.match(dockerReadmeSrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT=20/);
    assert.match(dockerReadmeSrc, /PAYPAL_SMS_RESEND_LIMIT=2/);
    assert.match(readmeSrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT=20/);
    assert.match(readmeSrc, /PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD=10/);
    assert.match(readmeSrc, /PAYPAL_SMS_RESEND_LIMIT=2/);
    assert.match(readmeSrc, /PAYPAL_SMS_VERBOSE_LOG=1/);
    assert.match(dockerUsageZhSrc, /PAYPAL_INLINE_PHONE_SWITCH_LIMIT/);
    assert.match(dockerUsageZhSrc, /PAYPAL_PHONE_REJECTED_DISABLE_THRESHOLD=10/);
    assert.match(dockerUsageZhSrc, /PAYPAL_SMS_RESEND_LIMIT/);
    assert.match(dockerUsageZhSrc, /PAYPAL_SMS_VERBOSE_LOG=1/);
    assert.match(indexSrc, /recordCurrentPayPalPhoneRejected/);
    assert.match(mysqlSrc, /async function recordPhonePaypalRejectedFailure/);
    assert.match(mysqlSrc, /status = 'PayPal拒绝过多'/);
    assert.doesNotMatch(indexSrc, /连续拒绝 \$\{inlinePhoneSwitchCount\} 个手机号，停止页内换号/);
    assert.match(indexSrc, /button:has-text\('OK'\)/);
    assert.match(indexSrc, /complete\|process\|finish/);
    assert.match(indexSrc, /fillSmsCodeReliably\(code,\s*\{\s*finalSubmitBtn\s*\}\)/);
    assert.match(indexSrc, /isSmsAlreadyAccepted/);
    assert.match(indexSrc, /最终确认按钮已出现/);
    assert.match(indexSrc, /findPayPalSmsModalRoots/);
    assert.match(indexSrc, /data-pplus-sms-modal-root/);
    const splitFillIndex = indexSrc.indexOf('let splitInputs = await findSplitSmsInputs();', indexSrc.indexOf('const fillSmsCodeReliably'));
    const singleFillIndex = indexSrc.indexOf('const singleInput = await findVisibleInFrames(SMS_CODE_INPUT_SELECTORS);', indexSrc.indexOf('const fillSmsCodeReliably'));
    assert.ok(splitFillIndex > 0 && singleFillIndex > splitFillIndex, 'SMS fill must prefer visible split-code boxes before fallback single inputs');
    assert.match(indexSrc, /定位第一个框粘贴整串验证码/);
    assert.match(indexSrc, /readSplitInputState/);
    assert.match(indexSrc, /distributed:\s*cellDigits\.length/);
    assert.match(indexSrc, /ClipboardEvent\('paste'/);
    assert.match(indexSrc, /pressSequentially\(text/);
    assert.match(indexSrc, /第一格真实键盘事件输入整串验证码/);
    assert.match(indexSrc, /弹窗重新渲染/);
    assert.match(indexSrc, /setSplitSmsCellValue/);
    assert.match(indexSrc, /runSmsInputStep/);
    assert.doesNotMatch(indexSrc, /navigator\.clipboard\?\.writeText/);
    assert.doesNotMatch(indexSrc, /keyboard\.insertText\(normalizedCode\)/);
    assert.doesNotMatch(indexSrc, /firstInput\.fill\(normalizedCode/);
    assert.doesNotMatch(indexSrc, /逐格写入/);
    assert.match(indexSrc, /分格验证码填后校验不一致/);
    assert.match(indexSrc, /不回退到全页面输入框/);
    assert.match(indexSrc, /email\|card\|name\|address\|city\|state\|zip\|postal\|cvv/);
    assert.match(indexSrc, /短信验证成功路径仅记录日志，不保存截图/);
    const resendRequiredIndex = indexSrc.indexOf('getPayPalSmsResendRequiredSnippetFromFrames', indexSrc.indexOf('const fillSmsCodeReliably'));
    const smsFillInputMissingIndex = indexSrc.indexOf('sms-code-input-missing', indexSrc.indexOf('const fillSmsCodeReliably'));
    assert.ok(
        resendRequiredIndex > 0 && smsFillInputMissingIndex > resendRequiredIndex,
        'SMS resend-required state must be checked before input-missing screenshots'
    );
    assert.doesNotMatch(indexSrc, /capturePayPalSmsScreenshot\('code-entered'\)/);
    assert.doesNotMatch(indexSrc, /const smsStateScreenshotPath = await capturePayPalSmsScreenshot\(`state-\$\{smsSubmissionState\.status\}`\);\s+if \(smsSubmissionState\.status === 'accepted'\)/);
    assert.match(indexSrc, /const smsStateScreenshotPath = await capturePayPalSmsScreenshot\(`state-\$\{smsSubmissionState\.status\}`\);/);
    assert.match(indexSrc, /capturePayPalSmsScreenshot\(`failure-\$\{reason\}`\)/);
    assert.doesNotMatch(indexSrc, /page\.keyboard\.type\(code/);

    const inputMissingIndex = serverSrc.indexOf('短信验证码已收到，但未找到可填写的验证码输入框');
    const noCodeIndex = serverSrc.indexOf("normalized.includes('短信验证码超时'");
    assert.ok(inputMissingIndex > 0 && noCodeIndex > inputMissingIndex, 'SMS input failures must be classified before no-code failures');
    assert.match(serverSrc, /phoneSmsNoCodeFailure:\s*true/);
}

function testProductStockControllerPath() {
    assert.match(serverSrc, /async function startProductStockControllerTask/);
    assert.match(serverSrc, /normalizeProductStockControllerInput/);
    assert.match(serverSrc, /normalizeProductStockControllerConfigInput/);
    assert.match(serverSrc, /app\.post\('\/api\/admin\/products\/stock-controller\/config'/);
    assert.match(serverSrc, /app\.post\('\/api\/admin\/products\/stock-controller\/start'/);
    assert.match(serverSrc, /app\.put\('\/api\/admin\/products\/:id\/shipped'/);
    assert.ok(
        serverSrc.indexOf("app.use('/api/admin', authenticateAdmin)") < serverSrc.indexOf("app.post('/api/admin/products/stock-controller/start'"),
        'stock controller API must stay behind the admin middleware'
    );
    assert.ok(
        serverSrc.indexOf("app.use('/api/admin', authenticateAdmin)") < serverSrc.indexOf("app.post('/api/admin/products/stock-controller/config'"),
        'stock controller config API must stay behind the admin middleware'
    );
    assert.ok(
        serverSrc.indexOf("app.use('/api/admin', authenticateAdmin)") < serverSrc.indexOf("app.put('/api/admin/products/:id/shipped'"),
        'product shipped API must stay behind the admin middleware'
    );
    assert.match(serverSrc, /setAppConfigValue\('product_stock_target_ready'/);
    assert.match(serverSrc, /PRODUCT_STOCK_CTL:\$\{settings\.targetReady\}/);
    assert.match(serverSrc, /product_stock_controller/);
    assert.match(serverSrc, /startProductCandidatePreparationTask\(count, options = \{\}\)/);
    assert.match(serverSrc, /onTaskCreated/);
    assert.match(serverSrc, /startAdminProductGenerationTaskLocal\(count, options = \{\}\)/);
    assert.match(serverSrc, /getProductStockControllerSnapshot/);
    assert.match(mysqlSrc, /async function getProductStockStats/);
    assert.match(mysqlSrc, /product_stock_controller_mode/);
    assert.match(mysqlSrc, /product_stock_counting_mode/);
    assert.match(mysqlSrc, /product_stock_target_ready/);
    assert.match(mysqlSrc, /product_candidate_target_prepared/);
    assert.match(mysqlSrc, /function normalizeProductStockCountingMode/);
    assert.match(mysqlSrc, /stockCountingMode === 'strict'[\s\S]+stockCountingMode === 'loose'[\s\S]+pendingProtocolRecent/);
    assert.match(serverSrc, /function normalizeProductStockCountingMode/);
    assert.match(serverSrc, /可交付/);
    assert.match(serverSrc, /有效库存/);
    assert.match(serverSrc, /待补协议临时抵扣/);
    assert.match(serverSrc, /已出库/);
    assert.match(serverSrc, /有效库存缺口/);
    const stockDefaultKeyIndex = mysqlSrc.indexOf("'product_stock_pending_credit_ttl_ms'");
    const stockDefaultBlock = mysqlSrc.slice(
        mysqlSrc.lastIndexOf('INSERT INTO app_config', stockDefaultKeyIndex),
        mysqlSrc.indexOf(');', stockDefaultKeyIndex)
    );
    const stockDefaultKeys = [
        'auto_product_protocol_repair',
        'auto_product_protocol_repair_workers',
        'product_candidate_pool_enabled',
        'product_candidate_amount_precheck_enabled',
        'product_stock_controller_mode',
        'product_stock_counting_mode',
        'product_stock_target_ready',
        'product_candidate_target_prepared',
        'product_stock_auto_prepare_candidates',
        'product_stock_auto_generate',
        'product_stock_pending_credit_ttl_ms'
    ];
    for (const key of stockDefaultKeys) {
        assert.match(stockDefaultBlock, new RegExp(`'${key}'`));
    }
    assert.ok(
        (stockDefaultBlock.match(/\(\?, \?\)/g) || []).length >= stockDefaultKeys.length,
        'stock controller default config insert must have a value placeholder pair for every config key'
    );
    assert.match(mysqlSrc, /PRODUCT_STOCK_CTL:/);
    assert.match(adminHtml, /function startProductStockController/);
    assert.match(adminHtml, /function setupProductStockControllerConfigAutosave/);
    assert.match(adminHtml, /\/api\/admin\/products\/stock-controller\/config/);
    assert.match(adminHtml, /\/api\/admin\/products\/stock-controller\/start/);
    assert.match(adminHtml, /product_stock_controller/);
    assert.match(adminHtml, /product_stock_counting_mode/);
    assert.match(adminHtml, /已开通/);
    assert.match(adminHtml, /可交付/);
    assert.match(adminHtml, /有效库存/);
    assert.match(adminHtml, /待补协议/);
    assert.match(adminHtml, /临时抵扣/);
    assert.match(adminHtml, /已出库/);
    assert.match(adminHtml, /候选可用/);
    assert.match(adminHtml, /product_ready_stock/);
    assert.match(adminHtml, /product_effective_stock/);
    assert.match(adminHtml, /product_pending_protocol_stock/);
    assert.match(adminHtml, /product_pending_protocol_credit_stock/);
    assert.match(adminHtml, /product_shipped_stock/);
    assert.match(adminHtml, /function toggleProductShipped/);
    assert.match(adminHtml, /\/api\/admin\/products\/\$\{id\}\/shipped/);
    assert.match(adminHtml, /点击标记为已出库/);
    assert.match(adminHtml, /点击标记为未出库/);
    assert.doesNotMatch(adminHtml, /product_plus_confirmed_stock/);
    assert.match(adminHtml, /id="product_stock_target_ready"[^>]+min="0"/);
    assert.match(adminHtml, /data\.config\.product_stock_target_ready \?\? 10/);
    assert.match(adminHtml, /data\.config\.product_candidate_target_prepared \?\? 3/);
    assert.doesNotMatch(adminHtml, /data\.config\.product_stock_target_ready \|\| 10/);
    assert.doesNotMatch(adminHtml, /data\.config\.product_candidate_target_prepared \|\| 3/);
    for (const src of [dockerComposeSrc, dockerDeploySrc, envExampleSrc, envDockerExampleSrc]) {
        assert.match(src, /PRODUCT_STOCK_TARGET_READY/);
        assert.match(src, /PRODUCT_CANDIDATE_TARGET_PREPARED/);
        assert.match(src, /PRODUCT_STOCK_COUNTING_MODE/);
        assert.match(src, /PRODUCT_STOCK_PENDING_CREDIT_TTL_MS/);
    }
    for (const src of [readmeSrc, quickDeploySrc, dockerReadmeSrc, dockerUsageZhSrc]) {
        assert.match(src, /strict/);
        assert.match(src, /balanced/);
        assert.match(src, /loose/);
        assert.match(src, /plus_confirmed|已开通/);
    }
    assert.match(readmeSrc, /持续运行[\s\S]+自动恢复/);
    assert.match(dockerReadmeSrc, /restored automatically/);
}

function testPendingProductPersistenceGuard() {
    const addProductFn = findFunctionSource(mysqlSrc, 'addProduct');
    const stockStatsFn = findFunctionSource(mysqlSrc, 'getProductStockStats');
    const repairTargetsFn = findFunctionSource(mysqlSrc, 'listProductProtocolRepairTargets');
    const markReadyFn = findFunctionSource(mysqlSrc, 'markProductReadyByEmail');
    const claimProductFn = findFunctionSource(mysqlSrc, 'claimProductAccount');
    const upsertPendingProductFn = findFunctionSource(mysqlSrc, 'upsertPendingProduct');
    const persistGeneratedProductFn = findFunctionSource(serverSrc, 'persistGeneratedProductResult');
    assert.match(productSrc, /pendingProtocol:\s*true/);
    assert.match(productSrc, /upsertPendingProduct\(email, accessToken, sessionCredentials\)/);
    assert.match(mysqlSchemaSrc, /plus_confirmed TINYINT\(1\) NOT NULL DEFAULT 0/);
    assert.match(mysqlSrc, /ensureColumn\('product_assets', 'plus_confirmed'/);
    assert.match(mysqlSrc, /syncProductPlusConfirmedFlags/);
    assert.match(mysqlSrc, /UPDATE product_assets\s+SET status = '待协议'\s+WHERE status = '正常'\s+AND COALESCE\(TRIM\(file_path\), ''\) = ''/);
    assert.match(addProductFn, /INSERT INTO product_assets \(email, file_path, password, token, imap_key, status, plus_confirmed\)/);
    assert.match(addProductFn, /CASE WHEN \? <> '' THEN '正常' ELSE '待协议' END/);
    assert.match(addProductFn, /status = CASE WHEN COALESCE\(VALUES\(file_path\), ''\) <> '' THEN '正常' ELSE status END/);
    assert.match(addProductFn, /plus_confirmed = GREATEST\(COALESCE\(plus_confirmed, 0\), VALUES\(plus_confirmed\)\)/);
    assert.match(upsertPendingProductFn, /plus_confirmed,\s+status/);
    assert.match(upsertPendingProductFn, /plus_confirmed = 1/);
    assert.match(stockStatsFn, /COALESCE\(plus_confirmed, 0\) = 1 AND status = '正常' AND COALESCE\(TRIM\(file_path\), ''\) <> ''/);
    assert.match(repairTargetsFn, /p\.status = '待协议' OR \(p\.status = '正常' AND COALESCE\(TRIM\(p\.file_path\), ''\) = ''\)/);
    assert.match(markReadyFn, /Cannot mark product ready without protocol file path/);
    assert.match(claimProductFn, /COALESCE\(plus_confirmed, 0\) = 1/);
    assert.match(claimProductFn, /status = '正常'[\s\S]+AND COALESCE\(TRIM\(file_path\), ''\) <> ''/);
    assert.match(persistGeneratedProductFn, /store\.addProduct\(result\.email, result\.sub2apiPath \|\| result\.sub2apiFile \|\| ''[\s\S]+plusConfirmed: true/);
    assert.match(serverSrc, /if \(!productNeedsProtocolRepair\(product\)\)/);
}

const tests = [
    ['Stripe amount fail-fast simulation', testAmountLoop],
    ['product activator amount classification', testProductActivatorAmountClassification],
    ['activation error code classification', testActivationErrorCodeClassification],
    ['backoff and server amount classifier', testBackoffAndServerAmountClassifier],
    ['CPA export fallback', runCpaFallbackCase],
    ['pool email badges and no_promo storage', testPoolEmailBadgesAndSchema],
    ['performance optimization boundaries', testPerformanceOptimizationBoundaries],
    ['PayPal passive challenge log-only handling', testPayPalPassiveChallengeLogOnlyHandling],
    ['PayPal email submission loading state', testPayPalEmailSubmissionLoadingState],
    ['runtime asset fair rotation', testRuntimeAssetFairRotation],
    ['runtime resource cooldown selection', testRuntimeResourceCooldownSelection],
    ['payment environment fast-fail path', testPaymentEnvironmentFastFailPath],
    ['stock controller config save before start', testStockControllerConfigSaveBeforeStart],
    ['batch circuit breaker and queue resilience', testBatchCircuitBreakerAndQueueResilience],
    ['unit queue production architecture', testUnitQueueProductionArchitecture],
    ['pool email reservation parent guard', testPoolEmailReservationParentGuard],
    ['structured events and health stats', testStructuredEventsAndHealthStats],
    ['BullMQ product queue config', testBullMqProductQueueConfig],
    ['product candidate preparation production path', testProductCandidatePreparationProductionPath],
    ['OTP reliability fixes', testOtpReliabilityFixes],
    ['product stock controller path', testProductStockControllerPath],
    ['pending product persistence guard', testPendingProductPersistenceGuard],
    ['runtime log sampling', testRuntimeLogSampling],
    ['MySQL pool options', testMysqlPoolOptions],
    ['admin token secret policy', testAdminTokenPolicy],
    ['debug screenshot pruning', runScreenshotPruneCase],
    ['Python bridge success cleanup', runPythonBridgeSuccessCase],
    ['Python bridge wall timeout', runPythonBridgeTimeoutCase]
];

(async () => {
    let passed = 0;
    for (const [name, fn] of tests) {
        await fn();
        passed += 1;
        console.log(`[PASS] ${name}`);
    }
    console.log(`Summary: ${passed}/${tests.length} passed`);
})().catch((error) => {
    console.error(`[FAIL] ${error.stack || error.message || error}`);
    process.exit(1);
});
