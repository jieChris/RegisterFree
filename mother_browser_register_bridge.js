#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { runRegistrationFlow } = require('./register_openai');

function argValue(name, fallback = '') {
    const idx = process.argv.indexOf(name);
    if (idx >= 0 && idx + 1 < process.argv.length) return process.argv[idx + 1];
    return fallback;
}

function ensureDir(filePath) {
    const dir = path.dirname(String(filePath || ''));
    if (dir && dir !== '.') fs.mkdirSync(dir, { recursive: true });
}

function writeJson(filePath, payload) {
    if (!filePath) return;
    ensureDir(filePath);
    fs.writeFileSync(filePath, JSON.stringify(payload, null, 2), 'utf8');
}

function safeMessage(error) {
    return String(error && (error.message || error.stack) || error || '浏览器注册失败')
        .replace(/((?:https?|socks5h?|socks):\/\/)[^:\s/@]+:[^@\s/]+@/gi, '$1[AUTH]@')
        .replace(/([?&](?:token|s|uid|key|api_key|secret|access_token|refresh_token)=)[^&\s]+/gi, '$1[REDACTED]')
        .replace(/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g, '[JWT]')
        .slice(0, 4000);
}

async function main() {
    const resultPath = argValue('--result-path', process.env.BROWSER_REGISTER_RESULT_PATH || '');
    const email = String(process.env.POOL_EMAIL || process.env.DIAG_EMAIL || '').trim().toLowerCase();
    const startedAt = new Date().toISOString();
    try {
        const result = await runRegistrationFlow();
        const payload = {
            success: true,
            stage: 'done',
            errorCode: '',
            message: '浏览器注册成功',
            browserRegister: true,
            startedAt,
            savedAt: new Date().toISOString(),
            email: result.email || email,
            password: result.password || process.env.OPENAI_ACCOUNT_PASSWORD || '',
            accessToken: result.accessToken || '',
            storageStatePath: result.storageStatePath || process.env.REGISTER_STORAGE_STATE_PATH || '',
            sessionArtifactPath: result.sessionArtifactPath || process.env.REGISTER_SESSION_ARTIFACT_PATH || '',
            prebuiltPayPalUrl: result.prebuiltPayPalUrl || '',
            registrationCompleted: Boolean(result.registrationCompleted || result.accessToken),
            sessionFetchSkippedAfterRegister: Boolean(result.sessionFetchSkippedAfterRegister),
            registerPasswordVerified: Boolean(result.registerPasswordVerified || result.passwordSetBeforeEmailOtp),
            passwordSetBeforeMfa: Boolean(result.passwordSetBeforeMfa || result.passwordSetBeforeEmailOtp),
            passwordSetDuringRegistration: Boolean(result.passwordSetDuringRegistration || result.passwordSetBeforeEmailOtp),
            passwordSetBeforeEmailOtp: Boolean(result.passwordSetBeforeEmailOtp || result.registerPasswordVerified),
            poolEmailApiUrl: result.poolEmailApiUrl || '',
            rawResult: result
        };
        writeJson(resultPath, payload);
        const publicPayload = { ...payload };
        if (publicPayload.accessToken) publicPayload.accessToken = '[REDACTED]';
        delete publicPayload.rawResult;
        console.log('__BROWSER_REGISTER_RESULT__' + JSON.stringify(publicPayload));
        process.exit(0);
    } catch (error) {
        const message = safeMessage(error);
        const payload = {
            success: false,
            stage: 'exception',
            errorCode: 'browser_register_failed',
            message: `浏览器注册失败：${message}`,
            browserRegister: true,
            startedAt,
            savedAt: new Date().toISOString(),
            email,
            password: process.env.OPENAI_ACCOUNT_PASSWORD || '',
            storageStatePath: process.env.REGISTER_STORAGE_STATE_PATH || '',
            sessionArtifactPath: process.env.REGISTER_SESSION_ARTIFACT_PATH || '',
            error: message
        };
        writeJson(resultPath, payload);
        console.log('__BROWSER_REGISTER_RESULT__' + JSON.stringify(payload));
        process.exit(1);
    }
}

main();
