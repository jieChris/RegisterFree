'use strict';

const ADMIN_PRODUCT_GENERATION_JOB_NAME = 'admin-product-generation';
const ADMIN_PRODUCT_GENERATION_UNIT_JOB_NAME = 'admin-product-generation-unit';
const DEFAULT_QUEUE_NAME = 'pplus-product-generation';
const DEFAULT_PREFIX = 'pplus';

let bullmqModule = null;
let IORedis = null;
let queue = null;
let queueConnection = null;
let worker = null;
let workerConnection = null;
let queueEvents = null;
let queueEventsConnection = null;
const workerErrorLogTimes = new Map();

function isTruthy(value) {
    return ['1', 'true', 'yes', 'on'].includes(String(value || '').trim().toLowerCase());
}

function normalizeQueueMode(value) {
    const mode = String(value || '').trim().toLowerCase();
    if (mode === 'redis' || mode === 'bullmq') {
        return 'bullmq';
    }
    if (mode === 'inline' || mode === 'memory' || mode === 'off' || mode === 'disabled') {
        return 'inline';
    }
    return '';
}

function normalizeQueueGranularity(value) {
    const granularity = String(value || '').trim().toLowerCase();
    if (granularity === 'batch' || granularity === 'legacy') {
        return 'batch';
    }
    if (granularity === 'unit' || granularity === 'item' || granularity === 'attempt') {
        return 'unit';
    }
    return 'unit';
}

function getProductGenerationQueueConfig(env = process.env) {
    const mode = normalizeQueueMode(env.PRODUCT_GENERATION_QUEUE_MODE);
    const enabled = mode === 'bullmq' || isTruthy(env.PRODUCT_GENERATION_QUEUE_ENABLED);
    const redisUrl = String(
        env.PRODUCT_GENERATION_REDIS_URL
        || env.BULLMQ_REDIS_URL
        || env.REDIS_URL
        || 'redis://127.0.0.1:6379'
    ).trim();
    const workerEnabledRaw = env.PRODUCT_GENERATION_QUEUE_WORKER_ENABLED;
    const workerEnabled = workerEnabledRaw == null || workerEnabledRaw === ''
        ? enabled
        : isTruthy(workerEnabledRaw);
    const workerConcurrency = Math.max(1, Number(env.PRODUCT_GENERATION_QUEUE_WORKER_CONCURRENCY || 1) || 1);
    const connectTimeoutMs = Math.max(500, Number(env.PRODUCT_GENERATION_REDIS_CONNECT_TIMEOUT_MS || 3000) || 3000);
    const retryLimit = Math.max(0, Number(env.PRODUCT_GENERATION_REDIS_RETRY_LIMIT ?? 2) || 0);
    return {
        enabled,
        required: isTruthy(env.PRODUCT_GENERATION_QUEUE_REQUIRED),
        redisUrl,
        queueName: String(env.PRODUCT_GENERATION_QUEUE_NAME || DEFAULT_QUEUE_NAME).trim() || DEFAULT_QUEUE_NAME,
        prefix: String(env.PRODUCT_GENERATION_QUEUE_PREFIX || DEFAULT_PREFIX).trim() || DEFAULT_PREFIX,
        workerEnabled,
        workerConcurrency,
        granularity: normalizeQueueGranularity(env.PRODUCT_GENERATION_QUEUE_GRANULARITY),
        connectTimeoutMs,
        retryLimit
    };
}

function isProductGenerationQueueEnabled(env = process.env) {
    return getProductGenerationQueueConfig(env).enabled;
}

function isProductGenerationQueueRequired(env = process.env) {
    return getProductGenerationQueueConfig(env).required;
}

function loadBullMq() {
    if (!bullmqModule) {
        bullmqModule = require('bullmq');
        IORedis = require('ioredis');
    }
    return bullmqModule;
}

function createRedisConnection(role, config = getProductGenerationQueueConfig()) {
    loadBullMq();
    const isBlockingRole = role === 'worker' || role === 'events';
    const options = {
        connectionName: `pplus-product-generation-${role}`,
        connectTimeout: config.connectTimeoutMs,
        enableOfflineQueue: false,
        enableReadyCheck: false,
        maxRetriesPerRequest: isBlockingRole ? null : 1,
        retryStrategy: (times) => {
            if (isBlockingRole) {
                return Math.min(500 * Math.max(1, times), 5000);
            }
            if (times > config.retryLimit) {
                return null;
            }
            return Math.min(1000 * times, 3000);
        }
    };
    const connection = new IORedis(config.redisUrl, options);
    connection.on('error', () => { });
    return connection;
}

function getQueue(config = getProductGenerationQueueConfig()) {
    if (queue) {
        return queue;
    }
    const { Queue } = loadBullMq();
    queueConnection = createRedisConnection('queue', config);
    queue = new Queue(config.queueName, {
        connection: queueConnection,
        prefix: config.prefix,
        defaultJobOptions: {
            attempts: 1,
            removeOnComplete: { count: 500 },
            removeOnFail: { count: 500 }
        }
    });
    return queue;
}

async function ensureProductGenerationQueueReady(config = getProductGenerationQueueConfig()) {
    if (!config.enabled) {
        throw new Error('Product generation BullMQ queue is disabled');
    }
    const activeQueue = getQueue(config);
    await activeQueue.waitUntilReady();
    return activeQueue;
}

function normalizeQueueJobOptions(options = {}) {
    const payload = {};
    if (options.resumeFrom) {
        payload.resumeFrom = {
            jobKey: String(options.resumeFrom.jobKey || ''),
            targetCount: Number(options.resumeFrom.targetCount || 0) || 0,
            completedCount: Number(options.resumeFrom.completedCount || 0) || 0,
            remainingCount: Number(options.resumeFrom.remainingCount || 0) || 0,
            successCount: Number(options.resumeFrom.successCount || 0) || 0,
            failedCount: Number(options.resumeFrom.failedCount || 0) || 0,
            workerCount: Number(options.resumeFrom.workerCount || 0) || 0,
            lastError: String(options.resumeFrom.lastError || '')
        };
    }
    if (options.maxTotalAttempts != null) {
        payload.maxTotalAttempts = Number(options.maxTotalAttempts) || 0;
    }
    return payload;
}

async function enqueueProductGenerationJob(input = {}) {
    const config = getProductGenerationQueueConfig();
    const activeQueue = await ensureProductGenerationQueueReady(config);
    const taskJobKey = String(input.taskJobKey || input.task?.jobKey || '').trim();
    if (!taskJobKey) {
        throw new Error('Product generation queue job requires taskJobKey');
    }
    const count = Math.max(1, Number(input.count || 1) || 1);
    const job = await activeQueue.add(
        ADMIN_PRODUCT_GENERATION_JOB_NAME,
        {
            taskJobKey,
            taskDisplayTime: String(input.taskDisplayTime || input.task?.displayTime || ''),
            count,
            options: normalizeQueueJobOptions(input.options || {}),
            enqueuedAt: new Date().toISOString()
        },
        {
            jobId: `${ADMIN_PRODUCT_GENERATION_JOB_NAME}-${taskJobKey}`,
            attempts: 1,
            removeOnComplete: { count: 500 },
            removeOnFail: { count: 500 }
        }
    );
    return {
        id: job.id,
        name: job.name,
        queueName: config.queueName
    };
}

function buildProductGenerationUnitJobId(taskJobKey, attemptIndex) {
    return `${ADMIN_PRODUCT_GENERATION_UNIT_JOB_NAME}-${String(taskJobKey || '').trim()}-${Number(attemptIndex) || 0}`;
}

async function enqueueProductGenerationUnitJob(input = {}) {
    const config = getProductGenerationQueueConfig();
    const activeQueue = await ensureProductGenerationQueueReady(config);
    const taskJobKey = String(input.taskJobKey || input.task?.jobKey || '').trim();
    const attemptIndex = Math.max(1, Number(input.attemptIndex || 0) || 0);
    if (!taskJobKey) {
        throw new Error('Product generation unit queue job requires taskJobKey');
    }
    if (!attemptIndex) {
        throw new Error('Product generation unit queue job requires attemptIndex');
    }
    const targetCount = Math.max(1, Number(input.targetCount || input.count || 1) || 1);
    const job = await activeQueue.add(
        ADMIN_PRODUCT_GENERATION_UNIT_JOB_NAME,
        {
            taskJobKey,
            taskDisplayTime: String(input.taskDisplayTime || input.task?.displayTime || ''),
            attemptIndex,
            targetCount,
            options: normalizeQueueJobOptions(input.options || {}),
            enqueuedAt: new Date().toISOString()
        },
        {
            jobId: buildProductGenerationUnitJobId(taskJobKey, attemptIndex),
            attempts: 1,
            delay: Math.max(0, Number(input.delayMs || 0) || 0),
            removeOnComplete: { count: 1000 },
            removeOnFail: { count: 1000 }
        }
    );
    return {
        id: job.id,
        name: job.name,
        queueName: config.queueName,
        attemptIndex
    };
}

async function enqueueProductGenerationUnitJobs(input = {}) {
    const attempts = Array.isArray(input.attempts) ? input.attempts : [];
    const jobs = [];
    for (const attempt of attempts) {
        jobs.push(await enqueueProductGenerationUnitJob({
            ...input,
            attemptIndex: Number(attempt.attemptIndex || attempt),
            delayMs: Number(attempt.delayMs || input.delayMs || 0) || 0
        }));
    }
    return jobs;
}

async function cancelProductGenerationJob(jobId) {
    const id = String(jobId || '').trim();
    if (!id) {
        return false;
    }
    const activeQueue = await ensureProductGenerationQueueReady();
    const job = await activeQueue.getJob(id);
    if (!job) {
        return false;
    }
    const state = await job.getState();
    if (state === 'active') {
        return false;
    }
    await job.remove();
    return true;
}

async function cancelProductGenerationJobsForTask(taskJobKey) {
    const key = String(taskJobKey || '').trim();
    if (!key) {
        return { removed: 0, active: 0, missing: 0 };
    }
    const activeQueue = await ensureProductGenerationQueueReady();
    const jobs = await activeQueue.getJobs(['waiting', 'delayed', 'paused', 'active'], 0, -1, true);
    let removed = 0;
    let active = 0;
    let missing = 0;
    for (const job of jobs) {
        if (String(job?.data?.taskJobKey || '').trim() !== key) {
            continue;
        }
        const state = await job.getState().catch(() => 'unknown');
        if (state === 'active') {
            active += 1;
            if (worker && typeof worker.cancelJob === 'function') {
                try {
                    worker.cancelJob(String(job.id), 'admin requested product generation stop');
                } catch (_) { }
            }
            continue;
        }
        try {
            await job.remove();
            removed += 1;
        } catch (_) {
            missing += 1;
        }
    }
    return { removed, active, missing };
}

async function getProductGenerationQueueCounts() {
    const activeQueue = await ensureProductGenerationQueueReady();
    const counts = await activeQueue.getJobCounts(
        'waiting',
        'active',
        'delayed',
        'failed',
        'completed',
        'paused'
    );
    return {
        waiting: Number(counts.waiting || 0),
        active: Number(counts.active || 0),
        delayed: Number(counts.delayed || 0),
        failed: Number(counts.failed || 0),
        completed: Number(counts.completed || 0),
        paused: Number(counts.paused || 0)
    };
}

async function startProductGenerationQueueWorker({ processor, onLog } = {}) {
    const config = getProductGenerationQueueConfig();
    if (!config.enabled || !config.workerEnabled) {
        return { started: false, reason: config.enabled ? 'worker_disabled' : 'queue_disabled' };
    }
    if (worker) {
        return {
            started: true,
            reused: true,
            queueName: config.queueName,
            concurrency: config.workerConcurrency
        };
    }
    if (typeof processor !== 'function') {
        throw new Error('Product generation BullMQ worker requires a processor');
    }

    const { Worker, QueueEvents } = loadBullMq();
    const throttledLog = (key, message, level = 'warn', intervalMs = 30000) => {
        if (!onLog) {
            return;
        }
        const now = Date.now();
        const signature = `${key}:${message}`;
        if (now - (workerErrorLogTimes.get(signature) || 0) < intervalMs) {
            return;
        }
        workerErrorLogTimes.set(signature, now);
        onLog(key, message, level);
    };
    workerConnection = createRedisConnection('worker', config);
    queueEventsConnection = createRedisConnection('events', config);
    worker = new Worker(
        config.queueName,
        async (job, token, signal) => {
            if (job.name !== ADMIN_PRODUCT_GENERATION_JOB_NAME && job.name !== ADMIN_PRODUCT_GENERATION_UNIT_JOB_NAME) {
                return { ignored: true, name: job.name };
            }
            return processor(job.data || {}, job, signal);
        },
        {
            connection: workerConnection,
            prefix: config.prefix,
            concurrency: config.workerConcurrency,
            maxStalledCount: 0
        }
    );
    worker.on('completed', (job) => {
        if (onLog) {
            onLog(job?.data?.taskJobKey || '', `Redis/BullMQ 队列任务完成 jobId=${job?.id || ''}`);
        }
    });
    worker.on('failed', (job, error) => {
        if (onLog) {
            onLog(
                job?.data?.taskJobKey || '',
                `Redis/BullMQ 队列任务失败 jobId=${job?.id || ''}: ${error?.message || error}`,
                'error'
            );
        }
    });
    worker.on('error', (error) => {
        throttledLog('', `Redis/BullMQ worker 异常: ${error?.message || error}`, 'warn');
    });

    queueEvents = new QueueEvents(config.queueName, {
        connection: queueEventsConnection,
        prefix: config.prefix
    });
    queueEvents.on('error', (error) => {
        throttledLog('', `Redis/BullMQ QueueEvents 异常: ${error?.message || error}`, 'warn');
    });

    await Promise.all([
        worker.waitUntilReady(),
        queueEvents.waitUntilReady()
    ]);

    return {
        started: true,
        queueName: config.queueName,
        concurrency: config.workerConcurrency
    };
}

async function closeProductGenerationQueue() {
    const closing = [];
    if (queueEvents) closing.push(queueEvents.close().catch(() => { }));
    if (worker) closing.push(worker.close().catch(() => { }));
    if (queue) closing.push(queue.close().catch(() => { }));
    if (queueEventsConnection) closing.push(queueEventsConnection.quit().catch(() => { }));
    if (workerConnection) closing.push(workerConnection.quit().catch(() => { }));
    if (queueConnection) closing.push(queueConnection.quit().catch(() => { }));
    await Promise.all(closing);
    queueEvents = null;
    worker = null;
    queue = null;
    queueEventsConnection = null;
    workerConnection = null;
    queueConnection = null;
    workerErrorLogTimes.clear();
}

module.exports = {
    ADMIN_PRODUCT_GENERATION_JOB_NAME,
    ADMIN_PRODUCT_GENERATION_UNIT_JOB_NAME,
    getProductGenerationQueueConfig,
    isProductGenerationQueueEnabled,
    isProductGenerationQueueRequired,
    ensureProductGenerationQueueReady,
    enqueueProductGenerationJob,
    enqueueProductGenerationUnitJob,
    enqueueProductGenerationUnitJobs,
    cancelProductGenerationJob,
    cancelProductGenerationJobsForTask,
    getProductGenerationQueueCounts,
    startProductGenerationQueueWorker,
    closeProductGenerationQueue,
    normalizeQueueJobOptions
};
