import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdir, rm, writeFile, stat } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { createTask, createEmptyConfig, addTask, type SchedulesConfig } from '../../../index.js';

const configStore = vi.hoisted((): { current: SchedulesConfig | null } => ({ current: null }));
const logsDirStore = vi.hoisted((): { current: string } => ({ current: '/tmp' }));

vi.mock('../../../cli/platform.js', () => ({
  registerTask: vi.fn(),
}));

vi.mock('../../../cli/commands/init.js', () => ({
  ensureExecutorInstalled: vi.fn().mockResolvedValue({ success: true }),
  getShimPath: vi.fn().mockReturnValue('/fake/shim'),
}));

vi.mock('../../../config.js', async () => {
  const actual = await vi.importActual<typeof import('../../../config.js')>('../../../config.js');
  return {
    ...actual,
    getGlobalSchedulesPath: vi.fn().mockReturnValue('/fake/config.json'),
    getLogsDir: vi.fn(() => logsDirStore.current),
    loadConfig: vi.fn(async () => configStore.current),
  };
});

import { migrate } from '../../../cli/commands/migrate.js';
import * as platform from '../../../cli/platform.js';

function makeTask() {
  return createTask({
    name: 'daily',
    trigger: { type: 'cron', expression: '0 9 * * *' },
    execution: { command: 'echo hi', workingDirectory: '/tmp' },
  });
}

describe('migrate', () => {
  const tmpDir = path.join(os.tmpdir(), `migrate-test-${process.pid}`);

  beforeEach(async () => {
    await mkdir(tmpDir, { recursive: true });
    logsDirStore.current = tmpDir;
    configStore.current = createEmptyConfig();
    vi.mocked(platform.registerTask).mockReset();
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
  });

  it('removes the legacy wrapper after registration succeeds', async () => {
    const task = makeTask();
    configStore.current = addTask(createEmptyConfig(), task);
    const wrapper = path.join(tmpDir, `${task.id}.sh`);
    await writeFile(wrapper, '#!/bin/bash\n', 'utf-8');
    vi.mocked(platform.registerTask).mockResolvedValue(undefined);

    const result = await migrate();

    expect(result.migrated).toEqual([task.id]);
    expect(result.errors).toEqual([]);
    await expect(stat(wrapper)).rejects.toThrow();
  });

  it('keeps the legacy wrapper when registration throws', async () => {
    const task = makeTask();
    configStore.current = addTask(createEmptyConfig(), task);
    const wrapper = path.join(tmpDir, `${task.id}.sh`);
    await writeFile(wrapper, '#!/bin/bash\n', 'utf-8');
    vi.mocked(platform.registerTask).mockRejectedValue(new Error('Unsupported schedule for launchd: */2 * * * 1-5'));

    const result = await migrate();

    expect(result.migrated).toEqual([]);
    expect(result.errors).toEqual([
      { taskId: task.id, error: 'Unsupported schedule for launchd: */2 * * * 1-5' },
    ]);
    expect(result.success).toBe(false);
    const info = await stat(wrapper);
    expect(info.isFile()).toBe(true);
  });
});
