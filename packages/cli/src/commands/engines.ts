import { inspectInstalledSecurityEngines } from '@codepulse-oss/core';

export async function runEnginesCommand(flags: Record<string, string | boolean>): Promise<void> {
  const engines = await inspectInstalledSecurityEngines();
  if (flags.json) {
    console.log(JSON.stringify({ engines }, null, 2));
    return;
  }
  console.log('\nCodePulse Optional External Security Engine Bridges');
  console.log('────────────────────────────────────────────────────');
  for (const e of engines) {
    const icon = e.blocked ? 'BLOCKED' : e.installed ? 'OK     ' : 'MISSING';
    const ver = e.version ? ` (${e.version})` : '';
    console.log(`  [${icon}] ${e.name.padEnd(14)}${ver} — ${e.safetyNote}`);
  }
  console.log('');
}
