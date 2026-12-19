import readline from 'node:readline';
import {
  discoverModels,
  searchProvidersAndModels,
  type DiscoveredModel
} from '@codepulse-oss/core';

function formatModelBadge(m: DiscoveredModel): string {
  const freeBadge =
    m.freeTierKind === 'local'
      ? '[LOCAL]'
      : m.freeTierKind === 'zero_cost'
        ? '[FREE]'
        : m.freeTierKind === 'free_tier'
          ? '[FREE TIER]'
          : '';
  const ctx = m.contextWindow ? `${Math.round(m.contextWindow / 1000)}k` : '';
  return [freeBadge, `[${m.providerName}]`, ctx].filter(Boolean).join(' ');
}

function printCatalogSummary(
  freeModels: DiscoveredModel[],
  paidModels: DiscoveredModel[],
  providerCount: number,
  fromCache: boolean
): void {
  console.log(`\nCodePulse Universal Model Catalog (${providerCount} providers · ${fromCache ? 'cached' : 'fresh'})`);
  console.log('='.repeat(72));
  console.log(`\nFree Models (${freeModels.length}) [A -> Z]:`);
  if (freeModels.length === 0) {
    console.log('  (no matching free models)');
  } else {
    for (const m of freeModels.slice(0, 60)) {
      console.log(`  - ${m.displayName} (${m.fullId})  ${formatModelBadge(m)}`);
    }
    if (freeModels.length > 60) {
      console.log(`  ... and ${freeModels.length - 60} more free models (narrow with --search or --provider)`);
    }
  }
  console.log(`\nPaid / Standard Models (${paidModels.length}) [A -> Z]:`);
  if (paidModels.length === 0) {
    console.log('  (no matching paid/standard models)');
  } else {
    for (const m of paidModels.slice(0, 60)) {
      console.log(`  - ${m.displayName} (${m.fullId})  ${formatModelBadge(m)}`);
    }
    if (paidModels.length > 60) {
      console.log(`  ... and ${paidModels.length - 60} more models (narrow with --search or --provider)`);
    }
  }
  console.log('');
}

async function runInteractivePicker(
  catalog: Awaited<ReturnType<typeof discoverModels>>,
  initialQuery: string,
  initialFreeOnly: boolean
): Promise<void> {
  let query = initialQuery;
  let freeOnly = initialFreeOnly;
  let selectedIdx = 0;

  readline.emitKeypressEvents(process.stdin);
  if (process.stdin.isTTY) process.stdin.setRawMode(true);

  const render = () => {
    const res = searchProvidersAndModels(catalog, query, { freeOnly });
    const rows: DiscoveredModel[] = freeOnly ? res.freeModels : [...res.freeModels, ...res.paidModels];
    if (selectedIdx >= rows.length) selectedIdx = Math.max(0, rows.length - 1);

    process.stdout.write('\x1b[2J\x1b[H');
    console.log(`CodePulse Model Picker  |  Free Models (${res.freeModels.length})  ·  Paid (${res.paidModels.length})  |  Free Only: ${freeOnly ? 'ON' : 'OFF'}`);
    console.log(`Search: ${query || '(type to filter models/providers...)'}   [Tab: toggle Free Only · Arrows: move · Enter: select · Esc: quit]`);
    console.log('-'.repeat(84));

    const maxRows = 22;
    const start = Math.max(0, selectedIdx - Math.floor(maxRows / 2));
    const slice = rows.slice(start, start + maxRows);

    let printedPaidHeader = false;
    slice.forEach((m, offset) => {
      const idx = start + offset;
      if (!freeOnly && idx === res.freeModels.length && !printedPaidHeader) {
        printedPaidHeader = true;
        console.log(`\n-- Paid / Standard Models (${res.paidModels.length}) [A -> Z] --`);
      } else if (!freeOnly && idx === 0 && res.freeModels.length > 0) {
        console.log(`-- Free Models (${res.freeModels.length}) [A -> Z] --`);
      }
      const cursor = idx === selectedIdx ? '>' : ' ';
      console.log(`${cursor} ${m.displayName}  ${formatModelBadge(m)}`);
    });
    if (rows.length === 0) {
      console.log('  No matching models.');
    }
  };

  render();

  await new Promise<void>((resolve) => {
    const cleanup = () => {
      process.stdin.removeListener('keypress', onKey);
      if (process.stdin.isTTY) process.stdin.setRawMode(false);
    };
    const onKey = (str: string, key: { name?: string; ctrl?: boolean }) => {
      const res = searchProvidersAndModels(catalog, query, { freeOnly });
      const rows = freeOnly ? res.freeModels : [...res.freeModels, ...res.paidModels];
      if (key.ctrl && key.name === 'c' || key.name === 'escape') {
        cleanup();
        console.log('\nCancelled.');
        resolve();
        return;
      }
      if (key.name === 'return') {
        const picked = rows[selectedIdx];
        cleanup();
        if (picked) {
          console.log(`\nSelected: ${picked.fullId} (${picked.providerName})`);
          console.log(`Set with: CODEPULSE_AI_PROVIDER=${picked.providerId} CODEPULSE_AI_MODEL=${picked.id}`);
        }
        resolve();
        return;
      }
      if (key.name === 'tab') {
        freeOnly = !freeOnly;
        selectedIdx = 0;
        render();
        return;
      }
      if (key.name === 'up') {
        selectedIdx = Math.max(0, selectedIdx - 1);
        render();
        return;
      }
      if (key.name === 'down') {
        selectedIdx = Math.min(Math.max(0, rows.length - 1), selectedIdx + 1);
        render();
        return;
      }
      if (key.name === 'backspace') {
        query = query.slice(0, -1);
        selectedIdx = 0;
        render();
        return;
      }
      if (str && str.length === 1 && !key.ctrl && str >= ' ') {
        query += str;
        selectedIdx = 0;
        render();
      }
    };
    process.stdin.on('keypress', onKey);
  });
}

export async function runModelsCommand(rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const refresh = Boolean(flags['refresh-models'] || flags.refresh);
  const freeOnly = Boolean(flags.free);
  const providerFilter = typeof flags.provider === 'string' ? flags.provider : undefined;
  const searchQuery =
    typeof flags.search === 'string'
      ? flags.search
      : typeof flags.q === 'string'
        ? flags.q
        : rest.join(' ').trim();

  const catalog = await discoverModels({ refresh });
  const filtered = searchProvidersAndModels(catalog, searchQuery, {
    providerId: providerFilter,
    freeOnly
  });

  if (flags.json) {
    console.log(
      JSON.stringify(
        {
          providers: filtered.providers,
          freeModels: filtered.freeModels,
          paidModels: filtered.paidModels,
          freeCount: filtered.freeModels.length,
          paidCount: filtered.paidModels.length,
          cacheUpdatedAt: catalog.cacheUpdatedAt,
          fromCache: catalog.fromCache
        },
        null,
        2
      )
    );
    return;
  }

  if (flags.interactive && process.stdin.isTTY && process.stdout.isTTY) {
    await runInteractivePicker(catalog, searchQuery, freeOnly);
    return;
  }

  printCatalogSummary(filtered.freeModels, freeOnly ? [] : filtered.paidModels, filtered.providers.length, catalog.fromCache);
}
