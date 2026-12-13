import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateCodePulseConfigJsonSchema } from '../packages/mcp/dist/index.js';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outPath = path.join(rootDir, '.codepulse.schema.json');

const schema = generateCodePulseConfigJsonSchema();
await fs.writeFile(outPath, JSON.stringify(schema, null, 2) + '\n', 'utf8');
console.log(`Generated ${outPath}`);
