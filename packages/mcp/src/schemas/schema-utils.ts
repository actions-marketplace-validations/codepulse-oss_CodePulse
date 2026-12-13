import { z } from 'zod';
import { zodToJsonSchema } from 'zod-to-json-schema';

/**
 * Convert a Zod schema to JSON Schema Draft-07 using `zod-to-json-schema` for Zod v3
 * schemas, cleanly delegating to `z.toJSONSchema(schema, { target: 'draft-7' })` on Zod v4
 * schemas so every MCP tool & `.codepulse.schema.json` emits a complete property schema.
 */
export function convertZodToDraft7JsonSchema(schema: z.ZodTypeAny, _name?: string): Record<string, unknown> {
  try {
    const converted = zodToJsonSchema(schema as never, {
      target: 'jsonSchema7'
    }) as Record<string, unknown>;
    if (
      converted &&
      typeof converted === 'object' &&
      converted.type === 'object' &&
      converted.properties &&
      typeof converted.properties === 'object'
    ) {
      return converted;
    }
  } catch {
    // Fall through to Zod v4 native Draft-07 converter below
  }

  const nativeSchema = z.toJSONSchema(schema, {
    target: 'draft-7',
    unrepresentable: 'any'
  }) as Record<string, unknown>;
  return {
    $schema: 'http://json-schema.org/draft-07/schema#',
    ...nativeSchema
  };
}
