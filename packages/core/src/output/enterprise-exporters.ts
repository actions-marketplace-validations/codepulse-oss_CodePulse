import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import type { ReviewFinding, ReviewOutput } from '../types/review.js';
import type { SbomFormat, SbomComponent, SbomLicenseConflict } from '../sast/sbom-generator.js';
import { maskSecrets } from '../utils/platform.js';

const require = createRequire(import.meta.url);

export interface ScorecardPngOptions {
  repoName: string;
  pulseScore: number;
  verdict: 'approve' | 'needs-attention';
  openCounts: { critical: number; high: number; medium: number; low: number };
  mode?: string;
  language?: 'en' | 'ar' | 'es' | 'fr';
  fontsDir?: string;
}

function resolveWoffFontBuffer(filename: string, explicitFontsDir?: string): Buffer | null {
  const candidates: string[] = [];
  if (explicitFontsDir) {
    candidates.push(path.join(explicitFontsDir, filename));
  }
  candidates.push(
    path.resolve(process.cwd(), 'apps', 'web', 'public', 'fonts', filename),
    path.resolve(process.cwd(), 'public', 'fonts', filename),
    path.resolve(process.cwd(), 'node_modules', '@fontsource', 'cairo', 'files', filename)
  );
  try {
    const cairoPkg = require.resolve('@fontsource/cairo/package.json');
    candidates.push(path.join(path.dirname(cairoPkg), 'files', filename));
  } catch {
    // ignore if hoisted only
  }
  for (const p of candidates) {
    try {
      if (fsSync.existsSync(p)) {
        return fsSync.readFileSync(p);
      }
    } catch {
      // continue searching
    }
  }
  return null;
}

/**
 * Generate a 1200x630 OpenGraph / PR Security Scorecard PNG via Satori + @resvg/resvg-js
 * using bundled offline `.woff` fonts (supports both English LTR and Arabic RTL text cleanly).
 */
export async function generateScorecardPng(options: ScorecardPngOptions): Promise<Buffer> {
  const [{ default: satori }, { Resvg }] = await Promise.all([
    import('satori'),
    import('@resvg/resvg-js')
  ]);

  const latin400 = resolveWoffFontBuffer('cairo-latin-400-normal.woff', options.fontsDir);
  const latin700 = resolveWoffFontBuffer('cairo-latin-700-normal.woff', options.fontsDir) ?? latin400;
  const arabic400 = resolveWoffFontBuffer('cairo-arabic-400-normal.woff', options.fontsDir);
  const arabic700 = resolveWoffFontBuffer('cairo-arabic-700-normal.woff', options.fontsDir) ?? arabic400;

  const fonts: Array<{ name: string; data: Buffer; weight: 400 | 700; style: 'normal' }> = [];
  // Keep distinct family names per Unicode script subset so Satori resolves Arabic + Latin cleanly instead of overwriting the 400/700 slot
  if (latin400) fonts.push({ name: 'CairoLatin', data: latin400, weight: 400, style: 'normal' });
  if (latin700) fonts.push({ name: 'CairoLatin', data: latin700, weight: 700, style: 'normal' });
  if (arabic400) fonts.push({ name: 'CairoArabic', data: arabic400, weight: 400, style: 'normal' });
  if (arabic700) fonts.push({ name: 'CairoArabic', data: arabic700, weight: 700, style: 'normal' });

  const isAr = options.language === 'ar';
  const passed = options.verdict === 'approve';
  const scoreColor =
    options.pulseScore >= 85 ? '#3fb950' : options.pulseScore >= 60 ? '#d29922' : '#f85149';

  const el = (style: Record<string, unknown>, children: unknown) => ({
    type: 'div',
    props: { style, children }
  });

  const tree = el(
    {
      display: 'flex',
      flexDirection: 'column',
      justifyContent: 'space-between',
      boxSizing: 'border-box',
      width: '1200px',
      height: '630px',
      padding: '44px 52px',
      backgroundColor: '#0b1020',
      color: '#f1f5f9',
      fontFamily: isAr ? 'CairoArabic, CairoLatin' : 'CairoLatin, CairoArabic'
    },
    [
      el(
        {
          display: 'flex',
          flexDirection: isAr ? 'row-reverse' : 'row',
          justifyContent: 'space-between',
          alignItems: 'center',
          alignSelf: 'stretch'
        },
        [
          el(
            {
              display: 'flex',
              flexDirection: 'column',
              alignItems: isAr ? 'flex-end' : 'flex-start',
              gap: '8px',
              maxWidth: '680px'
            },
            [
              el(
                { fontSize: 21, color: '#60a5fa', fontWeight: 700, direction: isAr ? 'rtl' : 'ltr' },
                isAr ? 'تقرير الأمان والجودة · CodePulse v3.4.1' : 'CODEPULSE v3.4.1 SECURITY SCORECARD'
              ),
              el(
                { fontSize: 38, fontWeight: 700, color: '#ffffff', direction: isAr ? 'rtl' : 'ltr' },
                options.repoName.slice(0, 44)
              )
            ]
          ),
          el(
            {
              display: 'flex',
              alignItems: 'center',
              padding: '12px 24px',
              borderRadius: '999px',
              backgroundColor: passed ? '#122b1e' : '#321419',
              color: passed ? '#4ade80' : '#fb7185',
              border: `2px solid ${passed ? '#22c55e' : '#e11d48'}`,
              fontSize: 22,
              fontWeight: 700,
              direction: isAr ? 'rtl' : 'ltr'
            },
            isAr
              ? passed
                ? 'بوابة الدمج: مقبول'
                : 'بوابة الدمج: يتطلب مراجعة'
              : passed
                ? 'MERGE GATE: PASSED'
                : 'MERGE GATE: NEEDS ATTENTION'
          )
        ]
      ),
      el(
        {
          display: 'flex',
          flexDirection: isAr ? 'row-reverse' : 'row',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '20px',
          backgroundColor: '#111931',
          borderRadius: '20px',
          padding: '30px 32px',
          border: '1px solid #253456',
          boxSizing: 'border-box',
          alignSelf: 'stretch'
        },
        [
          el(
            {
              display: 'flex',
              flexDirection: 'column',
              alignItems: isAr ? 'flex-end' : 'flex-start',
              gap: '6px'
            },
            [
              el(
                { fontSize: 19, color: '#94a3b8', direction: isAr ? 'rtl' : 'ltr' },
                isAr ? 'مؤشر النبض الأمني' : 'PULSE SCORE'
              ),
              el(
                { fontSize: 70, fontWeight: 700, color: scoreColor, lineHeight: 1, direction: 'ltr' },
                `${Math.round(options.pulseScore)}/100`
              )
            ]
          ),
          el(
            { display: 'flex', flexDirection: isAr ? 'row-reverse' : 'row', gap: '14px' },
            [
              { label: isAr ? 'حرج' : 'CRITICAL', val: options.openCounts.critical, bg: '#2c1218', fg: '#f87171' },
              { label: isAr ? 'عالي' : 'HIGH', val: options.openCounts.high, bg: '#2e1d11', fg: '#fb923c' },
              { label: isAr ? 'متوسط' : 'MEDIUM', val: options.openCounts.medium, bg: '#29220e', fg: '#facc15' },
              { label: isAr ? 'منخفض' : 'LOW', val: options.openCounts.low, bg: '#13233a', fg: '#60a5fa' }
            ].map((card) =>
              el(
                {
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'center',
                  justifyContent: 'center',
                  width: '132px',
                  height: '122px',
                  borderRadius: '14px',
                  backgroundColor: card.bg,
                  color: card.fg,
                  gap: '6px'
                },
                [
                  el({ fontSize: 40, fontWeight: 700, direction: 'ltr' }, String(card.val)),
                  el({ fontSize: 15, fontWeight: 700, direction: isAr ? 'rtl' : 'ltr' }, card.label)
                ]
              )
            )
          )
        ]
      ),
      el(
        { display: 'flex', justifyContent: 'space-between', fontSize: 18, color: '#64748b' },
        [
          el({}, `Mode: ${options.mode || 'comprehensive'}`),
          el({}, 'Generated locally offline · Zero telemetry')
        ]
      )
    ]
  );

  const svg = await satori(tree as Parameters<typeof satori>[0], {
    width: 1200,
    height: 630,
    fonts
  });
  const resvg = new Resvg(svg, { fitTo: { mode: 'width', value: 1200 } });
  return Buffer.from(resvg.render().asPng());
}

interface OoxmlColumn {
  header: string;
  width: number;
}

interface OoxmlCellSpec {
  value: string | number;
  styleIndex?: number;
}

interface OoxmlSheetSpec {
  name: string;
  columns: OoxmlColumn[];
  rows: OoxmlCellSpec[][];
  freezeHeader?: boolean;
  autoFilter?: boolean;
}

const EXCEL_CELL_MAX_CHARS = 32767;
const XML10_ILLEGAL_CTRL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]/g;
const FORMULA_INJECTION_RE = /^(?:[\t\r]| *[=+\-@])/;

function stripIllegalXmlControlChars(text: string): string {
  return text.replace(XML10_ILLEGAL_CTRL_RE, '');
}

function neutralizeSpreadsheetFormula(text: string): string {
  return FORMULA_INJECTION_RE.test(text) ? `'${text}` : text;
}

function escapeXmlText(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function sanitizeOoxmlCellString(raw: string): string {
  const cleaned = neutralizeSpreadsheetFormula(stripIllegalXmlControlChars(raw));
  const bounded =
    cleaned.length > EXCEL_CELL_MAX_CHARS ? cleaned.slice(0, EXCEL_CELL_MAX_CHARS) : cleaned;
  return escapeXmlText(bounded);
}

function toExcelColLetter(colIndexOneBased: number): string {
  let n = colIndexOneBased;
  let out = '';
  while (n > 0) {
    const rem = (n - 1) % 26;
    out = String.fromCharCode(65 + rem) + out;
    n = Math.floor((n - 1) / 26);
  }
  return out;
}

function statusOrSeverityStyleIndex(val: string, defaultIdx: number): number {
  const u = val.trim().toUpperCase();
  if (u === 'CRITICAL' || u === 'CONFLICT') return 4;
  if (u === 'HIGH' || u === 'NEEDS ATTENTION' || u === 'REVIEW') return 5;
  if (u === 'MEDIUM') return 6;
  if (u === 'LOW' || u === 'OK' || u === 'PASSED' || u === 'COMPLIANT') return 7;
  return defaultIdx;
}

function buildOoxmlStylesXml(): string {
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="7">
    <font><sz val="11"/><color rgb="FF1E293B"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FF0F172A"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FF991B1B"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FF9A3412"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FF854D0E"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FF166534"/><name val="Calibri"/></font>
  </fonts>
  <fills count="8">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF0F172A"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF8FAFC"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFEE2E2"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFEDD5"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFEF9C3"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFDCFCE7"/><bgColor indexed="64"/></patternFill></fill>
  </fills>
  <borders count="2">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border>
      <left style="thin"><color rgb="FFE2E8F0"/></left>
      <right style="thin"><color rgb="FFE2E8F0"/></right>
      <top style="thin"><color rgb="FFE2E8F0"/></top>
      <bottom style="thin"><color rgb="FFE2E8F0"/></bottom>
      <diagonal/>
    </border>
  </borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="8">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>
    <xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>
    <xf numFmtId="0" fontId="2" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1"/>
    <xf numFmtId="0" fontId="3" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center"/></xf>
    <xf numFmtId="0" fontId="4" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center"/></xf>
    <xf numFmtId="0" fontId="5" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center"/></xf>
    <xf numFmtId="0" fontId="6" fillId="7" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center"/></xf>
  </cellXfs>
  <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
</styleSheet>`;
}

function serializeOoxmlCell(ref: string, spec: OoxmlCellSpec, fallbackStyle: number): string {
  const s = spec.styleIndex ?? fallbackStyle;
  if (typeof spec.value === 'number' && Number.isFinite(spec.value)) {
    return `<c r="${ref}" s="${s}"><v>${spec.value}</v></c>`;
  }
  const safeXml = sanitizeOoxmlCellString(String(spec.value ?? ''));
  return `<c r="${ref}" t="inlineStr" s="${s}"><is><t xml:space="preserve">${safeXml}</t></is></c>`;
}

function buildOoxmlWorksheetXml(sheet: OoxmlSheetSpec, tabSelected: boolean): string {
  const colCount = sheet.columns.length;
  const totalRows = 1 + sheet.rows.length;
  const lastCol = toExcelColLetter(colCount);
  const colsXml = sheet.columns
    .map((c, idx) => `<col min="${idx + 1}" max="${idx + 1}" width="${c.width}" customWidth="1"/>`)
    .join('');

  const headerCells = sheet.columns
    .map((c, idx) => serializeOoxmlCell(`${toExcelColLetter(idx + 1)}1`, { value: c.header, styleIndex: 1 }, 1))
    .join('');
  const rowXmlParts: string[] = [`<row r="1" ht="24" customHeight="1">${headerCells}</row>`];

  for (let r = 0; r < sheet.rows.length; r++) {
    const rowSpec = sheet.rows[r];
    if (!rowSpec) continue;
    const excelRow = r + 2;
    const zebraStyle = r % 2 === 1 ? 2 : 0;
    const rowCells = rowSpec
      .slice(0, colCount)
      .map((cell, cIdx) => serializeOoxmlCell(`${toExcelColLetter(cIdx + 1)}${excelRow}`, cell, zebraStyle))
      .join('');
    rowXmlParts.push(`<row r="${excelRow}">${rowCells}</row>`);
  }

  const paneXml = sheet.freezeHeader
    ? `<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>`
    : '';
  const filterXml = sheet.autoFilter ? `<autoFilter ref="A1:${lastCol}${totalRows}"/>` : '';

  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <dimension ref="A1:${lastCol}${totalRows}"/>
  <sheetViews>
    <sheetView${tabSelected ? ' tabSelected="1"' : ''} workbookViewId="0">${paneXml}</sheetView>
  </sheetViews>
  <sheetFormatPr defaultRowHeight="20"/>
  <cols>${colsXml}</cols>
  <sheetData>${rowXmlParts.join('')}</sheetData>
  ${filterXml}
</worksheet>`;
}

/**
 * Generate a multi-sheet styled OOXML `.xlsx` audit workbook in pure TypeScript using `fflate`.
 * Strictly sanitizes XML 1.0 control characters, escapes XML entities, and neutralizes spreadsheet formula injection.
 */
export async function generateExcelAuditWorkbook(options: {
  repoName: string;
  jobId: string;
  mode: string;
  output: ReviewOutput;
  sbom?: { components: SbomComponent[]; licenseConflicts: SbomLicenseConflict[] } | null;
}): Promise<Buffer> {
  const { zipSync, strToU8 } = await import('fflate');

  const open = options.output.findings.filter(
    (f) => f.status !== 'dismissed' && f.status !== 'verified_fixed' && f.status !== 'suppressed'
  );
  const mergeGateLabel = options.output.merge_gate.passed ? 'PASSED' : 'NEEDS ATTENTION';

  const summarySheet: OoxmlSheetSpec = {
    name: 'Summary',
    freezeHeader: true,
    columns: [
      { header: 'Metric', width: 28 },
      { header: 'Value', width: 42 }
    ],
    rows: [
      [{ value: 'Repository', styleIndex: 3 }, { value: options.repoName }],
      [{ value: 'Job ID', styleIndex: 3 }, { value: options.jobId }],
      [{ value: 'Audit Mode', styleIndex: 3 }, { value: options.mode }],
      [{ value: 'Verdict', styleIndex: 3 }, { value: options.output.verdict }],
      [
        { value: 'Merge Gate', styleIndex: 3 },
        { value: mergeGateLabel, styleIndex: statusOrSeverityStyleIndex(mergeGateLabel, 0) }
      ],
      [{ value: 'Open Findings', styleIndex: 3 }, { value: open.length }],
      [{ value: 'Critical', styleIndex: 3 }, { value: open.filter((f) => f.severity === 'critical').length }],
      [{ value: 'High', styleIndex: 3 }, { value: open.filter((f) => f.severity === 'high').length }],
      [{ value: 'Medium', styleIndex: 3 }, { value: open.filter((f) => f.severity === 'medium').length }],
      [{ value: 'Low', styleIndex: 3 }, { value: open.filter((f) => f.severity === 'low').length }]
    ]
  };

  const findingsSheet: OoxmlSheetSpec = {
    name: 'Findings',
    freezeHeader: true,
    autoFilter: true,
    columns: [
      { header: 'ID', width: 16 },
      { header: 'Severity', width: 12 },
      { header: 'Category', width: 18 },
      { header: 'Rule ID', width: 22 },
      { header: 'CWE', width: 12 },
      { header: 'File', width: 38 },
      { header: 'Line', width: 8 },
      { header: 'Title', width: 48 },
      { header: 'Confidence', width: 12 },
      { header: 'Status', width: 14 },
      { header: 'Recommendation', width: 52 }
    ],
    rows: options.output.findings.map((f: ReviewFinding, idx) => {
      const baseStyle = idx % 2 === 1 ? 2 : 0;
      const sev = f.severity.toUpperCase();
      return [
        { value: f.id },
        { value: sev, styleIndex: statusOrSeverityStyleIndex(sev, baseStyle) },
        { value: f.category },
        { value: f.rule_id || '-' },
        { value: f.cwe || '-' },
        { value: f.file },
        { value: f.line_start },
        { value: maskSecrets(f.title) },
        { value: Math.round(f.confidence * 100) / 100 },
        { value: f.status },
        { value: maskSecrets(f.recommendation) }
      ];
    })
  };

  const conflictSet = new Set((options.sbom?.licenseConflicts ?? []).map((c) => c.packageName));
  const sbomSheet: OoxmlSheetSpec = {
    name: 'SBOM Licenses',
    freezeHeader: true,
    columns: [
      { header: 'Ecosystem', width: 12 },
      { header: 'Package', width: 34 },
      { header: 'Version', width: 16 },
      { header: 'License', width: 24 },
      { header: 'Conflict', width: 14 },
      { header: 'PURL', width: 44 }
    ],
    rows: (options.sbom?.components ?? []).slice(0, 500).map((c, idx) => {
      const baseStyle = idx % 2 === 1 ? 2 : 0;
      const conflictLabel = conflictSet.has(c.name) ? 'CONFLICT' : 'OK';
      return [
        { value: c.ecosystem },
        { value: c.name },
        { value: c.version },
        { value: c.license || 'Unknown' },
        { value: conflictLabel, styleIndex: statusOrSeverityStyleIndex(conflictLabel, baseStyle) },
        { value: c.purl }
      ];
    })
  };

  const frameworkBuckets: Array<[string, RegExp]> = [
    ['OWASP Top 10 / ASVS', /OWASP|CWE-(?:78|79|89|94|284|306|639|798|918)/i],
    ['PCI-DSS v4.0 (Payments)', /PCI|FIN|CWE-(?:682|840|319|362)/i],
    ['Saudi NCA ECC-2:2024', /NCA|ECC|AUTH|CRYPTO|TLS|SECRET/i],
    ['SOC 2 Type II / Supply Chain', /SOC2|SBOM|LIC|API|OAuth/i]
  ];
  const compSheet: OoxmlSheetSpec = {
    name: 'Compliance Matrix',
    freezeHeader: true,
    columns: [
      { header: 'Framework / Control', width: 28 },
      { header: 'Open Findings Count', width: 22 },
      { header: 'Rule IDs / CWEs', width: 52 },
      { header: 'Status', width: 16 }
    ],
    rows: frameworkBuckets.map(([fwName, re], idx) => {
      const baseStyle = idx % 2 === 1 ? 2 : 0;
      const matched = open.filter((f) =>
        re.test(`${(f.compliance_tags ?? []).join(' ')} ${f.rule_id || ''} ${f.cwe || ''} ${f.category}`)
      );
      const statusLabel = matched.length === 0 ? 'COMPLIANT' : 'REVIEW';
      return [
        { value: fwName },
        { value: matched.length },
        { value: Array.from(new Set(matched.map((f) => f.rule_id || f.cwe || f.category))).slice(0, 10).join(', ') || 'None' },
        { value: statusLabel, styleIndex: statusOrSeverityStyleIndex(statusLabel, baseStyle) }
      ];
    })
  };

  const sheets: OoxmlSheetSpec[] = [summarySheet, findingsSheet, sbomSheet, compSheet];
  const createdIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

  const contentTypesXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-package.extended-properties+xml"/>
  ${sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('\n  ')}
</Types>`;

  const rootRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>`;

  const workbookXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    ${sheets.map((s, i) => `<sheet name="${escapeXmlText(s.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('\n    ')}
  </sheets>
</workbook>`;

  const workbookRelsXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  ${sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('\n  ')}
  <Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`;

  const coreXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <dc:creator>CodePulse</dc:creator>
  <dcterms:created xsi:type="dcterms:W3CDTF">${createdIso}</dcterms:created>
</cp:coreProperties>`;

  const appXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>CodePulse</Application>
</Properties>`;

  const zipFiles: Record<string, Uint8Array> = {
    '[Content_Types].xml': strToU8(contentTypesXml),
    '_rels/.rels': strToU8(rootRelsXml),
    'docProps/core.xml': strToU8(coreXml),
    'docProps/app.xml': strToU8(appXml),
    'xl/workbook.xml': strToU8(workbookXml),
    'xl/_rels/workbook.xml.rels': strToU8(workbookRelsXml),
    'xl/styles.xml': strToU8(buildOoxmlStylesXml())
  };

  for (const [i, sheet] of sheets.entries()) {
    zipFiles[`xl/worksheets/sheet${i + 1}.xml`] = strToU8(buildOoxmlWorksheetXml(sheet, i === 0));
  }

  return Buffer.from(zipSync(zipFiles, { level: 6 }));
}

/**
 * Bundle audit report, SARIF, SBOM, Excel workbook, Scorecard PNG, and SHA-256 manifest
 * into a compressed Compliance Evidence `.zip` in pure TypeScript using `fflate`.
 */
export async function generateComplianceEvidenceZip(options: {
  repoName: string;
  markdownReport: string;
  sarifDoc: Record<string, unknown>;
  sbomJson?: string;
  sbomFormat?: SbomFormat;
  excelBuffer?: Buffer;
  scorecardPng?: Buffer;
}): Promise<Buffer> {
  const { strToU8, zipSync } = await import('fflate');

  const files: Record<string, Uint8Array> = {
    'audit-report.md': strToU8(options.markdownReport),
    'findings.sarif.json': strToU8(JSON.stringify(options.sarifDoc, null, 2))
  };
  if (options.sbomJson) {
    const sbomName = options.sbomFormat === 'spdx' ? 'sbom.spdx.json' : 'sbom.cdx.json';
    files[sbomName] = strToU8(options.sbomJson);
  }
  if (options.excelBuffer) {
    files['audit-findings.xlsx'] = new Uint8Array(options.excelBuffer);
  }
  if (options.scorecardPng) {
    files['scorecard.png'] = new Uint8Array(options.scorecardPng);
  }

  const hashes: Record<string, string> = {};
  for (const [name, bytes] of Object.entries(files)) {
    hashes[name] = crypto.createHash('sha256').update(bytes).digest('hex');
  }
  files['manifest.sha256.json'] = strToU8(
    JSON.stringify(
      {
        generator: 'CodePulse v3.4.1',
        repoName: options.repoName,
        generatedAt: new Date().toISOString(),
        files: hashes
      },
      null,
      2
    )
  );

  return Buffer.from(zipSync(files, { level: 6 }));
}
