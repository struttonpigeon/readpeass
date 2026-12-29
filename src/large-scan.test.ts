import { expect, test } from 'vitest';
import { parseScan } from './parser/parse';
import { analyze } from './rules/analyze';
import { SAMPLE_SCAN } from './sample/sample';

test('handles a very large scan quickly', () => {
  const services = Array.from({ length: 50_000 }, (_, i) =>
    `    Svc${i}(X)[C:\\x${i}.exe] - Auto\r\n    File Permissions: Users [Allow: AllAccess]\r\n   ${'='.repeat(40)}\r\n`).join('\r\n');
  const text = `${SAMPLE_SCAN}\r\n╔══════════╣ Interesting Services -non Microsoft-\r\n${services}`;
  const started = performance.now();
  const report = analyze(parseScan(text));
  const elapsed = performance.now() - started;
  expect(report.findings.find((f) => f.id === 'service-binary')!.evidence).toHaveLength(50_001);
  expect(elapsed).toBeLessThan(5000);
});
