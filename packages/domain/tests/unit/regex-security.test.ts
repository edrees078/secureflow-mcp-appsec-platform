import { describe, it, expect } from 'vitest';
import { generateProjectSlug } from '../../src/services/concurrency-handler.js';

describe('Regex Security & Linear-Time Slug Normalization (CodeQL #3)', () => {
  it('normalizes valid project names equivalently without changing existing semantics', () => {
    expect(generateProjectSlug('SecureFlow Platform')).toBe('secureflow-platform');
    expect(generateProjectSlug('  ---AppSec   API v2.1---  ')).toBe('appsec-api-v2-1');
    expect(generateProjectSlug('alpha_beta/gamma')).toBe('alpha-beta-gamma');
    expect(generateProjectSlug('Project123')).toBe('project123');
  });

  it('defaults to project for empty strings, whitespace, and punctuation-only inputs', () => {
    expect(generateProjectSlug('')).toBe('project');
    expect(generateProjectSlug('   ')).toBe('project');
    expect(generateProjectSlug('---___///!!!')).toBe('project');
    expect(generateProjectSlug('-'.repeat(500))).toBe('project');
  });

  it('enforces the 100-character schema boundary cleanly', () => {
    const exact = 'a'.repeat(100);
    const over = `${exact}extra-characters`;
    expect(generateProjectSlug(exact)).toBe(exact);
    expect(generateProjectSlug(over)).toHaveLength(100);
    expect(generateProjectSlug(over)).toBe(exact);
    // Matches exact .replace() -> .slice(0, 100) edge semantics when separator lands on byte 100
    expect(generateProjectSlug(`${'a'.repeat(99)} beta`)).toBe(`${'a'.repeat(99)}-`);
  });

  it('normalizes mixed Unicode, diacritics, and surrogate-pair emojis equivalently to ASCII slug regex', () => {
    expect(generateProjectSlug('Café München 🚀 Alpha')).toBe('caf-m-nchen-alpha');
    expect(generateProjectSlug('\u0130App_v2')).toBe('i-app-v2');
  });

  it('handles large adversarial repeated-hyphen and symbol inputs deterministically in linear time', () => {
    const leadingAndTrailing = `${'-'.repeat(25_000)}SecureFlow${'-'.repeat(25_000)}`;
    const internalRuns = `alpha${'-!@#'.repeat(12_500)}omega`;

    const startedAt = performance.now();
    const slugA = generateProjectSlug(leadingAndTrailing);
    const slugB = generateProjectSlug(internalRuns);
    const slugC = generateProjectSlug('-'.repeat(50_000));
    const elapsedMs = performance.now() - startedAt;

    expect(slugA).toBe('secureflow');
    expect(slugB).toBe('alpha-omega');
    expect(slugC).toBe('project');
    expect(elapsedMs).toBeLessThan(1000);
  });
});
