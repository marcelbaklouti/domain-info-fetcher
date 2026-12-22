import { describe, expect, it } from 'vitest';
import {
  checkDomain,
  dateToTimestamp,
  DomainInfoError,
  extractSubdomain,
  formatDomain,
  getRootDomain,
  isValidDomain,
  parseDomain,
} from '../src/index.js';

describe('parseDomain', () => {
  it('parses a plain domain', () => {
    expect(parseDomain('example.com')).toEqual({
      input: 'example.com',
      ascii: 'example.com',
      unicode: 'example.com',
      registrableDomain: 'example.com',
      subdomain: null,
      publicSuffix: 'com',
      isIcann: true,
    });
  });

  it('accepts URLs, ports, paths, credentials, upper case and trailing dots', () => {
    expect(parseDomain('HTTPS://user:secret@Blog.Example.COM:8443/path?query=1#hash').ascii).toBe(
      'blog.example.com'
    );
    expect(parseDomain('  example.com.  ').ascii).toBe('example.com');
    expect(parseDomain('example.com/').ascii).toBe('example.com');
  });

  it('keeps the www label because it is a separate host', () => {
    const domain = parseDomain('www.example.com');
    expect(domain.ascii).toBe('www.example.com');
    expect(domain.subdomain).toBe('www');
    expect(domain.registrableDomain).toBe('example.com');
  });

  it('understands multi-label public suffixes', () => {
    const domain = parseDomain('shop.example.co.uk');
    expect(domain.registrableDomain).toBe('example.co.uk');
    expect(domain.publicSuffix).toBe('co.uk');
    expect(domain.subdomain).toBe('shop');
  });

  it('converts internationalized names to punycode', () => {
    const domain = parseDomain('müller.de');
    expect(domain.ascii).toBe('xn--mller-kva.de');
    expect(domain.unicode).toBe('müller.de');
  });

  it.each([
    '',
    '   ',
    'invalid',
    '.com',
    'exa mple.com',
    '-bad.com',
    'bad-.com',
    '192.168.0.1',
    'co.uk',
    `${'a'.repeat(64)}.com`,
    'under_score.com',
  ])('rejects %j', (input) => {
    expect(() => parseDomain(input)).toThrow(DomainInfoError);
    expect(isValidDomain(input)).toBe(false);
  });

  it('reports an empty domain with a dedicated message', () => {
    expect(() => parseDomain('')).toThrow('Domain name cannot be empty');
  });
});

describe('compatibility helpers', () => {
  it('formatDomain strips protocol, www and trailing slash', () => {
    expect(formatDomain('https://www.Google.com/')).toBe('google.com');
    expect(formatDomain('sub.example.com')).toBe('sub.example.com');
  });

  it('extractSubdomain and getRootDomain use the public suffix list', () => {
    expect(extractSubdomain('blog.example.com')).toBe('blog');
    expect(extractSubdomain('example.co.uk')).toBeNull();
    expect(getRootDomain('a.b.example.co.uk')).toBe('example.co.uk');
  });

  it('checkDomain validates', () => {
    expect(checkDomain('google.com')).toBe(true);
    expect(checkDomain('invalid')).toBe(false);
  });

  it('dateToTimestamp converts dates', () => {
    expect(dateToTimestamp('2023-01-15T12:30:45.000Z')).toBe(1673785845000);
    expect(dateToTimestamp('invalid')).toBeNaN();
  });
});
