export interface LinkRelation {
  href: string;
  relations: string[];
  type: string | null;
}

function splitOutsideQuotes(text: string, separator: string): string[] {
  const parts: string[] = [];
  let current = '';
  let quoted = false;
  let insideTarget = false;
  for (const character of text) {
    if (character === '"') {
      quoted = !quoted;
    } else if (character === '<' && !quoted) {
      insideTarget = true;
    } else if (character === '>' && !quoted) {
      insideTarget = false;
    }
    if (character === separator && !quoted && !insideTarget) {
      parts.push(current);
      current = '';
    } else {
      current += character;
    }
  }
  parts.push(current);
  return parts.map((part) => part.trim()).filter((part) => part !== '');
}

export function parseLinkHeaders(headerValues: readonly string[]): LinkRelation[] {
  const links: LinkRelation[] = [];
  for (const headerValue of headerValues) {
    for (const entry of splitOutsideQuotes(headerValue, ',')) {
      const targetMatch = /^<([^>]*)>(.*)$/s.exec(entry);
      if (targetMatch?.[1] === undefined) {
        continue;
      }
      const link: LinkRelation = { href: targetMatch[1], relations: [], type: null };
      for (const parameter of splitOutsideQuotes(targetMatch[2] ?? '', ';')) {
        const separatorIndex = parameter.indexOf('=');
        if (separatorIndex <= 0) {
          continue;
        }
        const name = parameter.slice(0, separatorIndex).trim().toLowerCase();
        const value = parameter
          .slice(separatorIndex + 1)
          .trim()
          .replace(/^"(.*)"$/s, '$1');
        if (name === 'rel') {
          link.relations.push(...value.toLowerCase().split(/\s+/).filter(Boolean));
        } else if (name === 'type') {
          link.type = value.toLowerCase();
        }
      }
      links.push(link);
    }
  }
  return links;
}

function readAttributes(tag: string): Record<string, string> {
  const attributes: Record<string, string> = {};
  const pattern = /([a-z][a-z0-9:_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/gi;
  for (const match of tag.matchAll(pattern)) {
    const name = match[1];
    if (name !== undefined) {
      attributes[name.toLowerCase()] = match[2] ?? match[3] ?? match[4] ?? '';
    }
  }
  return attributes;
}

export function readHtmlTags(html: string, tagName: string): Record<string, string>[] {
  const pattern = new RegExp(`<${tagName}\\b[^>]*>`, 'gi');
  return [...html.matchAll(pattern)].map((match) => readAttributes(match[0]));
}

export function readMetaContent(html: string, name: string): string | null {
  for (const attributes of readHtmlTags(html, 'meta')) {
    const metaName = attributes.name ?? attributes.property;
    if (metaName?.toLowerCase() === name && attributes.content !== undefined) {
      return attributes.content;
    }
  }
  return null;
}

export function readHtmlLinks(html: string): LinkRelation[] {
  return readHtmlTags(html, 'link')
    .filter((attributes) => attributes.href !== undefined && attributes.rel !== undefined)
    .map((attributes) => ({
      href: attributes.href ?? '',
      relations: (attributes.rel ?? '').toLowerCase().split(/\s+/).filter(Boolean),
      type: attributes.type?.toLowerCase() ?? null,
    }));
}

export function looksLikeHtml(body: string, contentType: string): boolean {
  return (
    contentType.includes('text/html') ||
    /^\s*(?:<!doctype html|<html[\s>])/i.test(body.slice(0, 512))
  );
}

export function readFrontMatter(markdown: string): string | null {
  const match = /^---\r?\n([\s\S]*?)\r?\n---/.exec(markdown);
  return match?.[1] ?? null;
}

export function readJsonLdTypes(html: string): string[] {
  const types = new Set<string>();
  const pattern =
    /<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  for (const match of html.matchAll(pattern)) {
    for (const typeMatch of (match[1] ?? '').matchAll(/"@type"\s*:\s*"([^"]+)"/g)) {
      if (typeMatch[1] !== undefined) {
        types.add(typeMatch[1]);
      }
    }
  }
  return [...types];
}
